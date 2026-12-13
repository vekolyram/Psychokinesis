using System.Diagnostics;
using Psychokinesis.Engine;

sealed partial class Vm(Image image, State state, Func<int> pages) : IState
{
    public readonly Memory Mem = new(image, state, pages);
    bool? choice;
    int depthLimit;
    public Word Get(string name, int bits)
    {
        if (state.Registers.TryGetValue(name, out var v))
            return v.Bits == bits ? v : throw new VmStop("RegisterWidthMismatch");
        if (name.StartsWith('#')) throw new VmStop("UndefinedTemporary");
        return new(bits, 0, 0, (int)Origin.Symbol, "reg." + name);
    }
    public Word Fresh(int bits) => new(bits, 0, 0, (int)Origin.Symbol, "undef" + (++state.FreshId));
    public void Put(string name, Word value)
    {
        if (!name.StartsWith('#')) state.Before.TryAdd(name, state.Registers.GetValueOrDefault(name));
        state.Registers[name] = value;
    }
    public void Rewind()
    {
        if (state.Transfer != null) throw new VmStop("Active summary: fork a pre-call snapshot to edit memory");
        if (state.Ir == 0 && state.Pending == null) return;
        if (state.InstructionVersion != state.Version || state.Depth != state.DepthStart)
            throw new VmStop("Prior effects in this instruction: fork a pre-instruction snapshot");
        foreach (var (key, old) in state.Before)
            if (old == null) state.Registers.Remove(key); else state.Registers[key] = old;
        foreach (var key in state.Registers.Keys)
            if (key.StartsWith('#')) state.Registers.Remove(key);
        state.Profile?.Rollback();
        state.Events.RemoveRange(state.EventStart, state.Events.Count - state.EventStart);
        state.Ir = 0;
        state.Pending = null;
        state.Stop = "Ready";
    }
    public Word Load(ulong address, int bits)
    {
        var value = Mem.Read(address, bits);
        state.Profile?.Touch(address,value,false);
        if (state.Profile != null) state.Profile.Load = new(address, bits, value.Concrete ? value.Value : null);
        return value;
    }
    public void Store(ulong addr, Word value)
    {
        Mem.Validate(addr, value.Bits);
        var old = Mem.Read(addr, value.Bits);
        if (state.Depth > 0) value = new(value.Bits, value.Value, value.Known, value.Source | (int)Origin.Assumption, value.Formula);
        var w = Mem.Match(addr, old, value);
        var detail = state.Transfer?.Model.Name ?? state.Owner(image, state.Pc).Decode(state.Pc).Line(state.Ir);
        var ev = new Trace("write", state.Pc, state.Ir, detail, addr, old, value, null, w?.Field ?? "");
        if (w != null)
        {
            state.Pending = new(Guid.NewGuid().ToString("N"), state.Version, ev);
            throw new VmStop("WatchpointHit");
        }
        Mem.Write(addr, value, Origin.Store);
        state.Profile?.Touch(addr,value,true);
        state.Log(ev);
    }
    public bool Choose(Word cond, string expr)
    {
        bool take;
        string reason;
        if (cond.Concrete) { take = cond.Value != 0; reason = "proven by known bits/bounds"; }
        else if (cond.Formula.Length > 0 && state.Conditions.TryGetValue(cond.Formula, out take))
            reason = "prior assumption";
        else
        {
            if (!choice.HasValue || state.Depth >= depthLimit)
            {
                state.Log(new("choice", state.Pc, state.Ir, expr, 0, null, cond, null, ""));
                throw new VmStop(state.Depth >= depthLimit ? "DepthLimit" : "SymbolicBranch");
            }
            take = choice.Value;
            choice = null;
            if (cond.Formula.Length > 0) state.Conditions[cond.Formula] = take;
            state.Depth++;
            reason = "user assumption";
        }
        state.Log(new("branch", state.Pc, state.Ir, expr + " / " + reason, 0, null, cond, take, ""));
        return take;
    }
    public void Init(ulong[] args)
    {
        if(state.Profile!=null)state.Profile.Inputs=args;
        Mem.Map(State.Stack, 0x10000);
        const ulong rsp = State.Stack + 0xf008;
        Put("RSP", Memory.Num(rsp, 64, Origin.Stack));
        Mem.Write(rsp, Memory.Num(State.Sentinel, 64, Origin.Stack), Origin.Stack);
        string[] names = ["RCX", "RDX", "R8", "R9"];
        for (int i = 0; i < args.Length; i++)
        {
            var arg = Memory.Num(args[i], 64, Origin.Input);
            if (i < 4)
            {
                Put(names[i], arg);
                if (args[i] != 0 && state.InputTypes.TryGetValue(names[i], out var type) && type.EndsWith('*'))
                {
                    state.Objects.Add(new(args[i], state.InputSizes.GetValueOrDefault(names[i]), type));
                }
            }
            else Mem.Write(rsp + 8 + (uint)i * 8, arg, Origin.Input);
        }
    }
    public void Resume(string id, bool skip)
    {
        var pending = state.Pending;
        if (pending == null || pending.Id != id || pending.Version != state.Version) throw new VmStop("StaleEvent");
        var ev = pending.Event;
        if (!skip) Mem.Write(ev.Address, ev.Value!, Origin.Store);
        if(!skip)state.Profile?.Touch(ev.Address,ev.Value!,true);
        state.Log(skip ? ev with { Kind = "skipped", Detail = "manual skip" } : ev);
        state.Pending = null;
        if (state.Transfer is { } transfer)
            state.Transfer = transfer with { Done = transfer.Done + ev.Value!.Bits / 8, Edited = transfer.Edited || skip };
        else state.Ir++;
        state.Steps++;
        state.Stop = "Ready";
    }
    public void Run(int steps, int ms, int depth, bool? branch, CancellationToken ct)
    {
        if (state.Pending != null) throw new VmStop("ResolvePendingWriteFirst");
        if (branch.HasValue && state.Stop is not ("SymbolicBranch" or "DepthLimit"))
            throw new VmStop("NoBranchPending");
        depthLimit = depth;
        choice = branch;
        long until = Stopwatch.GetTimestamp() + ms * Stopwatch.Frequency / 1000;
        Instruction? ins = null;
        try
        {
            for (int i = 0; i < steps; i++)
            {
                if (ct.IsCancellationRequested) { state.Stop = "Cancelled"; return; }
                if (state.Pc == State.Sentinel) { state.Stop = "Returned"; return; }
                if (Stopwatch.GetTimestamp() >= until) { state.Stop = "Timeout"; return; }
                if (state.Transfer != null) { StepSummary(); continue; }
                var owner = state.Owner(image, state.Pc);
                ins ??= owner.Decode(state.Pc);
                var import = state.Ir == 0 && ins.Indirect ? owner.Imports.At(ins) : null;
                var link = import == null ? null : state.Space?.Link(import.Slot);
                if (import != null && link == null && state.Space?.Includes(import.Dll) == true &&
                    !state.Bindings.ContainsKey(state.Pc))
                    throw new VmStop($"UnresolvedExport/{import.Dll}!{import.Name}");
                if (state.Ir == 0 && (link == null || state.Bindings.ContainsKey(state.Pc)) &&
                    (ins.Indirect || state.Bindings.Count != 0) && Summaries.Resolve(owner, state, ins) is Model model)
                {
                    BeginSummary(ins, model);
                    ins = null;
                    StepSummary();
                    continue;
                }
                if (import != null && link == null)
                    throw new VmStop($"UnmodeledImport/{import.Dll}!{import.Name}");
                if (link != null && Mem.Read(link.Import.Slot, 64).Require() != link.Target)
                    throw new VmStop("ModifiedImport");
                if (ins.Count == 0) throw new VmStop("LiftUnsupported/" + ins.Error);
                if (state.Ir == 0)
                {
                    state.Before.Clear();
                    if (state.Profile != null) state.Profile.Load = null;
                    state.InstructionVersion = state.Version;
                    state.EventStart = state.Events.Count;
                    state.DepthStart = state.Depth;
                }
                var (ir, pc) = ins.Step(state.Ir, this);
                state.Steps++;
                if (ir < 0)
                {
                    // Record the committed machine successor, not the truth
                    // value of an ITE that may invert the machine test.
                    if (ins.Conditional && !state.Truncated && state.Events.Count > state.EventStart &&
                        state.Events[^1] is { Kind: "branch" } ev && ev.Va == state.Pc && ev.Ir == state.Ir)
                        state.Events[^1] = ev with { Address = pc };
                    state.Profile?.Commit(state, ins, pc);
                    state.Completed++;
                    if (state.Space != null && pc - owner.Base >= owner.Size && pc != State.Sentinel)
                    {
                        var dest = state.Owner(image, pc);
                        if (dest != owner && dest.Find(pc)?.Execute == true)
                        {
                            var imported = owner.Imports.At(ins);
                            var site = ins.IsCall ? state.Pc : state.Caller ?? state.Pc;
                            var transition = imported == null ? null : new ModuleTransfer(Wire.Hex(site), imported.Dll, imported.Name, Wire.Hex(pc));
                            state.Log(new("module", state.Pc, state.Ir, $"{owner.ModuleName} -> {dest.ModuleName}", pc, null, null, null, "", Module: transition));
                        }
                    }
                    state.Caller = ins.IsCall ? ins.Address : null;
                    state.Before.Clear();
                    foreach (var k in state.Registers.Keys)
                        if (k.StartsWith('#')) state.Registers.Remove(k);
                    state.Pc = pc;
                    state.Ir = 0;
                    ins = null;
                }
                else state.Ir = ir;
            }
            state.Stop = "BudgetExhausted";
        }
        catch (Exception e) when (e is VmStop or InvalidOperationException or OverflowException)
        { state.Stop = e.Message; }
    }
}
