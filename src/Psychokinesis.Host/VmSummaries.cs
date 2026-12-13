using Psychokinesis.Engine;
using static Wire;

sealed partial class Vm
{
    void BeginSummary(Instruction ins, Model model)
    {
        if (model.Import is { } imp && Mem.Read(imp.Slot, 64).Require() != imp.Unbound)
            throw new VmStop("ModifiedImport");
        // CALL [IAT] has not pushed a return address yet. At a JMP thunk
        // or a bound function entry the caller has already done so.
        bool pop = model.Import == null || !ins.IsCall;
        ulong next = pop ? Mem.Read(Get("RSP", 64).Require(), 64).Require() : ins.Address + ins.Length;
        ulong dest = Get("RCX", 64).Require();
        ulong count = model.Name == "return_rcx" ? 0 : Get("R8", 64).Require();
        if (count > 65536) throw new VmStop("SummarySizeLimit");
        ulong source = 0;
        bool backward = false;
        if (count != 0)
        {
            _ = checked(dest + count);
            if (model.Name != "memset")
            {
                source = Get("RDX", 64).Require();
                _ = checked(source + count);
                backward = source < dest && dest < source + count;
                if (model.Name == "memcpy" && dest < source + count && source < dest + count)
                    throw new VmStop("OverlappingMemcpy");
            }
        }
        var ranges = state.Objects.Where(x => x.Size > 0 && dest - x.Start < (ulong)x.Size &&
            count <= (ulong)x.Size - (dest - x.Start)).Distinct().Take(2).ToArray();
        var owner = ranges.Length == 1 ? ranges[0] : null;
        int? offset = owner == null ? null : (int)(dest - owner.Start);
        string type = offset == 0 ? owner!.Type : "void*";
        state.Transfer = new(model, pop ? state.Caller ?? ins.Address : ins.Address, dest, source, (int)count, 0, backward, next, pop, type, owner?.Type, offset);
    }

    // One bounded chunk per VM step. Cursor advances only after a committed
    // store, including a write resumed on a fork of a pending snapshot.
    void StepSummary()
    {
        var t = state.Transfer!;
        if (t.Done < t.Size)
        {
            int remain = t.Size - t.Done;
            int n = remain >= 8 ? 8 : remain >= 4 ? 4 : remain >= 2 ? 2 : 1;
            ulong offset = (uint)(t.Backward ? remain - n : t.Done);
            Word value;
            if (t.Model.Name == "memset")
            {
                var b = Get("RDX", 64);
                ulong repeat = 0x0101010101010101UL & Word.Mask(n * 8);
                value = new(n * 8, (b.Value & 255) * repeat, (b.Known & 255) * repeat, b.Source, b.Formula);
            }
            else value = Mem.Read(t.Source + offset, n * 8);
            Store(t.Dest + offset, value);
            state.Transfer = t with { Done = t.Done + n };
        }
        else
        {
            var fact = new CallFact(Hex(t.Site), t.Model.Provider, t.Model.Name, Hex(t.Dest), t.ReturnType, t.Size, t.Owner, t.Offset, t.Edited);
            var result = Get("RCX", 64);
            state.Log(new("summary", state.Pc, 0, t.Model.Name, t.Dest, null, result, null, "", fact));
            state.Registers["RAX"] = result;
            state.Profile?.Summary(state, t.Next, t.Pop);
            if (t.Pop)
            {
                var sp = Get("RSP", 64);
                state.Registers["RSP"] = Memory.Num(sp.Require() + 8, 64, (Origin)sp.Source);
            }
            foreach (string reg in new[] { "RCX", "RDX", "R8", "R9", "R10", "R11", "CF", "PF", "AF", "ZF", "SF", "OF" })
                state.Registers[reg] = Fresh(reg.EndsWith('F') ? 1 : 64);
            state.Transfer = null;
            state.Caller = null;
            state.Completed++;
            state.Pc = t.Next;
        }
        state.Steps++;
    }
}
