using Psychokinesis.Engine;

// Observations belong to one snapshot lineage. No guest pages or IR objects are retained.
sealed class ExecutionProfile
{
    public object TracePage(int cursor, int limit, bool memory)
    {
        static string? Hex(ulong? x) => x is ulong value ? Wire.Hex(value) : null;
        IEnumerable<object> rows = memory
            ? Accesses.Where(a => a.Step < Steps.Count).Select(a => (object)new
            {
                a.Step, va = Wire.Hex(Steps[a.Step].Site), address = Wire.Hex(a.Address),
                a.Bits, a.Write, value = Hex(a.Value)
            })
            : Steps.Select((s, step) => (object)new
            {
                step, va = Wire.Hex(s.Site), nextVa = Wire.Hex(s.Next), s.Modeled,
                args = s.Args?.Select(Hex), result = Hex(s.Result), s.Written, data = Hex(s.Data)
            });
        return new { Full, committed = Steps.Count, memory, rows = Wire.Page(rows, cursor, limit) };
    }

    // Follow committed call intervals; never guess a caller by adjacency.
    public object[] Upstream(ulong site, int depth)
    {
        var stack = new Stack<Step>();
        List<object> paths = [];
        for (int i = 0; i < Steps.Count && paths.Count < 8; i++)
        {
            while (stack.Count > 0 && stack.Peek().End <= i) stack.Pop();
            var s = Steps[i];
            if (s.Site == site)
                paths.Add(stack.Take(depth).Select(x => new
                {
                    site = Wire.Hex(x.Site),
                    callee = Wire.Hex(x.Next),
                    receiver = x.Args?[0] is ulong a ? Wire.Hex(a) : null,
                    sameReceiver = x.Args?[0] != null && x.Args[0] == s.Args?[0]
                }).ToArray());
            if (s.Args != null && s.End > i) stack.Push(s);
        }
        return paths.ToArray();
    }
    public record Access(int Step, ulong Address, int Bits, bool Write, ulong? Value,int Source=0);
    public List<Access> Accesses { get; set; } = [];
    public ulong[]? Inputs { get; set; }
    public void Touch(ulong address, Word word, bool write)
    {
        if (Full || Accesses.Count >= 8192) { Full = true; return; }
        Accesses.Add(new(Steps.Count, address, word.Bits, write, word.Concrete ? word.Value : null,word.Source));
    }
    public void Rollback() => Accesses.RemoveAll(x => x.Step >= Steps.Count);
    public record Read(ulong Address, int Bits, ulong? Value);
    public record Step(ulong Site, ulong Next, Read? Load, ulong?[]? Args, ulong? Result = null, string? Written = null, ulong? Data = null, bool Modeled = false, int? End = null);
    public List<Step> Steps { get; set; } = [];
    public record Activation(int Index, ulong Resume);
    public List<Activation> Stack { get; set; } = [];
    public Read? Load { get; set; }
    public bool Full { get; set; }
    public ExecutionProfile Fork() => new() { Inputs = Inputs, Accesses = [.. Accesses], Steps = [.. Steps], Stack = [.. Stack], Load = Load, Full = Full };
    static ulong? Value(State s, string reg) => s.Registers.GetValueOrDefault(reg) is { Concrete: true } w ? w.Value : null;
    static ulong?[] Args(State s) => [Value(s, "RCX"), Value(s, "RDX"), Value(s, "R8"), Value(s, "R9")];
    bool CanAdd() => !(Full |= Steps.Count >= 8192);
    void Return(State s, ulong pc)
    {
        if (Stack.Count == 0) return;
        var top = Stack[^1];
        if (top.Resume != pc) { Stack.Clear(); return; }
        Steps[top.Index] = Steps[top.Index] with { Result = Value(s, "RAX"), End = Steps.Count };
        Stack.RemoveAt(Stack.Count - 1);
    }
    public void Commit(State s, Instruction ins, ulong pc)
    {
        if (!CanAdd()) return;
        if (ins.IsCall) Stack.Add(new(Steps.Count, ins.Address + ins.Length));
        string? written = null;
        if (!ins.Branch && !ins.IsCall)
            foreach (var reg in s.Before.Keys)
                if (reg.StartsWith('R') && reg is not ("RIP" or "RSP") && Value(s, reg).HasValue)
                {
                    if (written != null) { written = null; break; }
                    written = reg;
                }
        Steps.Add(new(ins.Address, pc, Load, ins.IsCall ? Args(s) : null, Written: written, Data: written == null ? null : Value(s, written)));
        if (ins.IsReturn) Return(s, pc);
    }
    public void Summary(State s, ulong next, bool pop)
    {
        if (!CanAdd()) return;
        Steps.Add(new(s.Pc, next, null, pop ? null : Args(s), Value(s, "RAX"), Modeled: true));
        if (pop) Return(s, next);
    }
}
