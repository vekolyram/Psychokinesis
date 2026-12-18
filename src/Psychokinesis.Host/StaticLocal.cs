using static Wire;
using R = B2R2.FrontEnd.Intel.Register;
using Block = ControlFlow.Block;
using Psychokinesis.Engine;
sealed partial class Decompiler
{
    // MSVC's TLS epoch check bypasses initialization. The slow path must
    // recheck the very same guard against -1 after claiming the lock.
    bool StaticLocal(Block b)
    {
        if (readable?.Advanced != true || b.Start != graph.Entry || b.Body.Count < 8 ||
           b.Next is not [var slow, var resume] || incoming[slow] != 1 || incoming[resume] != 3 ||
           !blocks.TryGetValue(slow, out var gate) || !blocks.TryGetValue(resume, out var next) ||
           gate.Next is not [var retry, var start] || retry != resume || incoming[start] != 1 ||
           !blocks.TryGetValue(start, out var init) || init.Next is not [var done] || done != resume ||
           init.Body.Count < 4 || init.Body[^1].Native().Op != "JMP" || gate.Body.Count != 4 ||
           b.Body[^1].Native().Op is not ("JG" or "JNLE") || b.Body[^2].Native() is not { Op: "CMP", Args: [{ BaseReg: "rip", Bits: 32 } guard, { Text: "eax" }] } ||
           gate.Body[0].Native() is not { Op: "LEA", Args: [{ Text: "rcx" }, var enter] } || b.Body[^2].Rip(guard) is not ulong guardVa || gate.Body[0].Rip(enter) != guardVa ||
           !gate.Body[1].IsCall || gate.Body[1].Target is not ulong header ||
           gate.Body[2].Native() is not { Op: "CMP", Args: [var same, { Kind: "imm", Displacement: -1 or 4294967295 }] } ||
           gate.Body[2].Rip(same) != guardVa || gate.Body[3].Native().Op is not ("JNZ" or "JNE") ||
           init.Body[^3].Native() is not { Op: "LEA", Args: [{ Text: "rcx" }, var leave] } || init.Body[^3].Rip(leave) != guardVa ||
           !init.Body[^2].IsCall || init.Body[^2].Target is not ulong footer || footer == header) return false;
        var gs = b.Body.FindLastIndex(x => x.ReadsTls() && x.Native().Args is [{ Text: "rax" }, _]);
        if (gs < 1 || b.Body[^3].Native() is not { Op: "MOV", Args: [{ Text: "eax" }, { Scale: 1, Displacement: 0, Register: R.RCX, Index: R.RAX } or { Scale: 1, Displacement: 0, Register: R.RAX, Index: R.RCX }] } ||
           b.Body[^4].Native() is not { Op: "MOV", Args: [{ Text: "rax" }, { Register: R.RAX, Index: R.R8, Scale: 8, Displacement: 0 }] } ||
           b.Body[^5].Native() is not { Op: "MOV", Args: [{ Text: "ecx" }, { Kind: "imm" } offset] } ||
           gs >= b.Body.Count - 5) return false;
        var index = b.Body.FindLastIndex(gs, x => x.Native() is { Op: "MOV", Args: [{ Text: "r8d" }, { BaseReg: "rip", Bits: 32 }] });
        if (index < 0 || b.Body.Skip(index + 1).Take(b.Body.Count - index - 6).Any(x => x != b.Body[gs] &&
            x.Native() is not { Op: "MOV", Args: [{ Text: "rbp" or "rbx" or "rsi" or "rdi" or "r14" }, { Text: "rcx" or "rdx" }] })) return false;
        if (!readable.Epoch(header, footer, offset.Displacement, b.Body[index].Rip(b.Body[index].Native().Args[1])!.Value)) return false;
        readable.StaticCalls(init);
        var prefix = b.Body.Take(b.Body.Count - 5).Where(x => x != b.Body[gs] && x != b.Body[index]).ToList();
        if (prefix.Count > 0) Body(new Block(b.Start, prefix, []), 1, true);
        tree.BeginStatic(gate.Body[1].Address, guard.Text, header, footer);
        var statements = init.Body.SkipLast(3).ToList();
        if (statements.Count > 0) Body(new Block(init.Start, statements, []), 2, true);
        tree.End();
        nested.UnionWith([start, resume, slow]);
        readable.Rewrites.Add(new { kind = "MSVC static local", guard = guard.Text, header = Hex(header), footer = Hex(footer), body = Hex(start) });
        Body(next, 1);
        return true;
    }
}
sealed partial class Readable
{
    public void StaticCalls(Block init)
    {
        foreach (var c in init.Body.Where(i => i.IsCall && i.Target.HasValue))
        {
            if (!Anonymous(c.Target!.Value)) continue;
            try
            {
                var thunk = image.Decode(c.Target.Value);
                if (thunk.Native().Op != "JMP" || image.Imports.At(thunk) is not { Name: "memcpy" or "memmove" } imp) continue;
                if (!lowered.TryGetValue(c.Address, out var node)) continue;
                var copy = new Hir.Call(imp.Name, [new Hir.Atom("rcx"), new Hir.Atom("rdx"), new Hir.Atom("r8")]);
                lowered[c.Address] = (node.Destination, copy);
                // Decode the source bytes only for an unaliased immediate
                // stored at the very slot whose address feeds the copy.
                int k = init.Body.IndexOf(c);
                if (k >= 3 && node.Destination == null &&
                    init.Body[k - 3].Native() is { Plain: true, Op: "MOV", Args: [{ Text: "rcx" }, { BaseReg: "rip", Bits: 64 } dest] } &&
                    init.Body[k - 2].Native() is { Plain: true, Op: "LEA", Args: [{ Text: "rdx" }, { BaseReg: "rsp", Indexed: false } src] } &&
                    init.Body[k - 1].Native() is { Plain: true, Op: "MOVSXD", Args: [{ Text: "r8" }, var sizeReg] } &&
                    defs.TryGetValue(Id(init.Body[k - 1].Address, sizeReg.Text), out var length) &&
                    length.Native() is { Op: "MOV", Args: [_, { Kind: "imm", Displacement: 1 or 2 or 4 or 8 } size] } &&
                    a.Stack!.At(init.Body[k - 2].Address) is string slot &&
                    init.Body.Take(k - 2).Where(i => a.Stack.At(i.Address) == slot).ToArray() is [var store] &&
                    store.Native() is { Plain: true, Op: "MOV", Args: [{ BaseReg: "rsp" } dst, { Kind: "imm" } data] } &&
                    dst.Bits == 8 * size.Displacement && src.Displacement == dst.Displacement &&
                    !init.Body.Take(k - 2).Any(i => i.Native().Op == "LEA" && i.Native().Args.Any(m => m.BaseReg == "rsp")) &&
                    init.Body.Skip(k - 3).Take(3).All(i => uses.GetValueOrDefault(Ssa.Def(i.Address, Reg(i.Native().Args[0].Text))) == 1))
                {
                    var bytes = Enumerable.Range(0, (int)size.Displacement).Select(j => (byte)(data.Displacement >> (j * 8))).ToArray();
                    string hint = string.Join(", ", bytes.Select(n => $"0x{n:x2}"));
                    foreach (var setup in init.Body.Skip(k - 3).Take(3)) Lines[setup.Address] = "";
                    lowered.Remove(c.Address);
                    Lines[c.Address] = $"{imp.Name}(u64[{dest.Text}], &{slot}, {size.Displacement}); /* inferred bytes: {hint} */";
                    Rewrites.Add(new { kind = "static bytes", site = Hex(c.Address), data = dest.Text, hint });
                }
                Rewrites.Add(new { kind = "initializer import", site = Hex(c.Address), imp.Name });
            }
            catch (Exception e) when (e is VmStop or InvalidOperationException or OverflowException) { }
        }
    }
    public bool Epoch(ulong header, ulong footer, long offset, ulong tlsIndex)
    {
        bool Matches(ulong va, bool publish)
        {
            var body = ControlFlow.Discover(image, new() { ["va"] = Hex(va), ["limit"] = 64 }, token, ceiling: image.FunctionRange(va)?.End)
                .Blocks.SelectMany(b => b.Body).ToArray();
            return body.Any(i => i.ReadsTls()) &&
                body.Any(i => i.Native() is { Op: "MOV", Args: [_, { BaseReg: "rip" } ptr] } && i.Rip(ptr) == tlsIndex) &&
                body.Any(i => i.Native() is { Op: "MOV", Args: [{ Text: "rbx" }, { Text: "rcx" }] }) &&
                body.Any(i => i.Native() is { Op: "MOV", Args: [_, { Kind: "imm" } n] } && n.Displacement == offset) &&
                body.Any(i => i.Native() is { Args: [{ Text: "rbx", Kind: "mem", Bits: 32 }, var rhs] } op &&
                    (publish ? op.Op == "MOV" && rhs.Kind == "reg" : op.Op == "OR" && rhs.Displacement is -1 or 4294967295));
        }
        try { return Matches(header, false) && Matches(footer, true); }
        catch (Exception e) when (e is VmStop or InvalidOperationException or OverflowException) { return false; }
    }
}
sealed partial class StatementTree
{
    record StaticInit(ulong Site, string Guard, ulong Header, ulong Footer, List<Stmt> Body) : Stmt(Site);
    public void BeginStatic(ulong pc, string guard, ulong header, ulong footer)
    {
        var node = new StaticInit(pc, guard, header, footer, []);
        Current.Add(node); parents.Push(node.Body);
    }
}
