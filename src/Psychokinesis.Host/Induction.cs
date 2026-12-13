using static Wire;
using Block = ControlFlow.Block;

sealed partial class Decompiler
{
    string? armCondition;
    ulong? hiddenUpdate;
    readonly List<object> induction = [];

    // Rotate only when the initial comparison and the latch use the same
    // invariant bound and the phi's two inputs are the seed and the step.
    bool TryInduction(Block guard, int depth)
    {
        if (readable == null || graph.Evidence != null || graph.Exits.Count != 0 || guard.Body.Count < 2 ||
            guard.Next is not [var exit, var entry] || guard.Body[^1].Native().Op is not ("JE" or "JZ") ||
            guard.Body[^2].Native() is not { Plain: true, Op: "CMP", Args: [{ Kind: "reg" } iv, { Kind: "reg" or "imm" } bound] } ||
            !blocks.TryGetValue(entry, out var first) || !blocks.ContainsKey(exit)) return false;
        var header = first;
        if (first.Next.Count == 1 && incoming[entry] == 1 && first.Body.All(i => i.Native().Op is "NOP" or "JMP") &&
            blocks.TryGetValue(first.Next[0], out var after)) header = after;
        if (header.Start <= guard.Start || incoming[header.Start] != 2 || header.Start >= exit) return false;
        var backs = graph.Blocks.Where(b => b.Start >= header.Start && b.Next.Count == 2 && b.Next[0] == header.Start && b.Next[1] == exit).ToArray();
        if (backs is not [var latch] || latch.Start >= exit || latch.Body.Count < 3 ||
           latch.Body[^1].Native().Op is not ("JNE" or "JNZ") ||
           latch.Body[^2].Native() is not { Plain: true, Op: "CMP", Args: [var left, var right] } ||
           left.Text != iv.Text || right.Text != bound.Text) return false;
        var update = latch.Body[^3];
        var step = update.Native();
        if (!step.Plain || step.Args.Length == 0 || step.Args[0].Text != iv.Text ||
           !readable.Induction(header.Start, update.Address, iv.Text, guard.Body[^2].Address) ||
           !readable.Invariant(guard.Body[^2].Address, latch.Body[^2].Address, bound)) return false;
        long stride = step.Op switch
        {
            "INC" => 1,
            "DEC" => -1,
            "ADD" or "SUB" when step.Args is [_, { Kind: "imm", Displacement: >= -65536 and <= 65536 } delta]
                => delta.Displacement * (step.Op == "ADD" ? 1 : -1),
            _ => 0
        };
        if (stride == 0) return false;
        // Collect the forward DAG ending at the latch. Refuse side entries,
        // interior cycles, indirect exits and irreducible subregions.
        var region = new Dictionary<ulong, Block> { { latch.Start, latch } };
        foreach (var b in graph.Blocks.Where(b => b.Start >= header.Start && b.Start < latch.Start).OrderByDescending(b => b.Start))
            if (b.Next.Any(region.ContainsKey)) region.Add(b.Start, b);
        if (!region.ContainsKey(header.Start) || region.Count > 64) return false;
        var post = new Dictionary<ulong, HashSet<ulong>>();
        foreach (var b in region.Values.OrderByDescending(x => x.Start))
        {
            if (nested.Contains(b.Start) || b.Body[^1].Indirect || (b.Next.Count == 2) != b.Body[^1].Conditional ||
                b.Start != header.Start && incoming[b.Start] != region.Values.Sum(x => x.Next.Count(n => n == b.Start))) return false;
            if (b == latch) { post[b.Start] = [b.Start]; continue; }
            if (b.Next.Any(n => n <= b.Start || !region.ContainsKey(n) && n < exit)) return false;
            var successors = b.Next.Where(region.ContainsKey).ToArray();
            if (successors.Length == 0 || successors.Length > 2) return false;
            var common = new HashSet<ulong>(post[successors[0]]);
            foreach (var next in successors.Skip(1)) common.IntersectWith(post[next]);
            common.Add(b.Start);
            post[b.Start] = common;
        }
        // A pair of opposite constant stores to the same lowered boolean
        // can become an initializer and a break on the successful path.
        var normal = blocks[exit];
        var alternatives = region.Values.SelectMany(b => b.Next).Where(x => x != exit && !region.ContainsKey(x)).Distinct().ToArray();
        Block? hit = null;
        if (alternatives is [var other] && blocks.TryGetValue(other, out var alternative) &&
            incoming[exit] == 2 && incoming[other] == region.Values.Sum(b => b.Next.Count(x => x == other)) &&
            normal.Next is [var joinPc] && joinPc > exit && blocks.ContainsKey(joinPc) && !nested.Contains(joinPc) && incoming[joinPc] == 2 && alternative.Next.SequenceEqual(normal.Next) &&
            normal.Body.Count == 1 && alternative.Body.Count == 2 && alternative.Body[^1].Native().Op == "JMP" &&
            readable.Lines.GetValueOrDefault(normal.Start) is { } reset && reset.StartsWith("matched_") &&
            reset.EndsWith(" = false;") && readable.Lines.GetValueOrDefault(other) == reset.Replace(" = false;", " = true;"))
            hit = alternative;
        // A second exit may be a guarded cleanup followed by a shared
        // empty epilogue. Duplicate only the return, never the cleanup.
        Block? early = null, cleanup = null, epilogue = null;
        if (hit == null && alternatives is [var dst] && incoming[dst] == 1 &&
            blocks.TryGetValue(dst, out var arm) && arm.Body[^1].Conditional && arm.Next is [var ret, var free] &&
            blocks.TryGetValue(free, out var release) && incoming[free] == 1 && release.Next is [var end] && end == ret &&
            release.Body.Count <= 4 && release.Body.Any(i => readable.Lines.GetValueOrDefault(i.Address, "").StartsWith("release_storage(")) &&
            blocks.TryGetValue(ret, out var tail) && tail.Body[^1].IsReturn &&
            tail.Body.SkipLast(1).All(i => readable.Lines.GetValueOrDefault(i.Address) == "") &&
            readable.Lines.GetValueOrDefault(tail.Body[^1].Address, "return;") == "return;" &&
            !nested.Contains(dst) && !nested.Contains(free) && free > dst)
        {
            early = arm; cleanup = release; epilogue = tail;
        }
        // Plan without mutating the HIR so failed regions can fall back.
        HashSet<ulong> visited = [];
        List<Action> plan = [];
        bool Path(ulong pc, ulong stop)
        {
            while (pc != stop)
            {
                if (!visited.Add(pc) || !region.TryGetValue(pc, out var b)) return false;
                var branch = b.Body[^1].Address;
                plan.Add(() => Body(b, depth + 1, true));
                if (b == latch) return stop == exit;
                if (b.Next.Count == 1) { pc = b.Next[0]; continue; }
                var yes = b.Next[0]; var no = b.Next[1];
                if (!region.ContainsKey(yes) || !region.ContainsKey(no))
                {
                    bool taken = !region.ContainsKey(yes);
                    var dest = taken ? yes : no;
                    plan.Add(() =>
                    {
                        tree.BeginIf(branch, taken ? armCondition! : $"!({armCondition})");
                        if (hit?.Start == dest)
                        {
                            Line(dest, depth + 2, readable.Lines[dest]);
                            Line(branch, depth + 2, "break;");
                        }
                        else if (early?.Start == dest)
                        {
                            Body(early, depth + 2, true);
                            tree.BeginIf(early.Body[^1].Address, $"!({armCondition})");
                            Body(cleanup!, depth + 3, true);
                            tree.End();
                            Line(epilogue!.Body[^1].Address, depth + 2, "return;");
                        }
                        else Line(branch, depth + 2, dest == exit ? "break;" : Go(dest));
                        tree.End();
                    });
                    pc = taken ? no : yes;
                    continue;
                }
                var join = post[pc].Where(x => x != b.Start).Min();
                bool invert = yes == join;
                plan.Add(() => tree.BeginIf(branch, invert ? $"!({armCondition})" : armCondition!));
                if (!Path(invert ? no : yes, join)) return false;
                if (!invert && no != join)
                {
                    plan.Add(tree.Else);
                    if (!Path(no, join)) return false;
                }
                plan.Add(tree.End);
                pc = join;
            }
            return true;
        }
        if (!Path(header.Start, exit) || visited.Count != region.Count) return false;
        nested.UnionWith(visited);
        nested.Add(entry);
        if (early != null) { nested.Add(early.Start); nested.Add(cleanup!.Start); }
        string cursor = readable.Rename(update.Address, iv.Text);
        var range=readable.Advanced ? readable.Range(tree,guard,header,region,graph,iv.Text,bound.Text,stride,update.Address,cursor):null;
        string increment = stride switch { 1 => cursor + "++", -1 => cursor + "--", _ => cursor + (stride < 0 ? " -= " : " += ") + Math.Abs(stride) };
        if (hit != null)
        {
            nested.Add(hit.Start);
            nested.Add(exit);
            Line(exit, depth, readable.Lines[exit]);
        }
        tree.BeginLoop(guard.Body[^1].Address);
        hiddenUpdate = update.Address;
        foreach (var action in plan) action();
        hiddenUpdate = null;
        tree.EndLoop(latch.Body[^1].Address, $"{cursor} != {bound.Text}", increment,range);
        induction.Add(new { header = Hex(header.Start), latch = Hex(latch.Start), stride,range, blocks = region.Count });
        loops++;
        readable.Regions.Structured++;
        if (hit != null && nested.Add(normal.Next[0])) Body(blocks[normal.Next[0]], depth);
        else if (incoming[exit] == 2 && nested.Add(exit)) Body(blocks[exit], depth);
        else Line(latch.Body[^1].Address, depth, Go(exit));
        return true;
    }
}

sealed partial class Readable
{
    public bool Invariant(ulong before, ulong after, Psychokinesis.Engine.OperandView bound) =>
        bound.Kind == "imm" || Id(before, bound.Text) is { Length: > 0 } id && id == Id(after, bound.Text);
}
