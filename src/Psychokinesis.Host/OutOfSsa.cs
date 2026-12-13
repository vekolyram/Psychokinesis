using static Wire;
using static Ssa;

// The low-level view keeps copies on edges, so critical edges need no
// unconditional writes. Each "parallel" row reads the old values atomically.
static class OutOfSsa
{
    public static IEnumerable<object> Rows(ControlFlow.Graph g, Ssa.Analysis a, CancellationToken ct)
    {
        var code = g.Blocks.SelectMany(b => b.Body).ToArray();
        var moves = new Dictionary<ulong, (string Dest, string Source)>();
        var ids = a.Phis.SelectMany(p => p.Incoming.Values.Append(p.Id)).ToHashSet();
        foreach (var i in code)
        {
            var e = a.Effects[i.Address];
            if (e.Opaque || i.Native() is not { Plain: true, Op: "MOV", Width: 64, Args: [{ Kind: "reg" } d, { Kind: "reg" } s] } ||
                e.Writes is not [var dest] || e.Reads is not [var src] ||
                dest != d.Text.ToUpperInvariant() || src != s.Text.ToUpperInvariant() || dest == "RSP" || src == "RSP") continue;
            string x = Def(i.Address, dest), y = a.Uses[i.Address][0];
            moves[i.Address] = (x, y);
            ids.Add(x); ids.Add(y);
        }
        var points = LivePoints.Compute(g, a, a.Phis, ids, ct);
        var group = ids.ToDictionary(id => id, id => new HashSet<string> { id });
        var names = ids.ToDictionary(id => id, id => id.Replace(".phi_", ".join_"));
        string Name(string id) => names.GetValueOrDefault(id, id);
        // Never combine distinct ABI inputs. Reject overlaps including values
        // live through a definition even when the new value is dead.
        void Join(string x, string y)
        {
            if (group[x] == group[y] || points[x].Overlaps(points[y]) || points[x].Count == 0 || points[y].Count == 0) return;
            if (Name(x).EndsWith(".in") && Name(y).EndsWith(".in")) return;
            if (group[x].Count < group[y].Count) (x, y) = (y, x);
            string label = Name(y).EndsWith(".in") ? Name(y) : Name(x);
            points[x].UnionWith(points[y]);
            group[x].UnionWith(group[y]);
            foreach (var v in group[x]) { points[v] = points[x]; group[v] = group[x]; names[v] = label; }
        }
        foreach (var p in a.Phis)
            foreach (var input in p.Incoming.Values) Join(p.Id, input);
        foreach (var m in moves.Values) Join(m.Dest, m.Source);
        var edges = a.Phis.SelectMany(p => p.Incoming.Select(pair => (p.Block, From: pair.Key, Dest: Name(p.Id), Source: Name(pair.Value))))
            .Where(t => t.Dest != t.Source).ToLookup(t => t.Block);
        foreach (var b in g.Blocks)
        {
            foreach (var edge in edges[b.Start].GroupBy(t => t.From))
                yield return new { block = Hex(b.Start), op = "parallel", from = edge.Key, copies = edge.Select(t => new { dest = t.Dest, source = t.Source }) };
            foreach (var i in b.Body)
            {
                if (moves.TryGetValue(i.Address, out var m) && Name(m.Dest) == Name(m.Source)) continue;
                var e = a.Effects[i.Address];
                yield return new
                {
                    block = Hex(b.Start),
                    va = Hex(i.Address),
                    op = i.Text,
                    uses = a.Uses[i.Address].Select(Name),
                    defs = e.Writes.Select(w => Name(Def(i.Address, w))),
                    e.Opaque,
                    successors = i == b.Body[^1] ? b.Next.Select(Hex) : null
                };
            }
        }
    }
}
