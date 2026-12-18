using System.Numerics;
using Block = ControlFlow.Block;

// Intersection over the forward / reversed CFG. Bit n is the synthetic exit.
sealed class Regions
{
    readonly Dictionary<ulong, int> index;
    readonly int[] dom, post;
    public int Structured;
    public Regions(ControlFlow.Graph g, CancellationToken ct)
    {
        int n = g.Blocks.Count;
        index = g.Blocks.Select((b, i) => (b.Start, i)).ToDictionary();
        var next = g.Blocks.Select(b => b.Next.Select(x => index.GetValueOrDefault(x, n)).DefaultIfEmpty(n).Distinct().ToArray()).Append(Array.Empty<int>()).ToArray();
        var prev = Enumerable.Range(0, n + 1).Select(_ => new List<int>()).ToArray();
        for (int i = 0; i < n; i++) foreach (int j in next[i]) prev[j].Add(i);
        int[] Tree(int root, IEnumerable<int>[] inputs, IEnumerable<int>[] outputs)
        {
            var reachable = new HashSet<int>();
            var work = new Stack<int>();
            work.Push(root);
            while (work.TryPop(out int i)) if (reachable.Add(i)) foreach (int j in outputs[i]) work.Push(j);
            var full = (BigInteger.One << (n + 1)) - 1;
            var sets = Enumerable.Repeat(full, n + 1).ToArray();
            sets[root] = BigInteger.One << root;
            bool changed;
            do
            {
                ct.ThrowIfCancellationRequested();
                changed = false;
                foreach (int i in reachable)
                {
                    if (i == root) continue;
                    BigInteger x = full;
                    foreach (int j in inputs[i]) x &= reachable.Contains(j) ? sets[j] : BigInteger.Zero;
                    x |= BigInteger.One << i;
                    if (x != sets[i]) { sets[i] = x; changed = true; }
                }
            } while (changed);
            var parents = Enumerable.Repeat(-1, n + 1).ToArray();
            foreach (int i in reachable)
            {
                var strict = sets[i] ^ (BigInteger.One << i);
                foreach (int j in reachable) if (sets[j] == strict) { parents[i] = j; break; }
            }
            return parents;
        }
        dom = Tree(0, prev, next);
        post = Tree(n, next, prev);
    }
    public bool Dominates(ulong before, ulong after)
    {
        int target=index[before];
        for(int b=index[after];b>=0;b=dom[b])
            if(b==target)return true;
        return false;
    }
    public bool Region(ulong head, ulong arm, ulong join) =>
        index.TryGetValue(join, out var j) && dom[index[arm]] == index[head] && post[index[head]] == j && post[index[arm]] == j;
    public object Report => new { dominators = dom.Count(x => x >= 0), postDominators = post.Count(x => x >= 0), structured = Structured };
}
