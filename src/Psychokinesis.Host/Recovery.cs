using static Wire;
sealed partial class StatementTree
{
    record Scope(ulong Begin, string Name, List<Stmt> Body, ulong End, string Cleanup) : Stmt(Begin);

    void Recover(Readable analysis)
    {
        void Note(string kind, ulong pc) => analysis.Rewrites.Add(new { kind, site = Hex(pc) });
        // A diamond consisting only of pure assignments to coalesced locals.
        // Freeze the condition once if both ABI arguments depend on it.
        bool Diamond(List<Stmt> list, int i, If branch)
        {
            if (branch.Yes.Count is < 1 or > 4 || branch.Yes.Count != branch.No.Count ||
                branch.Yes.Concat(branch.No).Any(n => n is not Native) || analysis.HasNameMap(branch.Pc)) return false;
            var yes = branch.Yes;
            var no = branch.No;
            var names = yes.Select(n => analysis.MergeTarget(n.Pc)).ToArray();
            if (names.Any(n => n == null) || names.Distinct().Count() != names.Length ||
               !names.SequenceEqual(no.Select(n => analysis.MergeTarget(n.Pc)))) return false;
            var values = yes.Concat(no).Select(n => analysis.PureSource(n.Pc)).ToArray();
            if (values.Any(n => n == null)) return false;
            var test = "select_" + branch.Pc.ToString("x");
            List<Stmt> output = [new Assign(branch.Pc, new Hir.Atom("bool " + test), branch.Condition)];
            for (int k = 0; k < names.Length; k++)
                output.Add(new Assign(yes[k].Pc, new Hir.Atom(names[k]!),
                    new Hir.Select(new Hir.Atom(test, 1), values[k]!, values[k + names.Length]!)));
            list.RemoveAt(i);
            list.InsertRange(i, output);
            Note("phi select", branch.Pc);
            return true;
        }
        // Fuse a length guard and a comparison only if both short-circuit
        // exits write the same lowered bool and leave the same loop.
        bool Fuse(List<Stmt> list, int i, If branch)
        {
            if (i + 2 != list.Count || list[i + 1] is not If { Yes: [Assign hit, ExitLoop], No: [] } finish ||
               branch.Yes is not [If { Yes: [Assign early, ExitLoop], No: [] } guard, Native second, Assign first,
                    Assign { Value: Hir.Call call } invoke, Assign { Value: Hir.Predicate eq } flag] ||
               branch.No is not [Native add, Assign { Value: Hir.Predicate other } alt] ||
               !analysis.Sum(add.Pc) || flag.Target != alt.Target ||
               !analysis.FlagJoins.TryGetValue(finish.Pc, out var flagName) || flag.Target != new Hir.Atom(flagName) ||
               early.Target != hit.Target || early.Value != hit.Value || !analysis.BooleanWrites.ContainsKey(hit.Pc) ||
               first.Value is not Hir.Cast { Input: Hir.Member } || !analysis.PointerLoad(second.Pc) ||
               !analysis.CompareCalls.Contains(invoke.Pc) || !analysis.ZeroReturn(flag.Pc) ||
               !analysis.ComparesLengths(branch.Pc)) return false;
            var compare = call with { Arguments = [first.Value, analysis.LoadSource(second.Pc), new Hir.Atom("...")] };
            var match = new Hir.Predicate(guard.Condition, HirOp.Either, eq with { Left = new Hir.Cast(compare, 32) });
            var sum = new Hir.Binary(new Hir.Atom("eax", 32), HirOp.Add, new Hir.Atom("ecx", 32), 32);
            var combined = new Hir.Select(branch.Condition, match, other with { Left = sum });
            list[i] = finish with { Condition = combined };
            list.RemoveAt(i + 1);
            root.RemoveAll(n => n is Declaration d && d.Name == flagName);
            Note("short circuit flag join", branch.Pc);
            return true;
        }
        void Visit(List<Stmt> body)
        {
            foreach (var stmt in body.ToArray())
            {
                if (stmt is If b) { Visit(b.Yes); Visit(b.No); }
                if (stmt is Loop l) Visit(l.Body);
            }
            for (int i = 0; i < body.Count; i++)
            {
                if (body[i] is not If branch) continue;
                if (Fuse(body, i, branch) || Diamond(body, i, branch)) continue;
                if (branch is { Yes: [If { No: [] } inner], No: [] } && !analysis.HasNameMap(inner.Pc) && !analysis.HasNameMap(branch.Pc))
                {
                    body[i] = new If(branch.Pc, new Hir.Predicate(branch.Condition, HirOp.Both, inner.Condition), inner.Yes, []);
                    Note("short circuit and", branch.Pc);
                }
            }
            // End a temporary's lexical scope where its sole guarded
            // cleanup occurs. Keep escaped objects and reused storage explicit.
            foreach (var life in analysis.Lifetimes.Where(x => !x.Reused && x.Ends.Length == 1))
            {
                int begin = body.FindIndex(s => s.Pc == life.Start && s is Assign or Invoke);
                if (begin < 0) continue;
                int load = body.FindIndex(begin, s => s is Native && analysis.DataLoad(s.Pc, life.Name));
                if (load < begin || load + 1 >= body.Count || body.Skip(begin).Take(load - begin).Any(s => s is not (Assign or Invoke or Native))) continue;
                var release = body[load + 1];
                var end = life.Ends[0];
                bool direct = release is Release { Guarded: true } && release.Pc == end;
                bool guarded = release is If { Yes: [Native free], No: [], Inverted: true } check &&
                    analysis.IsZeroGuard(check.Pc, B2R2.FrontEnd.Intel.Register.RCX) && free.Pc == end && analysis.IsRelease(end);
                if (!direct && !(guarded && analysis.UnusedResult(end))) continue;
                var content = body.GetRange(begin, load - begin);
                if (content.Count == 0) continue;
                // Keep raw storage declared outside. A scope describes the
                // lifetime of this generation, not ownership of the stack slot.
                body.RemoveRange(begin, load + 2 - begin);
                body.Insert(begin, new Scope(life.Start, life.Name, content, end, $"release_if_nonnull({life.Name}.Data) @ {Hex(end)}"));
                Note("temporary scope", life.Start);
            }
        }
        Visit(root);
    }
}
