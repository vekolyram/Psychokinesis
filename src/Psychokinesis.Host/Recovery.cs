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
                branch.Yes.Concat(branch.No).Any(n => n is not Assign { Value: Hir.Atom })) return false;
            var yes = branch.Yes.Cast<Assign>().ToArray();
            var no = branch.No.Cast<Assign>().ToArray();
            var names = yes.Select(s => analysis.Rename(s.Pc, s.Target.Emit())).ToArray();
            if (analysis.Rename(branch.Pc, branch.Condition.Emit()) != branch.Condition.Emit() || !names.All(n => n.StartsWith("value_")) || names.Distinct().Count() != names.Length ||
                !names.SequenceEqual(no.Select(s => analysis.Rename(s.Pc, s.Target.Emit())))) return false;
            var values = yes.Concat(no).Select(s => analysis.Rename(s.Pc, s.Value.Emit())).ToArray();
            if (values.Any(t => t.Contains('[') || t.Contains('(') || t.Contains('=') || names.Any(n => t.Contains(n)))) return false;
            var test = "select_" + branch.Pc.ToString("x");
            List<Stmt> output = [new Assign(branch.Pc, new Hir.Atom("bool " + test), branch.Condition)];
            for (int k = 0; k < names.Length; k++)
                output.Add(new Assign(yes[k].Pc, new Hir.Atom(names[k]),
                    new Hir.Select(new Hir.Atom(test, 1), new Hir.Atom(values[k]), new Hir.Atom(values[k + names.Length]))));
            list.RemoveAt(i);
            list.InsertRange(i, output);
            Note("phi select", branch.Pc);
            return true;
        }
        // Fuse a length guard and a comparison only if both short-circuit
        // exits write the same lowered bool and leave the same loop.
        bool Fuse(List<Stmt> list, int i, If branch)
        {
            if (i + 2 != list.Count || list[i + 1] is not If { Yes: [Assign hit, Raw { Text: "break;" }], No: [] } finish ||
               branch.Yes is not [If { Yes: [Assign early, Raw { Text: "break;" }], No: [] } guard, Assign second, Assign first,
                    Assign { Value: Hir.Call call } invoke, Assign { Value: Hir.Predicate eq } flag] ||
               branch.No is not [Raw { Text: "eax += ecx;" }, Assign { Value: Hir.Predicate other } alt] ||
               flag.Target.Emit() != alt.Target.Emit() || flag.Target.Emit() != finish.Condition.Emit() ||
               !flag.Target.Emit().StartsWith("equal_") || early.Target != hit.Target || early.Value != hit.Value ||
               !hit.Target.Emit().StartsWith("matched_") || first.Target.Emit() != "rcx" || second.Target.Emit() != "rdx" ||
               first.Value is not Hir.Cast { Input: Hir.Member { Field: "Data" } } || !second.Value.Emit().EndsWith("->Data") ||
               call.Arguments is not [Hir.Atom { Text: "rcx" }, Hir.Atom { Text: "rdx" }, Hir.Atom { Text: "..." }] ||
               !call.Name.StartsWith("compare_utf16_") || !invoke.Target.Emit().StartsWith("rax = result_") ||
               eq.Emit() != "(eax == 0)" || other.Left.Emit() != "eax" || other.Op != "==" ||
               branch.Condition.Emit() != "eax == ecx") return false;
            var compare = call with { Arguments = [first.Value, second.Value, new Hir.Atom("...")] };
            var match = new Hir.Predicate(guard.Condition, "||", eq with { Left = new Hir.Cast(compare, 32) });
            var sum = new Hir.Binary(new Hir.Atom("eax", 32), "+", new Hir.Atom("ecx", 32), 32);
            var combined = new Hir.Select(branch.Condition, match, other with { Left = sum });
            list[i] = finish with { Condition = combined };
            list.RemoveAt(i + 1);
            root.RemoveAll(n => n is Raw r && r.Text == "bool " + flag.Target.Emit() + ";");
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
                if (branch is { Yes: [If { No: [] } inner], No: [] } && analysis.Rename(inner.Pc, inner.Condition.Emit()) == inner.Condition.Emit() && analysis.Rename(branch.Pc, inner.Condition.Emit()) == inner.Condition.Emit())
                {
                    body[i] = new If(branch.Pc, new Hir.Predicate(branch.Condition, "&&", inner.Condition), inner.Yes, []);
                    Note("short circuit and", branch.Pc);
                }
            }
            // End a temporary's lexical scope where its sole guarded
            // cleanup occurs. Keep escaped objects and reused storage explicit.
            foreach (var life in analysis.Lifetimes.Where(x => !x.Reused && x.Ends.Length == 1))
            {
                int begin = body.FindIndex(s => s.Pc == life.Start && s is Assign or Invoke);
                if (begin < 0) continue;
                int load = body.FindIndex(begin, s => s is Assign a && a.Target.Emit() == "rcx" && a.Value.Emit() == life.Name + ".Data");
                if (load < begin || load + 1 >= body.Count || body.Skip(begin).Take(load - begin).Any(s => s is not (Assign or Invoke))) continue;
                var release = body[load + 1];
                var end = life.Ends[0];
                bool direct = release is Raw raw && raw.Pc == end && raw.Text.StartsWith("release_if_nonnull(rcx);");
                bool guarded = release is If { Yes: [Raw free], No: [] } check && check.Condition.Emit() == "!(rcx == 0)" &&
                    free.Pc == end && free.Text.Contains("release_storage(rcx,");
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
