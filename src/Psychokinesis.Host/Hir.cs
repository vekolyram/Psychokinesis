using Psychokinesis.Engine;

// Typed expression nodes. A load remains at the call site, never duplicated.
abstract record Hir(int Bits)
{
    public abstract string Emit();
    public record Atom(string Text, int Width = 64) : Hir(Width)
    {
        public override string Emit() => Text;
    }
    public record Load(Hir Base, long Offset, int Width) : Hir(Width)
    {
        public override string Emit() => $"u{Bits}[{Base.Emit()}{Delta(Offset)}]";
    }
    static string Delta(long n) => n == 0 ? "" : n > 0 ? $" + 0x{n:x}" : $" - 0x{-n:x}";
    public record Binary(Hir Left, string Op, Hir Right, int Width) : Hir(Width)
    {
        public override string Emit() => $"u{Bits}({Left.Emit()} {Op} {Right.Emit()})";
    }
    public record Cast(Hir Input, int Width) : Hir(Width)
    {
        public override string Emit() => Input.Bits == Bits ? Input.Emit() : $"u{Bits}({Input.Emit()})";
    }
    public record Select(Hir Test, Hir Yes, Hir No) : Hir(Yes.Bits)
    {
        public override string Emit() => $"({Test.Emit()}) ? {Yes.Emit()} : {No.Emit()}";
    }
    public record Summary(string Kind, Hir Value, int Instructions);
    // A single accumulator, no control transfers or writes outside RAX.
    public static Summary? Leaf(Image image, ulong entry, string arg)
    {
        if (image.Find(entry)?.Execute != true) return null;
        Hir? value = null;
        bool load = false;
        ulong pc = entry;
        var end = image.FunctionRange(entry)?.End;
        for (int k = 0; k < 6; k++)
        {
            if (pc >= end) return null;
            var i = image.Decode(pc, lift: false);
            var v = i.Native();
            pc += i.Length;
            if (!v.Plain || pc > end) return null;
            if (i.IsReturn && v.Op is "RET" or "RETNear" or "RETNEAR" && v.Args.Length == 0 && value != null)
                return new(load ? "getter" : value is Atom ? "constant or alias" : "scalar", value, k + 1);
            if (v.Args is not [{ Text: "rax" or "eax" } d, var src]) return null;
            int bits = d.Text == "rax" ? 64 : 32;
            if (value == null)
            {
                if (v.Op == "XOR" && src.Text == d.Text) value = new Atom("0", bits);
                else if (v.Op == "MOV" && src.Kind == "imm") value = new Atom(src.Text, bits);
                else if (v.Op == "MOV" && src.Text is "rcx" or "ecx") value = new Cast(new Atom(arg), bits);
                else if (v.Op is "MOV" or "MOVZX" && src is { Kind: "mem", BaseReg: "rcx", Indexed: false })
                {
                    value = new Cast(new Load(new Atom(arg), src.Displacement, src.Bits), bits);
                    load = true;
                }
                else return null;
            }
            else
            {
                var op = v.Op switch { "ADD" => "+", "SUB" => "-", "AND" => "&", "OR" => "|", "XOR" => "^", _ => null };
                if (op == null || src.Kind != "imm" || bits != value.Bits) return null;
                value = new Binary(value, op, new Atom(src.Text, bits), bits);
            }
        }
        return null;
    }
}
