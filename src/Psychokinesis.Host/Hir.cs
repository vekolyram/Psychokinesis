using Psychokinesis.Engine;
using Opcode = B2R2.FrontEnd.Intel.Opcode;
using RegId = B2R2.FrontEnd.Intel.Register;

enum Relation { Eq, Ne, Below, AboveEq, BelowEq, Above, Less, GreaterEq, LessEq, Greater }
enum HirOp { Add, Sub, And, Or, Xor, Eq, Ne, Both, Either }

// Typed expression nodes. A load remains at the call site, never duplicated.
abstract record Hir(int Bits)
{
    public abstract string Emit();
    public static HirOp? Arithmetic(Opcode op) => op switch
    {
        Opcode.ADD => HirOp.Add,
        Opcode.SUB => HirOp.Sub,
        Opcode.AND => HirOp.And,
        Opcode.OR => HirOp.Or,
        Opcode.XOR => HirOp.Xor,
        _ => null
    };
    static string Print(HirOp op) => op switch
    {
        HirOp.Add => "+",
        HirOp.Sub => "-",
        HirOp.And => "&",
        HirOp.Or => "|",
        HirOp.Xor => "^",
        HirOp.Eq => "==",
        HirOp.Ne => "!=",
        HirOp.Both => "&&",
        HirOp.Either => "||",
        _ => throw new ArgumentOutOfRangeException(nameof(op))
    };
    public record Integer(long Value, int Width, bool Hex = false) : Hir(Width)
    {
        public override string Emit() => !Hex ? Value.ToString() : Value < 0 ? $"-0x{-Value:x}" : $"0x{Value:x}";
    }
    public int Cost => this switch
    {
        Call c => 3 + c.Arguments.Sum(a=>a.Cost),
        Load l => 3 + l.Base.Cost,
        Binary b => 1 + b.Left.Cost + b.Right.Cost,
        Cast c => c.Input.Cost + (c.Bits == c.Input.Bits ? 0 : 1),
        Compare c => 1 + c.Left.Cost + c.Right.Cost,
        Not n => 1 + n.Input.Cost,
        Predicate p => 1 + p.Left.Cost + p.Right.Cost,
        Member m => 1 + m.Object.Cost,
        Select s => 2 + s.Test.Cost + s.Yes.Cost + s.No.Cost,
        _ => 1
    };
    public record Atom(string Text, int Width = 64) : Hir(Width)
    {
        public override string Emit() => Text;
    }
    public record Not(Hir Input) : Hir(1)
    {
        public override string Emit() => $"!({Input.Emit()})";
    }
    public record Compare(Hir Left, Relation Test, Hir Right, bool Mask = false) : Hir(1)
    {
        public override string Emit()
        {
            string a = Left.Emit(), b = Right.Emit();
            if (Mask) { a = $"({a} & {b})"; b = "0"; }
            return Test switch
            {
                Relation.Eq => $"{a} == {b}",
                Relation.Ne => $"{a} != {b}",
                Relation.Below => $"unsigned({a}) < unsigned({b})",
                Relation.AboveEq => $"unsigned({a}) >= unsigned({b})",
                Relation.BelowEq => $"unsigned({a}) <= unsigned({b})",
                Relation.Above => $"unsigned({a}) > unsigned({b})",
                Relation.Less => $"signed({a}) < signed({b})",
                Relation.GreaterEq => $"signed({a}) >= signed({b})",
                Relation.LessEq => $"signed({a}) <= signed({b})",
                Relation.Greater => $"signed({a}) > signed({b})",
                _ => throw new ArgumentOutOfRangeException()
            };
        }
    }
    public static Relation? RelationOf(Opcode consumer) => consumer switch
    {
        Opcode.JE or Opcode.JZ or
        Opcode.SETE or Opcode.SETZ or
        Opcode.CMOVE or Opcode.CMOVZ => Relation.Eq,
        Opcode.JNE or Opcode.JNZ or
        Opcode.SETNE or Opcode.SETNZ or
        Opcode.CMOVNE or Opcode.CMOVNZ => Relation.Ne,
        Opcode.JB or Opcode.JC or Opcode.JNAE or
        Opcode.SETB or Opcode.SETC or Opcode.SETNAE or
        Opcode.CMOVB or Opcode.CMOVC or Opcode.CMOVNAE => Relation.Below,
        Opcode.JNB or Opcode.JNC or Opcode.JAE or
        Opcode.SETNB or Opcode.SETNC or Opcode.SETAE or
        Opcode.CMOVNB or Opcode.CMOVNC or Opcode.CMOVAE => Relation.AboveEq,
        Opcode.JBE or Opcode.JNA or
        Opcode.SETBE or Opcode.SETNA or
        Opcode.CMOVBE or Opcode.CMOVNA => Relation.BelowEq,
        Opcode.JA or Opcode.JNBE or
        Opcode.SETA or Opcode.SETNBE or
        Opcode.CMOVA or Opcode.CMOVNBE => Relation.Above,
        Opcode.JL or Opcode.JNGE or
        Opcode.SETL or Opcode.SETNGE or
        Opcode.CMOVL or Opcode.CMOVNGE => Relation.Less,
        Opcode.JGE or Opcode.JNL or
        Opcode.SETGE or Opcode.SETNL or
        Opcode.CMOVGE or Opcode.CMOVNL => Relation.GreaterEq,
        Opcode.JLE or Opcode.JNG or
        Opcode.SETLE or Opcode.SETNG or
        Opcode.CMOVLE or Opcode.CMOVNG => Relation.LessEq,
        Opcode.JG or Opcode.JNLE or
        Opcode.SETG or Opcode.SETNLE or
        Opcode.CMOVG or Opcode.CMOVNLE => Relation.Greater,
        _ => null
    };
    public static Hir? Condition(NativeView v, Opcode consumer, Func<OperandView, Hir> value)
    {
        if (!v.Plain || v.Args is not [var x, var y] || RelationOf(consumer) is not { } test) return null;
        if (v.Opcode == Opcode.CMP) return new Compare(value(x), test, value(y));
        if (v.Opcode != Opcode.TEST || test is not (Relation.Eq or Relation.Ne)) return null;
        return x.Tag == OperandClass.Register && y.Tag == OperandClass.Register && x.Register == y.Register
            ? new Compare(value(x), test, new Integer(0, x.Bits))
            : new Compare(value(x), test, value(y), true);
    }
    public record Boolean(bool Value) : Hir(1) { public override string Emit() => Value ? "true" : "false"; }
    public record Load(Hir Base, long Offset, int Width) : Hir(Width)
    {
        public override string Emit() => $"u{Bits}[{Base.Emit()}{Delta(Offset)}]";
    }
    static string Delta(long n) => n == 0 ? "" : n > 0 ? $" + 0x{n:x}" : $" - 0x{-n:x}";
    public record Binary(Hir Left, HirOp Op, Hir Right, int Width) : Hir(Width)
    {
        public override string Emit() => $"u{Bits}({Left.Emit()} {Print(Op)} {Right.Emit()})";
    }
    public record Cast(Hir Input, int Width) : Hir(Width)
    {
        public override string Emit() => Input.Bits == Bits ? Input.Emit() : $"u{Bits}({Input.Emit()})";
    }
    public record Predicate(Hir Left, HirOp Op, Hir Right) : Hir(1)
    {
        public override string Emit() => $"({Left.Emit()} {Print(Op)} {Right.Emit()})";
    }
    public record Member(Hir Object, string Field, int Width) : Hir(Width)
    {
        public override string Emit() => Object.Emit() + "." + Field;
    }
    public record Select(Hir Test, Hir Yes, Hir No) : Hir(Yes.Bits)
    {
        public override string Emit() => $"({Test.Emit()}) ? {Yes.Emit()} : {No.Emit()}";
    }
    public record Call(string Name, Hir[] Arguments) : Hir(64)
    {
        public override string Emit() => Name + "(" + string.Join(", ", Arguments.Select(a => a.Emit())) + ")";
    }
    public record Summary(string Kind, Hir Value, int Instructions);
    public static Hir Reduce(Hir value)
    {
        if (value is not Binary { Right: Integer r } b) return value;
        var left=Reduce(b.Left);
        long Wrap(long x)=>b.Bits==32 ? unchecked((int)x) : x;
        long Combine(long x,long y)=>Wrap(b.Op switch {
            HirOp.Add=>unchecked(x+y), HirOp.Sub=>unchecked(x-y), HirOp.And=>x&y,
            HirOp.Or=>x|y, HirOp.Xor=>x^y, _=>throw new InvalidOperationException() });
        if(left is Integer a)return new Integer(Combine(a.Value,r.Value),b.Bits,true);
        long k=Wrap(r.Value);
        if(left is Binary { Right: Integer prev } p && p.Bits==b.Bits &&
           (p.Op==b.Op || (p.Op is HirOp.Add or HirOp.Sub && b.Op is HirOp.Add or HirOp.Sub)))
        {
            k=b.Op is HirOp.Add or HirOp.Sub
                ? Wrap(unchecked((p.Op==b.Op ? prev.Value : -prev.Value)+k)) : Combine(prev.Value,k);
            left=p.Left;
        }
        if(k==(b.Op==HirOp.And ? -1 : 0))return left;
        return b with { Left=left, Right=new Integer(k,b.Bits,true) };
    }
    // A single accumulator, no control transfers or writes outside RAX.
    public static Summary? Leaf(Image image, ulong entry, string arg)
    {
        if (image.Find(entry)?.Execute != true) return null;
        Hir? value = null;
        bool load = false;
        ulong pc = entry;
        var end = image.FunctionRange(entry)?.End;
        for (int k = 0; k < 48; k++)
        {
            if (pc >= end) return null;
            var i = image.Decode(pc, lift: false);
            var v = i.Native();
            pc += i.Length;
            if (!v.Plain || pc > end) return null;
            if (i.IsReturn && v.Opcode == Opcode.RET && v.Args.Length == 0 && value != null)
                return new(load ? "getter" : value is Integer or Atom ? "constant or alias" : "scalar", value, k + 1);
            if (v.Opcode == Opcode.NOP) continue;
            if (v.Args is not [{ Tag: OperandClass.Register, Register: RegId.RAX or RegId.EAX } d, var src]) return null;
            int bits = d.Register == RegId.RAX ? 64 : 32;
            if (value == null)
            {
                if (v.Opcode == Opcode.XOR && src.Tag == OperandClass.Register && src.Register == d.Register) value = new Integer(0, bits);
                else if (v.Opcode == Opcode.MOV && src.Tag == OperandClass.Constant) value = new Integer(src.Displacement, bits, true);
                else if (v.Opcode == Opcode.MOV && src.Tag == OperandClass.Register && src.Register is RegId.RCX or RegId.ECX) value = new Cast(new Atom(arg), bits);
                else if (v.Opcode is Opcode.MOV or Opcode.MOVZX && src is { Tag: OperandClass.Memory, Register: RegId.RCX, Indexed: false })
                {
                    value = new Cast(new Load(new Atom(arg), src.Displacement, src.Bits), bits);
                    load = true;
                }
                else return null;
            }
            else
            {
                if (Arithmetic(v.Opcode) is not { } op || src.Tag != OperandClass.Constant || bits != value.Bits) return null;
                if (src.Displacement == 0 && op is HirOp.Add or HirOp.Sub or HirOp.Or or HirOp.Xor) continue;
                if (value is Integer { Value: 0 } && op is HirOp.Add or HirOp.Or or HirOp.Xor && src.Displacement >= 0)
                { value = new Integer(src.Displacement, bits, true); continue; }
                value = new Binary(value, op, new Integer(src.Displacement, bits, true), bits);
            }
        }
        return null;
    }
}
