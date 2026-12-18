namespace Psychokinesis.Engine

open System
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.BinIR
open B2R2.BinIR.LowUIR

// Unknown bits never become concrete simply because their backing bits are zero.
[<CLIMutable>]
type Word =
  { Bits: int
    Value: uint64
    Known: uint64
    Source: int
    Formula: string }
  static member Mask n =
    if n < 1 || n > 64 then invalidOp "UnsupportedWidth"
    UInt64.MaxValue >>> (64-n)
  member x.Concrete = x.Known = Word.Mask x.Bits
  member x.Require() =
    if not x.Concrete then invalidOp "SymbolicAddress"
    x.Value

type IState =
  abstract Get: string * int -> Word
  abstract Put: string * Word -> unit
  abstract Load: uint64 * int -> Word
  abstract Store: uint64 * Word -> unit
  abstract Choose: Word * string -> bool
  abstract Fresh: int -> Word

module private Eval =
  let mask (n:int) = Word.Mask n
  let word (n:int) v k src (s:string) =
    let k = k &&& mask n
    let name = if s.Length > 240 then "" else s
    { Bits=n; Value=v &&& k; Known=k; Source=src; Formula=name }
  let number n v src = word n v (mask n) src ""
  let inline width (n:RegType) = int n
  let signed n (v:uint64) = (int64 (v <<< (64-n))) >>> (64-n)
  let repr (a:Word) = if a.Concrete then $"{a.Bits}:{a.Value:x}" else a.Formula
  let combine op a b =
    let l,r = repr a,repr b
    if l="" || r="" then "" else $"({l} {op} {r})"
  let unary op a =
    if a.Formula="" then "" else $"{op}({a.Formula})"
  let identical a b =
    a.Bits=b.Bits && a.Formula<>"" && a.Formula=b.Formula && a.Known=b.Known && a.Value=b.Value

  let binary op n a b =
    let x,y = a.Value,b.Value
    let src = a.Source ||| b.Source
    let full v = number n v src
    let part v k = word n v k src (combine op a b)
    match op with
    | BinOpType.AND -> part (x &&& y) ((a.Known &&& b.Known) ||| (a.Known ^^^ x) ||| (b.Known ^^^ y))
    | BinOpType.OR -> part (x ||| y) ((a.Known &&& b.Known) ||| x ||| y)
    | BinOpType.XOR when identical a b -> full 0UL
    | BinOpType.XOR -> part (x ^^^ y) (a.Known &&& b.Known)
    | BinOpType.CONCAT -> part ((x <<< b.Bits) ||| y) ((a.Known <<< b.Bits) ||| b.Known)
    | BinOpType.SUB when identical a b -> full 0UL
    | BinOpType.SUB | BinOpType.ADD when b.Concrete && y=0UL -> { a with Source=src }
    | BinOpType.ADD | BinOpType.SUB | BinOpType.MUL | BinOpType.SHL
    | BinOpType.SHR | BinOpType.SAR when not (a.Concrete && b.Concrete) -> part 0UL 0UL
    | BinOpType.ADD -> full (x+y)
    | BinOpType.SUB -> full (x-y)
    | BinOpType.MUL -> full (x*y)
    | BinOpType.SHL -> full (if y>=uint64 n then 0UL else x <<< int y)
    | BinOpType.SHR -> full (if y>=uint64 n then 0UL else x >>> int y)
    | BinOpType.SAR -> full (uint64 (signed n x >>> int (min 63UL y)))
    | BinOpType.DIV | BinOpType.MOD | BinOpType.SDIV | BinOpType.SMOD ->
      if not (a.Concrete && b.Concrete) || y=0UL then invalidOp "DivisionTrap"
      match op with
      | BinOpType.DIV -> full (x/y)
      | BinOpType.MOD -> full (x%y)
      | BinOpType.SDIV -> full (uint64 (signed n x / signed n y))
      | _ -> full (uint64 (signed n x % signed n y))
    | _ -> invalidOp "UnsupportedOperator"

  let relation op a b =
    let src = a.Source ||| b.Source
    let certain x = number 1 (if x then 1UL else 0UL) src
    let unknown () = word 1 0UL 0UL src (combine op a b)
    let bounds v sign =
      let flip = if sign then 1UL <<< (v.Bits-1) else 0UL
      let lo = (v.Value ^^^ flip) &&& v.Known
      lo, lo ||| (mask v.Bits ^^^ v.Known)
    let lt x y sign invert =
      let l,h = bounds x sign
      let l2,h2 = bounds y sign
      if h<l2 then certain (not invert)
      elif l>=h2 || identical x y then certain invert
      else unknown()
    match op with
    | RelOpType.EQ | RelOpType.NEQ ->
      let eq = op=RelOpType.EQ
      if (a.Value ^^^ b.Value) &&& a.Known &&& b.Known <> 0UL then certain (not eq)
      elif (a.Concrete && b.Concrete) || identical a b then certain eq
      else unknown()
    | RelOpType.LT | RelOpType.SLT -> lt a b (op=RelOpType.SLT) false
    | RelOpType.LE | RelOpType.SLE -> lt b a (op=RelOpType.SLE) true
    | RelOpType.GT | RelOpType.SGT -> lt b a (op=RelOpType.SGT) false
    | RelOpType.GE | RelOpType.SGE -> lt a b (op=RelOpType.SGE) true
    | _ -> invalidOp "UnsupportedRelation"

  let rec eval (s:IState) pc e =
    let get = eval s pc
    match e with
    | Expr.Num(v,_) -> number (width v.Length) (v.ToUInt64()) 0
    | Expr.Var(t,_,name,_) -> s.Get(name,width t)
    | Expr.TempVar(t,i,_) -> s.Get($"#{i}",width t)
    | Expr.PCVar(t,_,_) -> number (width t) pc 1
    | Expr.Undefined(t,_,_) -> s.Fresh(width t)
    | Expr.Load(Endian.Little,t,addr,_) ->
      let ptr = get addr
      let v = s.Load(ptr.Require(),width t)
      { v with Source=v.Source ||| ptr.Source }
    | Expr.BinOp(op,t,a,b,_) -> binary op (width t) (get a) (get b)
    | Expr.RelOp(op,a,b,_) -> relation op (get a) (get b)
    | Expr.UnOp(op,x,_) ->
      let a = get x
      match op with
      | UnOpType.NOT -> word a.Bits (~~~a.Value) a.Known a.Source (unary "not" a)
      | UnOpType.NEG -> binary BinOpType.SUB a.Bits (number a.Bits 0UL 0) a
      | _ -> invalidOp "UnsupportedUnary"
    | Expr.Extract(x,t,pos,_) ->
      let a = get x
      word (width t) (a.Value >>> pos) (a.Known >>> pos) a.Source (unary $"extract{pos}.{int t}" a)
    | Expr.Cast(kind,t,x,_) ->
      let a = get x
      let n = width t
      let extra = mask n &&& ~~~(mask a.Bits)
      match kind with
      | CastKind.ZeroExt -> word n a.Value (a.Known ||| extra) a.Source (unary $"z{n}" a)
      | CastKind.SignExt ->
        let extend v = uint64 (signed a.Bits v)
        word n (extend a.Value) (extend a.Known) a.Source (unary $"s{n}" a)
      | _ -> invalidOp "UnsupportedCast"
    | Expr.Ite(c,a,b,_) ->
      let cond = get c
      let v = get (if s.Choose(cond,PrettyPrinter.ToString c) then a else b)
      { v with Source=v.Source ||| cond.Source }
    | _ -> invalidOp "UnsupportedExpression"

// Typed decode for the function view. No disassembly parsing or LowUIR lift.
type OperandClass = Unknown=0 | Register=1 | Constant=2 | Memory=3

module private OperandPrint =
  open B2R2.FrontEnd.Intel
  let private names = System.Enum.GetValues<Register>() |> Seq.distinct |> Seq.map (fun r -> r, r.ToString().ToLowerInvariant()) |> dict
  let reg (r:Register) = names[r]
  let number (v:int64) = if v < 0L then $"-0x{-v:x}" else $"0x{v:x}"

// The graph stores only typed decoder data. Compatibility views format on
// demand for consumers which still use the old presentation API.
type OperandView =
  { Tag: OperandClass
    Bits: int
    Register: System.Nullable<B2R2.FrontEnd.Intel.Register>
    Index: System.Nullable<B2R2.FrontEnd.Intel.Register>
    Scale: int
    Displacement: int64
    NextPc: uint64 }
  member x.Indexed = x.Index.HasValue
  member x.Kind =
    match x.Tag with
    | OperandClass.Register -> "reg"
    | OperandClass.Constant -> "imm"
    | OperandClass.Memory -> "mem"
    | _ -> "other"
  member x.BaseReg =
    if x.Tag = OperandClass.Memory && x.Register.HasValue then OperandPrint.reg x.Register.Value else ""
  member x.RenderAddress(baseName:string) =
    let mutable address = baseName
    let mutable delta = x.Displacement
    if x.Register.HasValue && x.Register.Value = B2R2.FrontEnd.Intel.Register.RIP then
      address <- $"0x{x.NextPc + uint64 delta:x}"
      delta <- 0L
    if x.Indexed then
      if address <> "" then address <- address + " + "
      address <- address + OperandPrint.reg x.Index.Value
      if x.Scale > 1 then address <- address + $" * {x.Scale}"
    if address = "" then address <- OperandPrint.number delta
    elif delta < 0L then address <- address + " - " + OperandPrint.number (-delta)
    elif delta > 0L then address <- address + " + " + OperandPrint.number delta
    address
  member x.Text =
    match x.Tag with
    | OperandClass.Register -> OperandPrint.reg x.Register.Value
    | OperandClass.Constant -> OperandPrint.number x.Displacement
    | OperandClass.Memory -> x.RenderAddress x.BaseReg
    | _ -> "?"

type NativeView =
  { Prefixes: B2R2.FrontEnd.Intel.Prefix
    Opcode: B2R2.FrontEnd.Intel.Opcode
    Width: int
    Args: OperandView[]
    Plain: bool }
  member x.Op = x.Opcode.ToString()

module private Native =
  open B2R2.FrontEnd.Intel
  let view (i:Instruction) =
    let operand = function
      | OprReg r ->
        { Tag=OperandClass.Register; Register=System.Nullable r; Index=System.Nullable()
          Scale=0; Bits=int i.MainOperationSize; Displacement=0L; NextPc=0UL }
      | OprImm(v,t) ->
        { Tag=OperandClass.Constant; Register=System.Nullable(); Index=System.Nullable()
          Scale=0; Bits=int t; Displacement=v; NextPc=0UL }
      | OprMem(b,idx,disp,t) ->
        { Tag=OperandClass.Memory; Register=Option.toNullable b
          Index=idx |> Option.map fst |> Option.toNullable
          Scale=idx |> Option.map (snd >> int) |> Option.defaultValue 0
          Bits=int t; Displacement=defaultArg disp 0L
          NextPc=if b = Some Register.RIP then i.Address + uint64 i.Length else 0UL }
      | _ ->
        { Tag=OperandClass.Unknown; Register=System.Nullable(); Index=System.Nullable()
          Scale=0; Bits=0; Displacement=0L; NextPc=0UL }
    let args =
      match i.Operands with
      | NoOperand -> [||]
      | OneOperand a -> [|operand a|]
      | TwoOperands(a,b) -> [|operand a; operand b|]
      | ThreeOperands(a,b,c) -> [|operand a; operand b; operand c|]
      | FourOperands(a,b,c,d) -> [|operand a; operand b; operand c; operand d|]
    let special = i.Prefixes &&& (~~~Prefix.OPSIZE)
    { Prefixes=i.Prefixes; Opcode=i.Opcode; Width=int i.MainOperationSize; Args=args; Plain=special=Prefix.None }

type Instruction(ins:IInstruction, translate:unit -> Stmt[]) =
  let lifted = lazy (
    try translate(), ""
    with ex -> [||],ex.GetType().Name)
  let pseudo = lazy (Instruction.Render(ins, fst lifted.Value))
  let native = lazy (Native.view (ins :?> Intel.Instruction))
  member _.Native() = native.Value
  member _.IsLifted = lifted.IsValueCreated
  member _.Pseudo() = pseudo.Value
  member _.Address = ins.Address
  member _.Length = ins.Length
  member _.Text = ins.Disasm()
  member _.Branch = ins.IsBranch || ins.IsExit
  member _.Count = (fst lifted.Value).Length
  member _.IsCall = ins.IsCall
  member _.IsReturn = ins.IsRET
  member _.Conditional = ins.IsCondBranch
  member _.Target =
    let mutable addr = 0UL
    if ins.DirectBranchTarget(&addr) then Nullable addr else Nullable()
  member _.References =
    let mutable addresses = [||]
    if ins.MemoryDereferences(&addresses) then addresses else [||]
  member _.Indirect = ins.IsIndirectBranch
  static member private Render(ins:IInstruction, ir:Stmt[]) =
    let mutable env: Map<int,Lazy<string>> = Map.empty
    let rec render (temps:Map<int,Lazy<string>>) x =
      let fmt = render temps
      match x with
      | Expr.Num(v,_) -> $"0x{v.ToBigInt():x}"
      | Expr.Var(_,_,name,_) -> name
      | Expr.PCVar _ -> $"0x{ins.Address:x}"
      | Expr.TempVar(_,i,_) when temps.ContainsKey i -> temps[i].Value
      | Expr.Load(_,t,a,_) -> $"mem{int t}[{fmt a}]"
      | Expr.Extract(a,t,p,_) -> $"bits({fmt a}, {p}, {int t})"
      | Expr.Cast(k,t,a,_) -> $"{k}{int t}({fmt a})"
      | Expr.RelOp(k,a,b,_) -> $"({fmt a} {k} {fmt b})"
      | Expr.BinOp(k,_,a,b,_) ->
        let op =
          match k with
          | BinOpType.ADD -> "+"
          | BinOpType.SUB -> "-"
          | BinOpType.MUL -> "*"
          | BinOpType.XOR -> "^"
          | BinOpType.AND -> "&"
          | BinOpType.OR -> "|"
          | _ -> string k
        $"({fmt a} {op} {fmt b})"
      | Expr.Ite(c,a,b,_) -> $"({fmt c} ? {fmt a} : {fmt b})"
      | _ -> PrettyPrinter.ToString x
    let flags = set ["CF";"SF";"OF";"ZF";"PF";"AF"]
    let lines = ResizeArray<string>()
    for st in ir do
      let fmt = render env
      match st with
      | Stmt.Put(Expr.TempVar(_,i,_),v,_) ->
        // Expand only temporaries reachable from a displayed side effect.
        env <- env.Add(i, lazy (
          let text = fmt v
          if text.Length > 512 then PrettyPrinter.ToString v else text))
      | Stmt.Put(Expr.Var(_,_,name,_),v,_) when flags.Contains name ->
        if name="ZF" && (ins.Disasm().StartsWith("cmp ") || ins.Disasm().StartsWith("test ")) then
          lines.Add($"ZF = {fmt v}")
      | Stmt.Put(d,v,_) -> lines.Add($"{fmt d} = {fmt v}")
      | Stmt.Store(_,a,v,_) -> lines.Add($"mem[{fmt a}] = {fmt v}")
      | Stmt.InterCJmp(c,t,f,_) -> lines.Add($"if {fmt c} goto {fmt t} else goto {fmt f}")
      | Stmt.InterJmp(t,_,_) -> lines.Add($"goto {fmt t}")
      | Stmt.ISMark _ | Stmt.IEMark _ -> ()
      | _ -> lines.Add(PrettyPrinter.ToString st)
    if ins.IsRET then "return"
    elif ins.IsCall then
      let mutable dest = 0UL
      if ins.DirectBranchTarget(&dest) then $"call sub_{dest:x}()"
      else ins.Disasm()
    elif lines.Count=0 then ins.Disasm()
    else String.Join("; ",lines)
  member _.Error = snd lifted.Value
  // Summarize *external* inputs and outputs of one machine instruction.
  // LowUIR already normalizes partial writes (e.g. AL -> RAX).
  member _.Effects() =
    let reads = Collections.Generic.HashSet<string>()
    let writes = Collections.Generic.HashSet<string>()
    let mutable opaque = false
    let read name = if not (writes.Contains name) then reads.Add name |> ignore
    let write name = writes.Add name |> ignore
    let rec visit expr =
      match expr with
      | Expr.Var(_,_,name,_) -> read name
      | Expr.Load(_,_,a,_) -> read "MEM"; visit a
      | Expr.BinOp(_,_,a,b,_) | Expr.RelOp(_,a,b,_) -> visit a; visit b
      | Expr.UnOp(_,a,_) | Expr.Extract(a,_,_,_) | Expr.Cast(_,_,a,_) -> visit a
      | Expr.Ite(c,a,b,_) -> visit c; visit a; visit b
      | Expr.Num _ | Expr.TempVar _ | Expr.PCVar _ | Expr.Undefined _ -> ()
      | _ -> opaque <- true
    let ir = fst lifted.Value
    for st in ir do
      match st with
      | Stmt.Put(Expr.Var(_,_,name,_),v,_) -> visit v; write name
      | Stmt.Put(Expr.TempVar _,v,_) -> visit v
      | Stmt.Store(_,addr,x,_) -> read "MEM"; visit addr; visit x; write "MEM"
      | Stmt.InterJmp(t,_,_) -> visit t
      | Stmt.InterCJmp(c,a,b,_) -> visit c; visit a; visit b
      | Stmt.ISMark _ | Stmt.IEMark _ -> ()
      | _ -> opaque <- true
    if ins.IsCall then
      // Model the caller-visible Win64 effects, not just the push of RIP.
      writes.Remove "RSP" |> ignore
      for name in ["RCX";"RDX";"R8";"R9";"MEM"] do reads.Add name |> ignore
      for name in ["RAX";"RCX";"RDX";"R8";"R9";"R10";"R11";"CF";"OF";"SF";"ZF";"AF";"PF";"MEM"] do write name
    if ins.IsRET then read "RAX"; read "MEM"
    struct (Seq.toArray reads,Seq.toArray writes,opaque || ir.Length=0)
  member _.Line(i:int) = PrettyPrinter.ToString ((fst lifted.Value)[i])
  // A negative IR cursor commits the current instruction and transfers to VA.
  member _.Step(i:int,s:IState) =
    let ir = fst lifted.Value
    let pc = ins.Address
    let eval = Eval.eval s pc
    let next = struct (i+1,pc)
    let finish dst = struct (-1,dst)
    let choose c a b = if s.Choose(eval c,PrettyPrinter.ToString c) then a else b
    let jump = function
      | Expr.JmpDest(label,_) ->
        let idx = ir |> Array.findIndex (function Stmt.LMark(l,_) -> l=label | _ -> false)
        struct(idx,pc)
      | _ -> invalidOp "InvalidLabel"
    match ir[i] with
    | Stmt.ISMark _ | Stmt.LMark _ -> next
    | Stmt.IEMark _ -> finish (pc+uint64 ins.Length)
    | Stmt.Put(dst,x,_) ->
      let key =
        match dst with
        | Expr.Var(_,_,name,_) -> name
        | Expr.TempVar(_,id,_) -> $"#{id}"
        | _ -> invalidOp "UnsupportedDestination"
      s.Put(key,eval x)
      next
    | Stmt.Store(Endian.Little,addr,x,_) ->
      s.Store((eval addr).Require(),eval x)
      next
    | Stmt.Jmp(dst,_) -> jump dst
    | Stmt.CJmp(c,a,b,_) -> jump (choose c a b)
    | Stmt.InterJmp(dst,_,_) -> finish ((eval dst).Require())
    | Stmt.InterCJmp(c,a,b,_) -> finish ((eval (choose c a b)).Require())
    | Stmt.SideEffect(effect,_) -> invalidOp $"SideEffect/{effect}"
    | Stmt.ExternalCall _ -> invalidOp "ExternalCall"
    | _ -> invalidOp "UnsupportedStatement"

type Decoder() =
  let isa = ISA "amd64"
  let parser = GroundWork.CreateParser(BinReader.Init Endian.Little,isa)
  let regs = GroundWork.CreateRegisterFactory isa
  member _.Decode(bytes:ReadOnlySpan<byte>,va:uint64) =
    let ins =
      try parser.Parse(bytes,va)
      with
      | :? IndexOutOfRangeException | :? ArgumentOutOfRangeException -> invalidOp "TruncatedInstruction"
      | ex -> invalidOp ("DecodeFailed/" + ex.GetType().Name + "/" + ex.Message)
    if ins.Length=0u || int ins.Length>bytes.Length then invalidOp "TruncatedInstruction"
    // Per-instruction builder keeps temporary IDs deterministic after eviction.
    Instruction(ins,fun () -> ins.Translate(GroundWork.CreateBuilder(isa,regs)))
