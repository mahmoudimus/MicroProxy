using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Text;
using Microsoft.Dafny;
using Microsoft.Dafny.Plugins;

// Defensive resolved-AST coverage checker for the complete NativeCodec
// executable inventory: eight methods (Wipe, Compress, Decompress, Encode,
// IsCanonical, Decode, CompressAndEncode, DecodeAndDecompress) and nineteen
// executable functions (sixteen returning a value/ghost-trace tuple, three
// untraced pure helpers Extract, PublicDiv and PublicMod).  It follows the
// NativeShake checker's fail-closed posture: exact declaration inventory,
// ordered event packets, child traces bound to the call whose Call marker was
// consumed, loop bound/check pattern, no hidden ghost writes, and rejection of
// every statement or expression form it does not model.  Additionally it checks
// that each root's published trace is a call of its exact public trace function
// whose arguments mention only the root's declared public parameters, plus the
// explicitly released declassification functions.  This is a trusted structural
// observer, not a formal semantics of Dafny and not a noninterference, delivery
// or timing proof.
public sealed class CodecMethodCoverageConfiguration : PluginConfiguration {
  public override Rewriter[] GetRewriters(ErrorReporter reporter) =>
    new Rewriter[] { new CodecMethodCoverageRewriter(reporter) };
}

public sealed class CodecMethodCoverageRewriter : Rewriter {
  const string CodecModule = "NativeCodec";
  const string TraceModule = "SourceTrace";
  const string VocabularyModule = "SourceObservationVocabulary";

  static readonly string[] MarkerNames = { "Call", "Branch", "Read", "Write", "LoopBound", "LoopCheck", "Ops", "Alloc" };

  sealed class Root {
    public string Name;
    public int Id;
    public bool IsMethod;
    public bool Untraced;
    public string[] Ins;        // "name:type"
    public string[] Outs;       // methods: "name:type" or "ghost name:type"; functions: value type
    public string TraceFn;      // public trace function name
    public string[] Public;     // public formal names the trace function may mention
    public string[] Released;   // declassification function names permitted in the trace arguments
    public Function Fn;
    public Method M;
    public Function Trace;
  }

  const string I = "NativeTypes.I", L = "NativeTypes.L";
  const string AI = "array<NativeTypes.I>", AB = "array<bv8>", DR = "NativeCodec.DecodeResult";
  static readonly string[] None = new string[0];

  static Root Mth(string name, int id, string[] ins, string[] outs, string trace, string[] pub, string[] released = null) =>
    new Root { Name = name, Id = id, IsMethod = true, Ins = ins, Outs = outs, TraceFn = trace, Public = pub, Released = released ?? None };
  static Root Fun(string name, int id, string[] ins, string value, string trace, string[] pub, bool untraced = true) =>
    new Root { Name = name, Id = id, IsMethod = false, Untraced = untraced, Ins = ins, Outs = new[] { value }, TraceFn = trace, Public = pub, Released = None };

  static readonly Root[] Roots = {
    new Root { Name = "Wipe", Id = 1, IsMethod = true, Untraced = true, Ins = new[] { "a:" + AI }, Outs = None, TraceFn = "WipeTrace", Public = new[] { "length" }, Released = None },
    Fun("Width", 2, new[] { "d:" + I }, "bool", "WidthTrace", new[] { "d" }),
    Fun("Pow2", 3, new[] { "d:" + I }, I, "Pow2Trace", new[] { "d" }, true),
    Fun("GroupWords", 4, new[] { "d:" + I }, I, "GroupWordsTrace", new[] { "d" }),
    Fun("GroupBytes", 5, new[] { "d:" + I }, I, "GroupBytesTrace", new[] { "d" }),
    Fun("BytePower", 6, new[] { "j:" + I }, L, "BytePowerTrace", new[] { "j" }),
    Fun("WordPower", 7, new[] { "d:" + I, "j:" + I }, L, "WordPowerTrace", new[] { "d", "j" }),
    Fun("Extract", 8, new[] { "value:" + L, "shift:" + I, "bits:" + I }, I, "ExtractTrace", new[] { "bits" }, true),
    Fun("Shift", 9, new[] { "value:" + L, "shift:" + I }, I, "ShiftTrace", None, true),
    Fun("PublicDiv", 10, new[] { "value:" + I, "divisor:" + I }, I, "PublicDivTrace", None, true),
    Fun("PublicMod", 11, new[] { "value:" + I, "divisor:" + I }, I, "PublicModTrace", None, true),
    Mth("Compress", 12, new[] { "x:" + I, "d:" + I }, new[] { "r:" + I, "ghost trace:seq<int>" }, "CompressTrace", new[] { "d" }),
    Fun("DecompressionScale", 13, new[] { "d:" + I }, L, "DecompressionScaleTrace", new[] { "d" }),
    Mth("Decompress", 14, new[] { "y:" + I, "d:" + I }, new[] { "r:" + I, "ghost trace:seq<int>" }, "DecompressTrace", new[] { "d" }),
    Fun("GroupValue", 15, new[] { "f:" + AI, "d:" + I, "g:" + I }, L, "GroupValueTrace", new[] { "d", "g" }),
    Fun("EncodeTenByte", 16, new[] { "a:" + I, "b:" + I, "c:" + I, "d:" + I, "at:" + I }, "bv8", "EncodeTenByteTrace", new[] { "at" }, true),
    Fun("EncodeTwelveByte", 17, new[] { "a:" + I, "b:" + I, "at:" + I }, "bv8", "EncodeTwelveByteTrace", new[] { "at" }, true),
    Fun("DecodeTenWord", 18, new[] { "a:" + I, "b:" + I, "c:" + I, "d:" + I, "e:" + I, "at:" + I }, I, "DecodeTenWordTrace", new[] { "at" }),
    Fun("DecodeTwelveWord", 19, new[] { "a:" + I, "b:" + I, "c:" + I, "at:" + I }, I, "DecodeTwelveWordTrace", new[] { "at" }),
    Fun("EncodedByte", 20, new[] { "f:" + AI, "d:" + I, "i:" + I }, "bv8", "EncodedByteTrace", new[] { "d", "i" }),
    Mth("Encode", 21, new[] { "f:" + AI, "d:" + I }, new[] { "b:" + AB, "ghost trace:seq<int>" }, "EncodeTrace", new[] { "d" }),
    Fun("ByteGroup", 22, new[] { "b:" + AB, "d:" + I, "g:" + I }, L, "ByteGroupTrace", new[] { "d", "g" }),
    Fun("DecodedWord", 23, new[] { "b:" + AB, "d:" + I, "i:" + I }, I, "DecodedWordTrace", new[] { "d", "i" }),
    Mth("IsCanonical", 24, new[] { "a:" + AI }, new[] { "ok:bool", "ghost trace:seq<int>" }, "IsCanonicalTrace", None, new[] { "FirstInvalid" }),
    Mth("Decode", 25, new[] { "b:" + AB, "d:" + I }, new[] { "r:" + DR, "ghost trace:seq<int>" }, "DecodeTrace", new[] { "d" }, new[] { "DecodeFirstInvalid" }),
    Mth("CompressAndEncode", 26, new[] { "f:" + AI, "d:" + I }, new[] { "b:" + AB, "ghost trace:seq<int>" }, "CompressAndEncodeTrace", new[] { "d" }),
    Mth("DecodeAndDecompress", 27, new[] { "b:" + AB, "d:" + I }, new[] { "r:" + DR, "ghost trace:seq<int>" }, "DecodeAndDecompressTrace", new[] { "d" }, new[] { "DecodeFirstInvalid" }),
  };
  static readonly string[] MethodOrder = Roots.Where(r => r.IsMethod).Select(r => r.Name).ToArray();
  static readonly string[] FunctionOrder = Roots.Where(r => !r.IsMethod).Select(r => r.Name).ToArray();

  // Array roles: coefficient array 0, byte array 1, second fresh coefficient array 2.
  static readonly Dictionary<string, int> RoleTable = new() {
    ["Wipe:a"] = 0, ["Encode:f"] = 0, ["Encode:b"] = 1, ["IsCanonical:a"] = 0,
    ["Decode:b"] = 1, ["Decode:a"] = 0,
    ["CompressAndEncode:f"] = 0, ["CompressAndEncode:a"] = 2, ["CompressAndEncode:b"] = 1,
    ["DecodeAndDecompress:raw.words"] = 0, ["DecodeAndDecompress:a"] = 2,
    ["GroupValue:f"] = 0, ["EncodedByte:f"] = 0, ["ByteGroup:b"] = 1, ["DecodedWord:b"] = 1
  };
  // Allocation target (local or output) and element type per method.
  static readonly Dictionary<string, (string name, string elem)> AllocTable = new() {
    ["Encode"] = ("b", "bv8"), ["Decode"] = ("a", "NativeTypes.I"),
    ["CompressAndEncode"] = ("a", "NativeTypes.I"), ["DecodeAndDecompress"] = ("a", "NativeTypes.I")
  };

  readonly ErrorReporter reporter;
  readonly Dictionary<string, Function> markers = new();
  readonly Dictionary<string, DatatypeCtor> eventCtors = new();
  Function canonicalEncode;
  DefaultClassDecl codecDefault;
  DatatypeDecl decodeResult;
  readonly Dictionary<string, Root> byName = new();
  readonly Dictionary<Function, Root> byFunction = new(ReferenceEqualityComparer.Instance);
  readonly Dictionary<Method, Root> byMethod = new(ReferenceEqualityComparer.Instance);
  readonly Dictionary<Function, Root> byTraceFn = new(ReferenceEqualityComparer.Instance);

  // Per-root state.
  Root current;
  IVariable traceVar;
  int nextSite;
  int loopDepth;
  int initialPacketPos;
  bool functionMode;
  readonly Dictionary<object, int> siteMap = new(ReferenceEqualityComparer.Instance);
  List<Expression> lastArgs = new();
  readonly Dictionary<BlockStmt, List<TracePacket>> packetsByBlock = new(ReferenceEqualityComparer.Instance);
  readonly List<TracePacket> allPackets = new();
  readonly Dictionary<IVariable, List<Definition>> definitions = new(ReferenceEqualityComparer.Instance);
  int allocations;
  readonly StringBuilder dump = new();

  sealed class Definition {
    public IVariable Var;
    public Statement Stmt;
  }

  sealed class Leaf {
    public Expression E;
    public Dictionary<IVariable, Expression> Env;
  }

  sealed class TracePacket {
    public Statement Stmt;
    public BlockStmt Block;
    public int Index;
    public List<Leaf> Leaves;
    public bool Initial;
    public int LeafIndex;
    public bool Consumed => LeafIndex >= Leaves.Count;
  }

  sealed class BlockState {
    public BlockStmt Block;
    public List<TracePacket> Packets;
    public int PacketIndex;
    public TracePacket Current => PacketIndex < Packets.Count ? Packets[PacketIndex] : null;
  }

  sealed class Expected {
    public string Kind;           // Read Write Call Alloc Branch LoopBound LoopCheck Ops Child PureTrace Cond
    public int Site = -1;
    public int Role = -1;
    public Expression Address;    // Read/Write address, Alloc size, LoopBound bound, Branch guard
    public int Target = -1;
    public int Arity = -1;
    public int[] Ops;
    public bool Guard;
    public Expression Iteration;
    public IVariable IterationVar;
    public FunctionCallExpr CallExpr; // Child/PureTrace: the actual call
    public IList<Expression> CallArgs; // PureTrace: the actual arguments
    public IVariable ChildLocal;      // Child of a method call: the actual ghost trace output local
    public Root Callee;
    public bool? Outcome;         // Branch of a tail if-expression: decided outcome (literal form admitted)
    public Expression Test;       // Cond: left operand
    public bool TailWhenTrue;     // Cond: tail events happen when Test is true (&&) rather than false (||)
    public List<Expected> Tail;
  }

  sealed class Alt {
    public List<Expected> Events = new();
    public List<(ITEExpr node, bool outcome)> Decisions = new();
  }

  public CodecMethodCoverageRewriter(ErrorReporter reporter) : base(reporter) {
    this.reporter = reporter;
    foreach (var r in Roots) byName[r.Name] = r;
  }

  void Err(string code, IOrigin tok, string message) {
    reporter.Error(MessageSource.Rewriter, tok, code + ": " + message);
  }

  static int Pos(IOrigin tok) => tok?.StartToken?.pos ?? -1;

  // ---------------------------------------------------------------- types

  static string TypeSig(Microsoft.Dafny.Type t) {
    if (t == null) return "unsupported-null-type";
    t = t.NormalizeExpand();
    if (t is BitvectorType bv) return "bv" + bv.Width;
    if (t is IntType) return "int";
    if (t is BoolType) return "bool";
    if (t is SeqType st) return "seq<" + TypeSig(st.Arg) + ">";
    if (t is UserDefinedType u) {
      if (u.IsArrayType) {
        if (u.AsArrayType == null || u.AsArrayType.Dims != 1) return "array-rank-" + (u.AsArrayType?.Dims ?? -1);
        if (u.TypeArgs == null || u.TypeArgs.Count != 1) return "array-arity-" + (u.TypeArgs?.Count ?? -1);
        return "array<" + TypeSig(u.TypeArgs[0]) + ">";
      }
      if (u.ResolvedClass != null) return u.ResolvedClass.FullName;
      return "unsupported-unresolved-user-type";
    }
    return "unsupported-type";
  }

  static bool TypeEq(Microsoft.Dafny.Type a, Microsoft.Dafny.Type b) {
    if (a == null || b == null) return false;
    a = a.NormalizeExpand();
    b = b.NormalizeExpand();
    if (a is BitvectorType ba && b is BitvectorType bb) return ba.Width == bb.Width;
    if (a is IntType && b is IntType) return true;
    if (a is BoolType && b is BoolType) return true;
    if (a is SeqType sa && b is SeqType sb) return TypeEq(sa.Arg, sb.Arg);
    if (a is UserDefinedType ua && b is UserDefinedType ub) {
      if (ua.IsArrayType || ub.IsArrayType) {
        if (!ua.IsArrayType || !ub.IsArrayType) return false;
        if ((ua.AsArrayType?.Dims ?? -1) != (ub.AsArrayType?.Dims ?? -1)) return false;
      } else if (ua.ResolvedClass == null || ub.ResolvedClass == null ||
                 !ReferenceEquals(ua.ResolvedClass, ub.ResolvedClass)) return false;
      var at = ua.TypeArgs ?? new List<Microsoft.Dafny.Type>();
      var bt = ub.TypeArgs ?? new List<Microsoft.Dafny.Type>();
      if (at.Count != bt.Count) return false;
      for (int i = 0; i < at.Count; i++) if (!TypeEq(at[i], bt[i])) return false;
      return true;
    }
    return false;
  }

  // ---------------------------------------------------------- expressions

  static Expression Unwrap(Expression e) {
    while (e is ConcreteSyntaxExpression cse && cse.ResolvedExpression != null &&
           !ReferenceEquals(cse.ResolvedExpression, e)) e = cse.ResolvedExpression;
    return e;
  }

  static Expression Strip(Expression e) {
    while (true) {
      e = Unwrap(e);
      if (e is ParensExpression p) { e = p.E; continue; }
      return e;
    }
  }

  static IVariable AsVar(Expression e) {
    e = Strip(e);
    if (e is IdentifierExpr id) return id.Var;
    if (e is AutoGhostIdentifierExpr ag) return ag.Var;
    return null;
  }

  static bool IsNumericType(Microsoft.Dafny.Type t) {
    t = t.NormalizeExpand();
    if (t is IntType) return true;
    if (t is BitvectorType bv) return bv.Width >= 1 && bv.Width <= 64;
    if (t is UserDefinedType u && u.ResolvedClass != null)
      return u.ResolvedClass.FullName == "NativeTypes.I" || u.ResolvedClass.FullName == "NativeTypes.L";
    return false;
  }

  // Integer literal, also through reviewed numeric conversions of a literal.
  static bool TryInt(Expression e, out BigInteger value) {
    e = Strip(e);
    if (e is ConversionExpr cv && IsNumericType(cv.Type) && IsNumericType(cv.E.Type)) return TryInt(cv.E, out value);
    if (e is LiteralExpr lit && lit.Value is BigInteger big) { value = big; return true; }
    if (e is LiteralExpr lit2 && lit2.Value is int small) { value = small; return true; }
    value = 0;
    return false;
  }

  static bool IsEmptySeq(Expression e) {
    e = Strip(e);
    return e is SeqDisplayExpr display && display.Elements.Count == 0;
  }

  static IEnumerable<Expression> ConcatLeaves(Expression e) {
    e = Unwrap(e);
    if (e is ParensExpression p) return ConcatLeaves(p.E);
    if (e is BinaryExpr b && b.ResolvedOp == BinaryExpr.ResolvedOpcode.Concat)
      return ConcatLeaves(b.E0).Concat(ConcatLeaves(b.E1));
    return new[] { e };
  }

  static FunctionCallExpr DirectCall(Expression e) {
    e = Strip(e);
    if (e is FunctionCallExpr fc) return fc;
    if (e is ApplySuffix ap) {
      if (ap.ResolvedExpression is FunctionCallExpr resolved) return resolved;
      if (Strip(ap.Lhs) is FunctionCallExpr lhs) return lhs;
    }
    return null;
  }

  static bool Mentions(Expression e, IVariable v) {
    if (e == null) return false;
    foreach (var x in e.DescendantsAndSelf)
      if (x is IdentifierExpr id && ReferenceEquals(id.Var, v)) return true;
    return false;
  }

  static bool IsComparison(BinaryExpr.ResolvedOpcode op) {
    switch (op) {
      case BinaryExpr.ResolvedOpcode.EqCommon:
      case BinaryExpr.ResolvedOpcode.NeqCommon:
      case BinaryExpr.ResolvedOpcode.Lt:
      case BinaryExpr.ResolvedOpcode.Le:
      case BinaryExpr.ResolvedOpcode.Gt:
      case BinaryExpr.ResolvedOpcode.Ge:
        return true;
      default:
        return false;
    }
  }

  static bool IsArithmetic(BinaryExpr.ResolvedOpcode op) {
    switch (op) {
      case BinaryExpr.ResolvedOpcode.Add:
      case BinaryExpr.ResolvedOpcode.Sub:
      case BinaryExpr.ResolvedOpcode.Mul:
      case BinaryExpr.ResolvedOpcode.Div:
      case BinaryExpr.ResolvedOpcode.Mod:
      case BinaryExpr.ResolvedOpcode.LeftShift:
      case BinaryExpr.ResolvedOpcode.RightShift:
      case BinaryExpr.ResolvedOpcode.BitwiseAnd:
      case BinaryExpr.ResolvedOpcode.BitwiseOr:
      case BinaryExpr.ResolvedOpcode.BitwiseXor:
        return true;
      default:
        return false;
    }
  }

  static int[] OpCounts(BinaryExpr.ResolvedOpcode op) {
    var counts = new int[7];
    switch (op) {
      case BinaryExpr.ResolvedOpcode.Add: counts[0]++; break;
      case BinaryExpr.ResolvedOpcode.Sub: counts[1]++; break;
      case BinaryExpr.ResolvedOpcode.Mul: counts[2]++; break;
      case BinaryExpr.ResolvedOpcode.Div: counts[3]++; break;
      case BinaryExpr.ResolvedOpcode.Mod: counts[4]++; break;
      case BinaryExpr.ResolvedOpcode.BitwiseAnd:
      case BinaryExpr.ResolvedOpcode.BitwiseOr:
      case BinaryExpr.ResolvedOpcode.BitwiseXor: counts[5]++; break;
      case BinaryExpr.ResolvedOpcode.LeftShift:
      case BinaryExpr.ResolvedOpcode.RightShift: counts[6]++; break;
    }
    return counts;
  }

  // Variable substitution for the ghost-side operand of TypedEq while an
  // expanded helper (a trace function or an Inline helper) is being matched.
  static Dictionary<IVariable, Expression> ActiveEnv;

  static bool TypedEq(Expression a, Expression b) {
    if (a == null || b == null) return false;
    a = Unwrap(a);
    b = Unwrap(b);
    if (a is ParensExpression pa) return TypedEq(pa.E, b);
    if (b is ParensExpression pb) return TypedEq(a, pb.E);
    if (ActiveEnv != null) {
      var mapped = AsVar(b);
      if (mapped != null && ActiveEnv.TryGetValue(mapped, out var rep)) b = Unwrap(rep);
    }
    if (!TypeEq(a.Type, b.Type)) return false;
    var va = AsVar(a);
    var vb = AsVar(b);
    if (va != null || vb != null) return va != null && vb != null && ReferenceEquals(va, vb);
    if (a is ThisExpr && b is ThisExpr) return true;
    if (a is LiteralExpr la && b is LiteralExpr lb) {
      if (la.Value is BigInteger ia && lb.Value is BigInteger ib) return ia == ib;
      if (la.Value is int sa && lb.Value is int sb) return sa == sb;
      return Equals(la.Value, lb.Value);
    }
    if (a is BinaryExpr ba && b is BinaryExpr bb)
      return ba.ResolvedOp == bb.ResolvedOp && TypedEq(ba.E0, bb.E0) && TypedEq(ba.E1, bb.E1);
    if (a is UnaryOpExpr ua && b is UnaryOpExpr ub)
      return ua.ResolvedOp == ub.ResolvedOp && TypedEq(ua.E, ub.E);
    if (a is ConversionExpr ca && b is ConversionExpr cb)
      return TypeEq(ca.Type, cb.Type) && TypedEq(ca.E, cb.E);
    if (a is MemberSelectExpr ma && b is MemberSelectExpr mb)
      return ReferenceEquals(ma.Member, mb.Member) && TypedEq(ma.Obj, mb.Obj);
    if (a is SeqSelectExpr qa && b is SeqSelectExpr qb)
      return qa.SelectOne && qb.SelectOne && qa.E1 == null && qb.E1 == null && TypedEq(qa.Seq, qb.Seq) && TypedEq(qa.E0, qb.E0);
    if (a is FunctionCallExpr fa && b is FunctionCallExpr fb) {
      if (!ReferenceEquals(fa.Function, fb.Function) || fa.Args.Count != fb.Args.Count) return false;
      for (int i = 0; i < fa.Args.Count; i++) if (!TypedEq(fa.Args[i], fb.Args[i])) return false;
      return true;
    }
    return false;
  }

  // Address/bound equality: full typed equality first, then the single
  // reviewed outer NativeTypes.I -> int widening, then mathematical literal
  // equality.  Inner conversions are never stripped.
  static bool BoundEq(Expression actual, Expression marker) {
    if (TypedEq(actual, marker)) return true;
    var m = Strip(marker);
    if (m is ConversionExpr mc && TypeSig(mc.Type) == "int" && TypeSig(mc.E.Type) == "NativeTypes.I" &&
        TypedEq(actual, mc.E)) return true;
    var a = Strip(actual);
    if (a is ConversionExpr ac && TypeSig(ac.Type) == "int" && TypeSig(ac.E.Type) == "NativeTypes.I" &&
        TypedEq(ac.E, marker)) return true;
    if (TryInt(actual, out var av) && TryInt(marker, out var mv)) return av == mv;
    return false;
  }

  static bool BoundEqVar(IVariable actual, Expression marker) {
    var m = Strip(marker);
    if (m is ConversionExpr cv && TypeSig(cv.Type) == "int" && TypeSig(cv.E.Type) == "NativeTypes.I" &&
        ReferenceEquals(AsVar(cv.E), actual)) return true;
    return ReferenceEquals(AsVar(m), actual);
  }

  static Expression Res(Expression a, Dictionary<IVariable, Expression> env) {
    if (env == null) return a;
    var v = AsVar(a);
    if (v != null && env.TryGetValue(v, out var x)) return x;
    return a;
  }

  // ------------------------------------------------------------ inventory

  ModuleDefinition ExactModule(Program program, string name) {
    var matches = program.Modules().Where(m => m.Name == name).ToList();
    if (matches.Count != 1 || matches[0].FullName != name) {
      Err("CMC001", program.GetStartOfFirstFileToken(), "missing, duplicate or shadowed exact module " + name);
      return null;
    }
    return matches[0];
  }

  DefaultClassDecl ExactDefault(ModuleDefinition module) {
    if (module == null) return null;
    var defaults = module.TopLevelDecls.OfType<DefaultClassDecl>().ToList();
    if (defaults.Count != 1) {
      Err("CMC001", module.Tok, "missing exact default class in " + module.FullName);
      return null;
    }
    return defaults[0];
  }

  public override void PostResolve(Program program) {
    try {
      Check(program);
    } catch (Exception ex) {
      Err("CMC999", program.GetStartOfFirstFileToken(), "internal checker fault: " + ex.GetType().Name + ": " + ex.Message);
    }
  }

  void Check(Program program) {
    var codec = ExactModule(program, CodecModule);
    var trace = ExactModule(program, TraceModule);
    var vocabulary = ExactModule(program, VocabularyModule);
    if (codec == null || trace == null || vocabulary == null) return;
    var codecDef = ExactDefault(codec);
    var traceDefault = ExactDefault(trace);
    var vocabularyDefault = ExactDefault(vocabulary);
    if (codecDef == null || traceDefault == null || vocabularyDefault == null) return;
    codecDefault = codecDef;

    CheckVocabulary(vocabulary, vocabularyDefault);
    CheckMarkers(trace, traceDefault);
    CheckInventory(program, codec, codecDef);
    if (reporter.HasErrors) return;

    var dumpPath = Environment.GetEnvironmentVariable("CODEC_COVERAGE_DUMP");
    foreach (var name in FunctionOrder) {
      CheckUntracedTrace(byName[name]);
      if (reporter.HasErrors && dumpPath == null) return;
    }
    foreach (var name in MethodOrder) {
      if (byName[name].Untraced) CheckWipe(byName[name]); else CheckMethod(byName[name]);
      if (reporter.HasErrors && dumpPath == null) return;
    }
    if (dumpPath != null) File.WriteAllText(dumpPath, dump.ToString());
    if (reporter.HasErrors) return;
    foreach (var r in Roots) CheckPublicEnsures(r);
    if (reporter.HasErrors) return;

    foreach (var r in Roots) Console.WriteLine("CODEC-METHOD-COVERAGE ROOT OK: NativeCodec." + r.Name);
    var released = Roots.Where(r => r.Released.Length > 0).Select(r => r.Name + "->" + string.Join("+", r.Released));
    Console.WriteLine("CODEC-METHOD-COVERAGE OK: exact methods [" + string.Join(",", MethodOrder.Select(n => "NativeCodec." + n)) +
      "]; exact functions [" + string.Join(",", FunctionOrder.Select(n => "NativeCodec." + n)) +
      "]; released declassification [" + string.Join(",", released) + "]; qualification=false");
  }

  void CheckVocabulary(ModuleDefinition module, DefaultClassDecl def) {
    var encoders = def.Members.OfType<Function>().Where(f => f.Name == "Encode").ToList();
    if (encoders.Count != 1 || !encoders[0].IsGhost || encoders[0].FullName != VocabularyModule + "._default.Encode" ||
        encoders[0].Ins.Count != 1 || encoders[0].Body == null || encoders[0].HasExternAttribute ||
        encoders[0].ByMethodDecl != null || encoders[0].ByMethodBody != null ||
        TypeSig(encoders[0].ResultType) != "seq<int>") {
      Err("CMC009", module.Tok, "missing exact concrete ghost canonical vocabulary Encode");
      return;
    }
    canonicalEncode = encoders[0];
    var events = module.TopLevelDecls.OfType<DatatypeDecl>()
      .Where(d => d.Name == "Event" && d.FullName == VocabularyModule + ".Event").ToList();
    if (events.Count != 1) {
      Err("CMC009", module.Tok, "missing exact canonical Event datatype");
      return;
    }
    foreach (var ctor in events[0].Ctors)
      if (!eventCtors.TryAdd(ctor.Name, ctor)) Err("CMC009", ctor.Tok, "duplicate canonical event constructor " + ctor.Name);
    var schema = new Dictionary<string, string[]> {
      ["Call"] = new[] { "int", "int", "int" },
      ["Branch"] = new[] { "int", "bool" },
      ["Read"] = new[] { "int", "int", "int" },
      ["Write"] = new[] { "int", "int", "int" },
      ["LoopBound"] = new[] { "int", "int" },
      ["LoopCheck"] = new[] { "int", "bool", "int" },
      ["Ops"] = Enumerable.Repeat("int", 7).ToArray(),
      ["Alloc"] = new[] { "int", "int" },
      ["ProviderCall"] = Enumerable.Repeat("int", 7).ToArray()
    };
    if (eventCtors.Count != schema.Count || canonicalEncode.TypeArgs.Count != 0 ||
        canonicalEncode.ReadsHeap || canonicalEncode.Reads.Children.Any() ||
        TypeSig(canonicalEncode.Ins[0].Type) != VocabularyModule + ".Event")
      Err("CMC009", canonicalEncode.Tok, "canonical encoder/schema signature is not the exact read-free Event -> seq<int> contract");
    foreach (var kv in schema) {
      if (!eventCtors.TryGetValue(kv.Key, out var ctor) || ctor.Formals.Count != kv.Value.Length) {
        Err("CMC009", module.Tok, "canonical constructor schema mismatch: " + kv.Key);
        continue;
      }
      for (int i = 0; i < kv.Value.Length; i++)
        if (TypeSig(ctor.Formals[i].Type) != kv.Value[i])
          Err("CMC009", ctor.Tok, "canonical constructor field type mismatch: " + kv.Key + "/" + i);
    }
    NativeCanonicalEncoderPolicy.Check(canonicalEncode, eventCtors, (tok, msg) => Err("CMC009", tok, msg));

    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>()) {
      if (ReferenceEquals(td, def)) continue;
      foreach (var member in td.Members)
        if (member.Name == "Encode" || member.Name == "Event")
          Err("CMC001", member.Tok, "reserved vocabulary name shadowed outside the exact default declaration: " + member.FullName);
    }
  }

  void CheckMarkers(ModuleDefinition module, DefaultClassDecl def) {
    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>()) {
      if (ReferenceEquals(td, def)) continue;
      foreach (var member in td.Members)
        if (MarkerNames.Contains(member.Name))
          Err("CMC001", member.Tok, "reserved marker name shadowed outside the exact default declaration: " + member.FullName);
    }
    foreach (var name in MarkerNames) {
      var matches = def.Members.OfType<Function>().Where(f => f.Name == name).ToList();
      if (matches.Count != 1 || matches[0].FullName != TraceModule + "._default." + name) {
        Err("CMC001", module.Tok, "expected exactly one exact SourceTrace." + name);
        continue;
      }
      var fn = matches[0];
      if (!fn.IsGhost || fn.HasExternAttribute || fn.ByMethodDecl != null || fn.ByMethodBody != null ||
          fn.ByMethodTok != null || fn.TypeArgs.Count != 0 ||
          fn.Body == null || fn.ReadsHeap || (fn.Reads != null && fn.Reads.Children.Any()) ||
          TypeSig(fn.ResultType) != "seq<int>") {
        Err("CMC009", fn.Tok, "SourceTrace." + name + " is not the exact ghost, read-free, concrete marker declaration");
        continue;
      }
      markers[name] = fn;
      CheckMarkerBody(name, fn);
    }
  }

  void CheckMarkerBody(string name, Function fn) {
    var body = fn.Body == null ? null : Unwrap(fn.Body);
    if (body is not FunctionCallExpr call || !ReferenceEquals(call.Function, canonicalEncode) || call.Args.Count != 1 ||
        Unwrap(call.Args[0]) is not DatatypeValue value || !eventCtors.TryGetValue(name, out var ctor) ||
        !ReferenceEquals(value.Ctor, ctor) || value.Arguments.Count != fn.Ins.Count ||
        value.Arguments.Count != ctor.Formals.Count) {
      Err("CMC009", fn.Tok, "marker body is not exact canonical Encode(constructor(positional formals)): " + fn.FullName);
      return;
    }
    for (int i = 0; i < fn.Ins.Count; i++) {
      if (!TypeEq(fn.Ins[i].Type, ctor.Formals[i].Type))
        Err("CMC009", fn.Tok, "marker formal type differs from its canonical constructor: " + name + "/" + i);
      if (!ReferenceEquals(AsVar(value.Arguments[i]), fn.Ins[i]))
        Err("CMC009", value.Arguments[i].Tok, "marker helper changes or reorders positional formal " + i + ": " + fn.FullName);
    }
  }

  static string Formal(IVariable v) => v.Name + ":" + TypeSig(v.Type);

  void CheckInventory(Program program, ModuleDefinition module, DefaultClassDecl def) {
    var importNames = new Dictionary<string, string> {
      ["T"] = "NativeTypes", ["S"] = "CodecSpec", ["F"] = "NativeField", ["V"] = "VerifiedCodec",
      ["A"] = "VerifiedField", ["ST"] = "SourceTrace"
    };
    var seenImports = new HashSet<string>();
    var datatypes = new List<DatatypeDecl>();
    foreach (var declaration in module.TopLevelDecls) {
      if (ReferenceEquals(declaration, def)) continue;
      if (declaration is DatatypeDecl dd && dd.Name == "DecodeResult" && dd.FullName == CodecModule + ".DecodeResult") {
        datatypes.Add(dd);
        continue;
      }
      if (declaration is not AliasModuleDecl alias || !importNames.TryGetValue(alias.Name, out var targetName)) {
        Err("CMC001", declaration.Tok, "unsupported NativeCodec top-level declaration outside exact default class/DecodeResult/imports: " + declaration.GetType().Name);
        continue;
      }
      var targets = program.Modules().Where(m => m.FullName == targetName).ToList();
      if (!seenImports.Add(alias.Name) || targets.Count != 1 || alias.Opened || alias.ShadowsLiteralModule ||
          alias.Exports != null && alias.Exports.Count != 0 ||
          alias.TargetQId?.Decl is not LiteralModuleDecl importedModule ||
          !ReferenceEquals(importedModule.ModuleDef, targets.FirstOrDefault()) ||
          !ReferenceEquals(alias.Signature?.ModuleDef, targets.FirstOrDefault()))
        Err("CMC001", alias.Tok, "NativeCodec import is not the exact resolved admitted module: " + alias.Name);
    }
    if (seenImports.Count != importNames.Count)
      Err("CMC001", module.Tok, "NativeCodec must retain the exact six resolved admitted imports");
    if (datatypes.Count != 1) {
      Err("CMC001", module.Tok, "expected exactly one datatype NativeCodec.DecodeResult");
      return;
    }
    decodeResult = datatypes[0];
    var ctorNames = decodeResult.Ctors.Select(c => c.Name).ToArray();
    if (decodeResult.TypeArgs.Count != 0 || !ctorNames.SequenceEqual(new[] { "InvalidWidth", "InvalidLength", "ModulusError", "Decoded" }) ||
        decodeResult.Ctors[3].Formals.Count != 1 || decodeResult.Ctors[3].Formals[0].Name != "words" ||
        TypeSig(decodeResult.Ctors[3].Formals[0].Type) != AI)
      Err("CMC001", decodeResult.Tok, "DecodeResult is not the exact four-variant datatype");

    foreach (var member in def.Members) {
      if (member is not (Function or Method or Field))
        Err("CMC001", member.Tok, "unsupported member declaration kind in NativeCodec: " + member.GetType().Name);
      if (member is Field df && !df.IsGhost)
        Err("CMC001", df.Tok, "non-ghost field/constant in the default class is outside the exact NativeCodec inventory: " + df.FullName);
      if (MarkerNames.Contains(member.Name))
        Err("CMC001", member.Tok, "reserved name shadowed in NativeCodec: " + member.FullName);
    }
    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>())
      if (!ReferenceEquals(td, def) && td.Members.Any())
        if (td is DatatypeDecl) { /* DecodeResult has no members */ }
        else Err("CMC001", td.Tok, "unexpected class with members in NativeCodec");

    var defMethods = def.Members.OfType<Method>().Where(m => !m.IsGhost && !m.IsLemmaLike).ToList();
    var wantMethods = Roots.Where(r => r.IsMethod).Select(r => r.Name).ToHashSet();
    if (defMethods.Count != wantMethods.Count || defMethods.Any(m => !wantMethods.Contains(m.Name)) ||
        defMethods.Select(m => m.Name).Distinct().Count() != defMethods.Count)
      Err("CMC001", def.Tok, "non-ghost method inventory of NativeCodec differs from exactly the eight reviewed methods");
    var defFunctions = def.Members.OfType<Function>().Where(f => !f.IsGhost).ToList();
    var wantFunctions = Roots.Where(r => !r.IsMethod).Select(r => r.Name).ToHashSet();
    if (defFunctions.Count != wantFunctions.Count || defFunctions.Any(f => !wantFunctions.Contains(f.Name)) ||
        defFunctions.Select(f => f.Name).Distinct().Count() != defFunctions.Count)
      Err("CMC001", def.Tok, "non-ghost function inventory of NativeCodec differs from exactly the nineteen reviewed functions");
    if (reporter.HasErrors) return;

    foreach (var m in defMethods) {
      var r = byName[m.Name];
      if (m.HasExternAttribute || m.Body == null || !m.IsStatic || m is Constructor) {
        Err("CMC002", m.Tok, "NativeCodec." + m.Name + " must be a concrete static non-extern method");
        continue;
      }
      r.M = m;
      byMethod[m] = r;
      CheckSignature(r, m.TypeArgs.Count, m.Ins, m.Outs.Select(o => (o.Name, o.Type, o.IsGhost)).ToList(), Attributes.Contains(m.Attributes, "opaque"), m.Tok);
    }
    foreach (var f in defFunctions) {
      var r = byName[f.Name];
      if (f.HasExternAttribute || f.Body == null || f.ByMethodDecl != null || f.ByMethodBody != null || f.ByMethodTok != null || f.TypeArgs.Count != 0) {
        Err("CMC002", f.Tok, "NativeCodec." + f.Name + " must be a concrete non-extern, non-by-method, non-generic function");
        continue;
      }
      r.Fn = f;
      byFunction[f] = r;
      if (f.Ins.Count != r.Ins.Length || f.Ins.Any(p => p.IsGhost)) {
        Err("CMC002", f.Tok, "NativeCodec." + f.Name + ": input signature mismatch");
        continue;
      }
      for (int i = 0; i < r.Ins.Length; i++)
        if (Formal(f.Ins[i]) != r.Ins[i])
          Err("CMC002", f.Ins[i].Tok, "NativeCodec." + f.Name + ": input " + i + " expected " + r.Ins[i] + ", found " + Formal(f.Ins[i]));
      if (TypeSig(f.ResultType) != r.Outs[0])
        Err("CMC002", f.Tok, "NativeCodec." + f.Name + ": a value-only function must return exactly " + r.Outs[0]);
    }
    if (reporter.HasErrors) return;

    foreach (var r in Roots) {
      var matches = def.Members.OfType<Function>().Where(f => f.Name == r.TraceFn && f.IsGhost && f.FullName == CodecModule + "._default." + r.TraceFn).ToList();
      if (matches.Count != 1) {
        Err("CMC001", def.Tok, "expected exactly one exact ghost trace function NativeCodec." + r.TraceFn);
        continue;
      }
      var tf = matches[0];
      if (tf.Body == null || tf.HasExternAttribute || tf.ByMethodDecl != null || tf.ReadsHeap || (tf.Reads != null && tf.Reads.Children.Any()) ||
          TypeSig(tf.ResultType) != "seq<int>" || tf.TypeArgs.Count != 0) {
        Err("CMC002", tf.Tok, "trace function " + r.TraceFn + " must be a concrete, read-free, non-generic ghost function returning seq<int>");
        continue;
      }
      foreach (var p in tf.Ins) {
        if (r.Untraced && !r.Public.Contains(p.Name))
          Err("CMC015", p.Tok, r.Name + ": trace function " + r.TraceFn + " takes the non-public parameter " + p.Name);
        else if (p.IsGhost || (TypeSig(p.Type) != "int" && TypeSig(p.Type) != "NativeTypes.I" && TypeSig(p.Type) != "nat"))
          Err("CMC002", p.Tok, "trace function " + r.TraceFn + " takes a non-scalar parameter " + Formal(p));
      }
      r.Trace = tf;
      byTraceFn[tf] = r;
    }
  }

  void CheckSignature(Root r, int typeArgs, IList<Formal> ins, List<(string name, Microsoft.Dafny.Type type, bool ghost)> outs, bool opaque, IOrigin tok) {
    string label = "NativeCodec." + r.Name;
    if (typeArgs != 0 || opaque) Err("CMC002", tok, label + ": generic/opaque method is outside the exact declaration contract");
    if (ins.Count != r.Ins.Length || ins.Any(p => p.IsGhost)) { Err("CMC002", tok, label + ": input signature mismatch"); return; }
    for (int i = 0; i < r.Ins.Length; i++)
      if (Formal(ins[i]) != r.Ins[i])
        Err("CMC002", ins[i].Tok, label + ": input " + i + " expected " + r.Ins[i] + ", found " + Formal(ins[i]));
    if (outs.Count != r.Outs.Length) { Err("CMC002", tok, label + ": expected " + r.Outs.Length + " outputs, found " + outs.Count); return; }
    for (int i = 0; i < r.Outs.Length; i++) {
      var want = r.Outs[i];
      bool ghost = want.StartsWith("ghost ");
      if (ghost) want = want.Substring(6);
      var got = outs[i].name + ":" + TypeSig(outs[i].type);
      if (got != want || outs[i].ghost != ghost)
        Err("CMC002", tok, label + ": output " + i + " expected " + (ghost ? "ghost " : "") + want + ", found " + (outs[i].ghost ? "ghost " : "") + got);
    }
  }

  // ------------------------------------------------------- untraced Wipe

  static FunctionCallExpr MarkerCall(Expression e, string kind) {
    var c = DirectCall(e);
    return c != null && c.Function != null && c.Function.Name == kind && c.Function.FullName.StartsWith("SourceTrace._default.") ? c : null;
  }

  bool IsVarOrIntWidening(Expression e, IVariable v) {
    e = Strip(e);
    if (e is ConversionExpr cv && TypeSig(cv.Type) == "int") e = Strip(cv.E);
    return ReferenceEquals(AsVar(e), v);
  }

  // Wipe keeps its output-free signature (NativeSampling calls it as a statement);
  // its trace is derived here from its body: bounds 0 and size, one
  // LoopCheck(true,i)+Write(a,i) per iteration, LoopCheck(false,size) at exit.
  void CheckWipe(Root r) {
    current = r; functionMode = false; nextSite = 1; loopDepth = 0; traceVar = null;
    var m = r.M;
    var stmts = m.Body.Body.Where(x => !x.IsGhost).ToList();
    if (stmts.Count != 2 || stmts[0] is not VarDeclStmt vd || vd.Locals.Count != 1 || vd.Assign is not AssignStatement va || va.Rhss.Count != 1 ||
        va.Rhss[0] is not ExprRhs vr || stmts[1] is not ForLoopStmt fl) {
      Err("CMC006", m.Tok, "Wipe must be exactly `var size := a.Length as T.I; for i := 0 to size { a[i] := 0; }`"); return;
    }
    var size = vd.Locals[0];
    var a = m.Ins[0];
    if (Strip(vr.Expr) is not ConversionExpr sc || TypeSig(sc.Type) != "NativeTypes.I" || Strip(sc.E) is not MemberSelectExpr lm ||
        lm.MemberName != "Length" || !ReferenceEquals(AsVar(lm.Obj), a)) {
      Err("CMC006", vd.Tok, "Wipe size must be `a.Length as T.I`"); return;
    }
    var bodyStmts = fl.Body?.Body.Where(x => !x.IsGhost).ToList();
    if (!fl.GoingUp || fl.LoopIndex == null || TypeSig(fl.LoopIndex.Type) != "NativeTypes.I" || !TryInt(fl.Start, out var zero) || zero != 0 ||
        !ReferenceEquals(AsVar(fl.End), size) || bodyStmts == null || bodyStmts.Count != 1) {
      Err("CMC011", fl.Tok, "Wipe loop must be an ascending `for i := 0 to size` over exactly one statement"); return;
    }
    Expression lhs = null, rhs = null;
    if (bodyStmts[0] is SingleAssignStmt sa && sa.Rhs is ExprRhs sr) { lhs = sa.Lhs; rhs = sr.Expr; }
    else if (bodyStmts[0] is AssignStatement asg && asg.Lhss.Count == 1 && asg.Rhss.Count == 1 && asg.Rhss[0] is ExprRhs ar) { lhs = asg.Lhss[0]; rhs = ar.Expr; }
    if (lhs == null || Strip(lhs) is not SeqSelectExpr sel || sel.E1 != null || !ReferenceEquals(AsVar(sel.Seq), a) ||
        !ReferenceEquals(AsVar(sel.E0), fl.LoopIndex) || !TryInt(rhs, out var zeroValue) || zeroValue != 0) {
      Err("CMC010", bodyStmts[0].Tok, "Wipe loop body must be exactly `a[i] := 0`"); return;
    }
    // WipeStep(i), WipeUpTo(n), WipeTrace(length) against those events.
    var def = codecDefault;
    Function G(string name) => def.Members.OfType<Function>().FirstOrDefault(f => f.Name == name && f.IsGhost);
    var step = G("WipeStep"); var upTo = G("WipeUpTo"); var trace = r.Trace;
    if (step == null || upTo == null || trace == null || step.Ins.Count != 1 || upTo.Ins.Count != 1 || trace.Ins.Count != 1) {
      Err("CMC006", m.Tok, "WipeStep/WipeUpTo/WipeTrace are missing or have the wrong arity"); return;
    }
    bool Lit(Expression e, int v) => TryInt(e, out var x) && x == v;
    bool Bool(Expression e, bool v) => Strip(e) is LiteralExpr l && l.Value is bool b && b == v;
    var sl = ConcatLeaves(step.Body).ToList();
    var si = step.Ins[0];
    if (sl.Count != 2 || MarkerCall(sl[0], "LoopCheck") is not FunctionCallExpr c0 || c0.Args.Count != 3 || !Lit(c0.Args[0], 3) || !Bool(c0.Args[1], true) || !ReferenceEquals(AsVar(c0.Args[2]), si) ||
        MarkerCall(sl[1], "Write") is not FunctionCallExpr c1 || c1.Args.Count != 3 || !Lit(c1.Args[0], 4) || !Lit(c1.Args[1], 0) || !ReferenceEquals(AsVar(c1.Args[2]), si)) {
      Err("CMC006", step.Tok, "WipeStep must be exactly LoopCheck(3,true,i) + Write(4,0,i)"); return;
    }
    var n = upTo.Ins[0];
    if (Strip(upTo.Body) is not ITEExpr ui || Strip(ui.Test) is not BinaryExpr ut || ut.ResolvedOp != BinaryExpr.ResolvedOpcode.EqCommon ||
        !ReferenceEquals(AsVar(ut.E0), n) || !Lit(ut.E1, 0) || !IsEmptySeq(ui.Thn)) {
      Err("CMC006", upTo.Tok, "WipeUpTo must be `if n == 0 then [] else WipeUpTo(n-1) + WipeStep(n-1)`"); return;
    }
    var ul = ConcatLeaves(ui.Els).ToList();
    bool NMinus1(Expression e) => Strip(e) is BinaryExpr sb && sb.ResolvedOp == BinaryExpr.ResolvedOpcode.Sub && ReferenceEquals(AsVar(sb.E0), n) && Lit(sb.E1, 1);
    if (ul.Count != 2 || DirectCall(ul[0]) is not FunctionCallExpr u0 || !ReferenceEquals(u0.Function, upTo) || u0.Args.Count != 1 || !NMinus1(u0.Args[0]) ||
        DirectCall(ul[1]) is not FunctionCallExpr u1 || !ReferenceEquals(u1.Function, step) || u1.Args.Count != 1 || !NMinus1(u1.Args[0])) {
      Err("CMC006", upTo.Tok, "WipeUpTo must be `if n == 0 then [] else WipeUpTo(n-1) + WipeStep(n-1)`"); return;
    }
    var len = trace.Ins[0];
    var tl = ConcatLeaves(trace.Body).ToList();
    if (tl.Count != 4 || MarkerCall(tl[0], "LoopBound") is not FunctionCallExpr t0 || t0.Args.Count != 2 || !Lit(t0.Args[0], 1) || !Lit(t0.Args[1], 0) ||
        MarkerCall(tl[1], "LoopBound") is not FunctionCallExpr t1 || t1.Args.Count != 2 || !Lit(t1.Args[0], 2) || !IsVarOrIntWidening(t1.Args[1], len) ||
        DirectCall(tl[2]) is not FunctionCallExpr t2 || !ReferenceEquals(t2.Function, upTo) || t2.Args.Count != 1 || !IsVarOrIntWidening(t2.Args[0], len) ||
        MarkerCall(tl[3], "LoopCheck") is not FunctionCallExpr t3 || t3.Args.Count != 3 || !Lit(t3.Args[0], 3) || !Bool(t3.Args[1], false) || !IsVarOrIntWidening(t3.Args[2], len)) {
      Err("CMC006", trace.Tok, "WipeTrace must be exactly LoopBound(1,0) + LoopBound(2,length) + WipeUpTo(length) + LoopCheck(3,false,length)"); return;
    }
  }

  // ------------------------------------------------- public-only ensures

  // The published trace of every root must be `trace == Trace(args)` (methods) or
  // `F(formals).1 == Trace(args)` (tuple functions), where the arguments mention
  // only the root's public formals, array lengths, and calls to the explicitly
  // released declassification functions.
  void CheckPublicEnsures(Root r) {
    var tfn = r.Trace;
    // Every trace-function parameter must be a declared public value of the root (Wipe: its array length).
    foreach (var p in tfn.Ins)
      if (r.Untraced && !r.Public.Contains(p.Name))
        Err("CMC015", p.Tok, r.Name + ": trace function " + r.TraceFn + " takes the non-public parameter " + p.Name);
    if (r.Untraced) return;
    IEnumerable<Expression> ensures = r.M.Ens.Select(e => e.E);
    var formals = r.M.Ins;
    int found = 0;
    foreach (var raw in ensures) {
      var e = Strip(raw);
      if (e is not BinaryExpr eq || (eq.ResolvedOp != BinaryExpr.ResolvedOpcode.SeqEq && eq.ResolvedOp != BinaryExpr.ResolvedOpcode.EqCommon)) continue;
      var lhs = Strip(eq.E0);
      bool isTrace = lhs is IdentifierExpr id && id.Var.IsGhost && id.Var.Name == "trace" && r.M.Outs.Any(o => ReferenceEquals(o, id.Var));
      if (!isTrace) continue;
      found++;
      var rhs = Strip(eq.E1);
      if (rhs is not FunctionCallExpr call || !ReferenceEquals(call.Function, r.Trace)) {
        Err("CMC015", raw.Tok, r.Name + ": the published trace is not a call of the exact public trace function " + r.TraceFn);
        continue;
      }
      foreach (var arg in call.Args) CheckPublicArg(r, arg, formals);
    }
    if (found != 1) Err("CMC015", r.M.Tok, r.Name + ": expected exactly one ensures clause publishing the trace as " + r.TraceFn + "(public arguments)");
  }

  static bool CallOf(Expression e, string fullName, int arity, out FunctionCallExpr call) {
    call = Strip(e) as FunctionCallExpr;
    return call != null && call.Function != null && call.Function.FullName == fullName && call.Args.Count == arity;
  }

  // The only admitted declassification forms, compared structurally after resolution:
  //   IsCanonical:                 FirstInvalid(T.Ints(a))
  //   Decode, DecodeAndDecompress: DecodeFirstInvalid(T.Bytes(b), d)   (d optionally widened to int)
  bool ApprovedReleased(Root r, FunctionCallExpr fc, IList<Formal> formals) {
    Formal Named(Expression e) => AsVar(e) is Formal f && formals.Contains(f) ? f : null;
    if (fc.Function == null || fc.Function.FullName != CodecModule + "._default." + fc.Function.Name || !r.Released.Contains(fc.Function.Name)) return false;
    if (r.Name == "IsCanonical")
      return fc.Function.Name == "FirstInvalid" && fc.Args.Count == 1 && CallOf(fc.Args[0], "NativeTypes._default.Ints", 1, out var ints) &&
             Named(ints.Args[0]) is Formal fa && fa.Name == "a";
    if (r.Name == "Decode" || r.Name == "DecodeAndDecompress") {
      if (fc.Function.Name != "DecodeFirstInvalid" || fc.Args.Count != 2 || !CallOf(fc.Args[0], "NativeTypes._default.Bytes", 1, out var bytes) ||
          Named(bytes.Args[0]) is not Formal fb || fb.Name != "b") return false;
      var d = Strip(fc.Args[1]);
      if (d is ConversionExpr cv && TypeSig(cv.Type) == "int") d = Strip(cv.E);
      return Named(d) is Formal fd && fd.Name == "d";
    }
    return false;
  }

  void CheckPublicArg(Root r, Expression e, IList<Formal> formals) {
    e = Strip(e);
    if (e is FunctionCallExpr fc && fc.Function != null && r.Released.Contains(fc.Function.Name)) {
      if (!ApprovedReleased(r, fc, formals))
        Err("CMC015", e.Tok, r.Name + ": released call is not in its exact approved form");
      return;
    }
    if (e is MemberSelectExpr ms && ms.MemberName == "Length" && AsVar(ms.Obj) is Formal lf && formals.Contains(lf)) return;
    if (e is IdentifierExpr id) {
      if (!(id.Var is Formal f && formals.Contains(f) && r.Public.Contains(f.Name)))
        Err("CMC015", e.Tok, r.Name + ": the published trace mentions the non-public variable " + id.Var.Name);
      return;
    }
    foreach (var sub in e.SubExpressions) CheckPublicArg(r, sub, formals);
  }

  // ------------------------------------------------------- untraced traces

  // The recorded cost of a call to an untraced function is derived from its
  // own body: exactly the observation events the checker computes for it.
  void CheckUntracedTrace(Root r) {
    var fn = r.Fn;
    var tf = r.Trace;
    if (fn == null || tf == null) return;
    current = r; functionMode = true; nextSite = 1; siteMap.Clear(); loopDepth = 0; traceVar = null;
    var st = new PathState();
    var value = PeelUntraced(fn.Body, st);
    if (value == null) return;
    var alts = ValuePaths(value);
    if (alts == null) return;
    {
      var text = ValueText(value, true, st.Events);
      // Only the bindings the public text (transitively) mentions are public.
      var needed = new List<(IVariable v, Expression rhs)>();
      var mentioned = text;
      for (int li = st.Lets.Count - 1; li >= 0; li--) {
        var l = st.Lets[li];
        if (System.Text.RegularExpressions.Regex.IsMatch(mentioned, "\\b" + l.v.Name + "\\b")) {
          needed.Insert(0, l);
          mentioned += " " + Q(l.rhs);
        }
      }
      var lets = string.Concat(needed.Select(l => "var " + l.v.Name + " := " + Q(l.rhs) + "; "));
      dump.Append("PUBLIC ").Append(r.Name).Append(' ').Append(lets).Append(text == "" ? "[]" : text).Append('\n');
    }
    foreach (var alt in alts) {
      var events = new List<Expected>(st.Events);
      events.AddRange(alt.Events);
      var decisions = new List<(ITEExpr node, bool outcome)>(st.Decisions);
      decisions.AddRange(alt.Decisions);
      MatchTraceFunction(tf, events, decisions, st.Lets, fn.Tok);
      if (reporter.HasErrors) return;
    }
  }

  // Peels lets and ghost statement expressions off an untraced function body,
  // collecting the let units' events; returns the final value expression.
  Expression PeelUntraced(Expression body, PathState st) {
    body = Strip(body);
    if (body is LetExpr le) {
      if (!le.Exact || le.LHSs.Count != 1 || le.RHSs.Count != 1 || le.LHSs[0].Var == null) { Err("CMC006", le.Tok, "untraced function body: unsupported let form"); return null; }
      var unit = new List<Expected>();
      EvalExpr(le.RHSs[0], unit);
      st.Events.AddRange(Coalesce(unit));
      st.Lets.Add((le.LHSs[0].Var, le.RHSs[0]));
      return PeelUntraced(le.Body, st);
    }
    if (body is StmtExpr se) {
      if (!GhostStmtExpr(se)) { Err("CMC006", se.Tok, "untraced function body: executable statement expression " + se.S.GetType().Name); return null; }
      return PeelUntraced(se.E, st);
    }
    return body;
  }

  static bool GhostStmtExpr(StmtExpr se) {
    var s = se.S;
    if (s is AssertStmt || s is HideRevealStmt) return true;
    if (s is CallStmt cs && cs.Method != null && cs.Method.IsLemmaLike) return true;
    if (s is AssignStatement asg) {
      var calls = asg.DescendantsAndSelf.OfType<CallStmt>().ToList();
      return calls.Count > 0 && calls.All(c => c.Method != null && c.Method.IsLemmaLike) && !asg.DescendantsAndSelf.OfType<SingleAssignStmt>().Any();
    }
    if (s is BlockStmt b && b.Body.All(x => x is AssertStmt || x is HideRevealStmt || x is CallStmt c && c.Method != null && c.Method.IsLemmaLike)) return true;
    return false;
  }

  // -------------------------------------------------------- tuple functions

  string FnLabel => "NativeCodec." + current.Name;

  sealed class PathState {
    public List<Expected> Events = new();
    public List<(IVariable v, Expression rhs)> Lets = new();
    public List<(ITEExpr node, bool outcome)> Decisions = new();
  }

  string Q(Expression e) => Str(e);

  // Match the observation events of one path against the body of the public
  // trace function: its parameters stand for the root's formals; each of its own
  // `var` bindings must be the typed-identical binding of the actual body.
  void MatchTraceFunction(Function tf, List<Expected> events, List<(ITEExpr node, bool outcome)> decisions,
                          List<(IVariable v, Expression rhs)> lets, IOrigin tok) {
    var formals = current.Fn.Ins;
    var env = new Dictionary<IVariable, Expression>(ReferenceEqualityComparer.Instance);
    foreach (var p in tf.Ins) {
      var match = formals.FirstOrDefault(x => x.Name == p.Name);
      if (match == null) { Err("CMC006", tf.Tok, tf.Name + " parameter " + p.Name + " is not a formal of " + current.Name); return; }
      env[p] = new IdentifierExpr(tf.Tok, match);
    }
    var body = Strip(tf.Body);
    while (true) {
      if (body is LetExpr le && le.Exact && le.LHSs.Count == 1 && le.RHSs.Count == 1 && le.LHSs[0].Var != null) {
        var pv = le.LHSs[0].Var;
        var code = lets.LastOrDefault(l => l.v.Name == pv.Name);
        bool same;
        var saved = ActiveEnv;
        ActiveEnv = env;
        try { same = code.v != null && TypedEq(code.rhs, le.RHSs[0]); } finally { ActiveEnv = saved; }
        if (!same) { Err("CMC014", le.Tok, tf.Name + ": binding " + pv.Name + " is not typed-identical to the actual binding"); return; }
        env[pv] = new IdentifierExpr(tok, code.v);
        body = Strip(le.Body);
      } else if (body is StmtExpr se && GhostStmtExpr(se)) {
        body = Strip(se.E);
      } else break;
    }
    var leaves = ConcatLeaves(body).Select(l => new Leaf { E = l, Env = env }).ToList();
    if (leaves.Count == 1 && IsEmptySeq(leaves[0].E)) leaves.Clear();
    var packet = new TracePacket { Stmt = null, Leaves = leaves, LeafIndex = 0 };
    var queue = new Queue<(ITEExpr node, bool outcome)>(decisions);
    foreach (var ev in events) {
      ExpandIte(packet, queue);
      if (reporter.HasErrors) return;
      ConsumeOne(packet, ev, tf.Name);
      if (reporter.HasErrors) return;
    }
    ExpandIte(packet, queue);
    if (reporter.HasErrors) return;
    if (!packet.Consumed) { Err("CMC014", tok, tf.Name + " has observations the actual path does not perform"); return; }
    if (queue.Count != 0) { Err("CMC014", tok, tf.Name + " omits an if-expression the actual path evaluates"); return; }
  }

  void ExpandIte(TracePacket p, Queue<(ITEExpr node, bool outcome)> queue) {
    while (p.LeafIndex < p.Leaves.Count && Strip(p.Leaves[p.LeafIndex].E) is ITEExpr gi) {
      if (queue.Count == 0) { Err("CMC014", gi.Tok, FnLabel + ": ghost if-expression with no matching actual if-expression"); return; }
      var (node, outcome) = queue.Dequeue();
      var env = p.Leaves[p.LeafIndex].Env;
      var saved = ActiveEnv;
      ActiveEnv = env;
      bool same;
      try { same = TypedEq(node.Test, gi.Test); } finally { ActiveEnv = saved; }
      if (!same) { Err("CMC014", gi.Tok, FnLabel + ": ghost if-expression test is not typed-identical to the actual test"); return; }
      var chosen = outcome ? gi.Thn : gi.Els;
      var repl = ConcatLeaves(chosen).Select(l => new Leaf { E = l, Env = env }).ToList();
      if (repl.Count == 1 && IsEmptySeq(repl[0].E)) repl.Clear();
      p.Leaves.RemoveAt(p.LeafIndex);
      p.Leaves.InsertRange(p.LeafIndex, repl);
    }
  }

  // Paths through a value expression whose if-expressions may only sit on its
  // spine (the value itself, or an operand of a numeric conversion).
  List<Alt> ValuePaths(Expression value) {
    value = Strip(value);
    if (value is ITEExpr ite) {
      var t = new List<Expected>();
      EvalGuard(ite.Test, t);
      var head = Coalesce(t);
      head.Add(new Expected { Kind = "Branch", Site = Site(ite), Guard = true, Address = ite.Test });
      var result = new List<Alt>();
      foreach (var (branch, outcome) in new[] { (ite.Thn, true), (ite.Els, false) }) {
        var sub = ValuePaths(branch);
        if (sub == null) return null;
        foreach (var a in sub) {
          var alt = new Alt();
          alt.Events.AddRange(head);
          alt.Events.AddRange(a.Events);
          alt.Decisions.Add((ite, outcome));
          alt.Decisions.AddRange(a.Decisions);
          result.Add(alt);
        }
      }
      return result;
    }
    if (value is ConversionExpr cv && Strip(cv.E) is ITEExpr && IsNumericType(cv.Type) && IsNumericType(cv.E.Type))
      return ValuePaths(cv.E);
    if (value.DescendantsAndSelf.Any(x => x is ITEExpr)) {
      Err("CMC014", value.Tok, FnLabel + ": if-expressions are only admitted on the value's spine");
      return null;
    }
    var u = new List<Expected>();
    EvalExpr(value, u);
    var one = new Alt();
    one.Events.AddRange(Coalesce(u));
    return new List<Alt> { one };
  }

  string ValueText(Expression value, bool pub, List<Expected> pre) {
    // Inline/public text of a value-level if-expression ghost trace.
    var sb = new StringBuilder();
    var prefix = EventsText(pre, pub);
    sb.Append(prefix);
    sb.Append(ValueTextRec(value, pub, prefix != ""));
    return sb.ToString();
  }

  string ValueTextRec(Expression value, bool pub, bool needPlus) {
    value = Strip(value);
    if (value is ITEExpr ite) {
      var t = new List<Expected>();
      EvalGuard(ite.Test, t);
      var head = Coalesce(t);
      head.Add(new Expected { Kind = "Branch", Site = Site(ite), Guard = true, Address = ite.Test });
      var sb = new StringBuilder();
      if (needPlus) sb.Append(" + ");
      sb.Append(EventsText(head, pub)).Append(" + (if ").Append(Q(ite.Test)).Append(" then ")
        .Append(OrEmpty(ValueTextRec(ite.Thn, pub, false))).Append(" else ").Append(OrEmpty(ValueTextRec(ite.Els, pub, false))).Append(")");
      return sb.ToString();
    }
    if (value is ConversionExpr cv && Strip(cv.E) is ITEExpr) return ValueTextRec(cv.E, pub, needPlus);
    var u = new List<Expected>();
    EvalExpr(value, u);
    var text = EventsText(Coalesce(u), pub);
    return (needPlus && text != "" ? " + " : "") + text;
  }

  static string OrEmpty(string s) => s == "" ? "[]" : s;

  // -------------------------------------------------- if-expression guards

  int Site(object node) {
    if (!functionMode) return nextSite++;
    if (siteMap.TryGetValue(node, out var s)) return s;
    s = nextSite++;
    siteMap[node] = s;
    return s;
  }

  // ----------------------------------------------------------- method roots

  void CheckMethod(Root r) {
    current = r; functionMode = false; nextSite = 1; loopDepth = 0; traceVar = null; allocations = 0;
    siteMap.Clear();
    var m = r.M;
    if (m.Body is not BlockStmt) { Err("CMC002", m.Tok, "NativeCodec." + r.Name + ": method body is not a block"); return; }
    var traces = m.Outs.Where(o => o.IsGhost && o.Name == "trace" && TypeSig(o.Type) == "seq<int>").ToList();
    if (traces.Count != 1) { Err("CMC002", m.Tok, "NativeCodec." + r.Name + ": expected exactly one ghost seq<int> output named trace"); return; }
    traceVar = traces[0];
    CollectPackets(m);
    ValidatePacketStructure();
    CollectDefinitions(m);
    CheckHiddenGhostWrites(m);
    if (reporter.HasErrors) return;

    var state = new BlockState { Block = m.Body, Packets = PacketsForBlock(m.Body) };
    if (state.Current != null && state.Current.Initial && state.Current.Leaves.Count == 0) state.PacketIndex++;
    ProcessBlock(state);
    if (reporter.HasErrors) return;
    var left = NextPacket(state);
    if (left != null) { Err("CMC004", left.Stmt.Tok, "NativeCodec." + r.Name + ": extra unobserved trace packet"); return; }
    foreach (var kv in packetsByBlock) {
      if (kv.Key == m.Body) continue;
      if (kv.Value.Any(p => !p.Consumed))
        Err("CMC004", kv.Value.First(p => !p.Consumed).Stmt.Tok, "NativeCodec." + r.Name + ": extra unobserved trace packet in nested block");
    }
    if (reporter.HasErrors) return;
    int wantAlloc = AllocTable.ContainsKey(r.Name) ? 1 : 0;
    if (allocations != wantAlloc) Err("CMC010", m.Tok, "NativeCodec." + r.Name + ": expected exactly " + wantAlloc + " array allocation(s), found " + allocations);
  }

  // ------------------------------------------------------ packet structure

  bool IsTraceAssignment(Statement s, out AssignStatement assign) {
    assign = null;
    if (s is AssignStatement a && a.Lhss.Count == 1 && ReferenceEquals(AsVar(a.Lhss[0]), traceVar)) {
      assign = a;
      return true;
    }
    if (s is VarDeclStmt vd && vd.Locals.Count == 1 && ReferenceEquals(vd.Locals[0], traceVar) &&
        vd.Assign is AssignStatement va && va.Lhss.Count == 1) {
      assign = va;
      return true;
    }
    if (s is SingleAssignStmt sa && ReferenceEquals(AsVar(sa.Lhs), traceVar)) return true;
    return false;
  }

  List<Leaf> BuildLeaves(Expression e) => ConcatLeaves(e).Select(l => new Leaf { E = l }).ToList();

  List<TracePacket> PacketsForBlock(BlockStmt block) {
    if (packetsByBlock.TryGetValue(block, out var cached)) return cached;
    var list = new List<TracePacket>();
    for (int i = 0; i < block.Body.Count; i++) {
      var s = block.Body[i];
      if (!IsTraceAssignment(s, out var assign)) continue;
      var packet = new TracePacket { Stmt = s, Block = block, Index = i };
      Expression rhsExpr;
      if (assign != null) {
        if (assign.Rhss.Count != 1 || assign.Rhss[0] is not ExprRhs er) {
          Err("CMC003", s.Tok, "trace packet must have exactly one expression RHS");
          continue;
        }
        rhsExpr = er.Expr;
      } else {
        var sa = (SingleAssignStmt)s;
        if (sa.Rhs is not ExprRhs er) {
          Err("CMC003", s.Tok, "trace packet must have exactly one expression RHS");
          continue;
        }
        rhsExpr = er.Expr;
      }
      packet.Leaves = IsEmptySeq(rhsExpr) ? new List<Leaf>() : BuildLeaves(rhsExpr);
      list.Add(packet);
      allPackets.Add(packet);
    }
    packetsByBlock[block] = list;
    return list;
  }

  void CollectPackets(Method m) {
    packetsByBlock.Clear();
    allPackets.Clear();
    foreach (var block in m.Body.DescendantsAndSelf.OfType<BlockStmt>()) PacketsForBlock(block);
  }

  void ValidatePacketStructure() {
    initialPacketPos = -1;
    if (allPackets.Count == 0) {
      Err("CMC003", current.M.Tok, "NativeCodec." + current.Name + ": no trace assignment");
      return;
    }
    allPackets.Sort((a, b) => {
      int pa = Pos(a.Stmt.Tok), pb = Pos(b.Stmt.Tok);
      if (pa != pb) return pa.CompareTo(pb);
      return (a.Stmt.Tok?.StartToken?.col ?? 0).CompareTo(b.Stmt.Tok?.StartToken?.col ?? 0);
    });
    for (int i = 0; i < allPackets.Count; i++) {
      var p = allPackets[i];
      p.Initial = i == 0;
      if (!p.Stmt.IsGhost) Err("CMC003", p.Stmt.Tok, "trace packet must be a ghost assignment");
      if (p.Initial) {
        initialPacketPos = Pos(p.Stmt.Tok);
        if (p.Block != current.M.Body)
          Err("CMC003", p.Stmt.Tok, "initial trace packet must be a direct top-level method statement");
        if (p.Leaves.Count == 0) {
          Expression resetExpr = null;
          var ra = p.Stmt as AssignStatement ?? (p.Stmt as VarDeclStmt)?.Assign as AssignStatement;
          if (ra != null && ra.Rhss.Count == 1 && ra.Rhss[0] is ExprRhs aer) resetExpr = aer.Expr;
          if (p.Stmt is SingleAssignStmt saReset && saReset.Rhs is ExprRhs ser) resetExpr = ser.Expr;
          if (!IsEmptySeq(resetExpr)) Err("CMC003", p.Stmt.Tok, "initial trace reset must be the actual empty sequence");
        } else {
          foreach (var leaf in p.Leaves)
            if (Mentions(leaf.E, traceVar)) Err("CMC003", leaf.E.Tok, "initial event packet may not read the trace");
        }
      } else {
        if (p.Leaves.Count == 0 || !ReferenceEquals(AsVar(p.Leaves[0].E), traceVar)) {
          Err("CMC003", p.Stmt.Tok, "later trace update must append to the same trace as its first leaf");
          continue;
        }
        for (int j = 1; j < p.Leaves.Count; j++)
          if (Mentions(p.Leaves[j].E, traceVar))
            Err("CMC003", p.Leaves[j].E.Tok, "trace may appear only once, as the first leaf");
        if (p.Leaves.Count == 1)
          Err("CMC003", p.Stmt.Tok, "later trace packet must contain observations, not an empty reset");
        p.LeafIndex = 1;
      }
    }
  }

  void CollectDefinitions(Method m) {
    definitions.Clear();
    var assigns = m.Body.DescendantsAndSelf.OfType<AssignStatement>().ToList();
    var wrapped = new HashSet<SingleAssignStmt>(ReferenceEqualityComparer.Instance);
    foreach (var a in assigns)
      foreach (var sa in a.DescendantsAndSelf.OfType<SingleAssignStmt>()) wrapped.Add(sa);
    foreach (var a in assigns)
      for (int i = 0; i < a.Lhss.Count; i++) {
        var v = AsVar(a.Lhss[i]);
        if (v != null) AddDefinition(v, a);
      }
    foreach (var sa in m.Body.DescendantsAndSelf.OfType<SingleAssignStmt>()) {
      if (wrapped.Contains(sa)) continue;
      var v = AsVar(sa.Lhs);
      if (v != null) AddDefinition(v, sa);
    }
    foreach (var ast in m.Body.DescendantsAndSelf.OfType<AssignSuchThatStmt>())
      foreach (var lhs in ast.Lhss) {
        var v = AsVar(lhs);
        if (v != null) AddDefinition(v, ast);
      }
    var allCalls = m.Body.DescendantsAndSelf.OfType<CallStmt>().ToList();
    var wrappedCalls = new HashSet<CallStmt>(ReferenceEqualityComparer.Instance);
    foreach (var a in assigns)
      foreach (var cs in a.DescendantsAndSelf.OfType<CallStmt>()) wrappedCalls.Add(cs);
    foreach (var sa in m.Body.DescendantsAndSelf.OfType<SingleAssignStmt>())
      foreach (var cs in sa.DescendantsAndSelf.OfType<CallStmt>()) wrappedCalls.Add(cs);
    foreach (var cs in allCalls) {
      if (wrappedCalls.Contains(cs)) continue;
      for (int i = 0; i < cs.Lhs.Count; i++) {
        var v = AsVar(cs.Lhs[i]);
        if (v != null) AddDefinition(v, cs);
      }
    }
  }

  void AddDefinition(IVariable v, Statement stmt) {
    if (!definitions.TryGetValue(v, out var list)) definitions[v] = list = new List<Definition>();
    list.Add(new Definition { Var = v, Stmt = stmt });
  }

  static bool IsWithin(Statement inner, Statement outer) {
    if (ReferenceEquals(inner, outer)) return true;
    foreach (var s in outer.DescendantsAndSelf.OfType<Statement>())
      if (ReferenceEquals(s, inner)) return true;
    return false;
  }

  void CheckHiddenGhostWrites(Method m) {
    foreach (var s in m.Body.DescendantsAndSelf.OfType<Statement>()) {
      if (s is CallStmt cs && cs.Lhs.Any(l => ReferenceEquals(AsVar(l), traceVar)))
        Err("CMC003", cs.Tok, "call output cannot clobber the trace");
      if (s is AssignStatement a && a.Lhss.Count > 1 && a.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
        Err("CMC003", a.Tok, "trace may not be assigned in a parallel statement");
      if (s is AssignSuchThatStmt ast && ast.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
        Err("CMC003", ast.Tok, "trace may not be assigned by a such-that statement");
      if (s is IfStmt || s is WhileStmt || s is ForLoopStmt || s is ForallStmt ||
          s is AlternativeLoopStmt || s is MatchStmt || s is NestedMatchStmt) {
        if (s.IsGhost) {
          foreach (var hidden in s.DescendantsAndSelf.OfType<AssignStatement>())
            if (hidden.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
              Err("CMC003", hidden.Tok, "hidden ghost-branch trace assignment is not supported");
          foreach (var x in s.DescendantsAndSelf.OfType<SingleAssignStmt>())
            if (ReferenceEquals(AsVar(x.Lhs), traceVar))
              Err("CMC003", x.Tok, "hidden ghost-branch trace assignment is not supported");
        }
      }
    }
  }

  // -------------------------------------------------- stream consumption

  TracePacket NextPacket(BlockState st) {
    while (st.PacketIndex < st.Packets.Count && st.Packets[st.PacketIndex].Consumed) st.PacketIndex++;
    return st.Current;
  }

  static HashSet<object> MentionKeys(IEnumerable<Expression> es) {
    var set = new HashSet<object>(ReferenceEqualityComparer.Instance);
    foreach (var e in es) {
      if (e == null) continue;
      foreach (var x in e.DescendantsAndSelf) {
        if (x is IdentifierExpr id) set.Add(id.Var);
        else if (x is AutoGhostIdentifierExpr ag) set.Add(ag.Var);
        else if (x is MemberSelectExpr ms && ms.Member is Field f) set.Add(f);
      }
    }
    return set;
  }

  static void AddWrite(HashSet<object> keys, Expression lhs) {
    lhs = Strip(lhs);
    if (lhs is IdentifierExpr || lhs is AutoGhostIdentifierExpr) { keys.Add(AsVar(lhs)); return; }
    if (lhs is SeqSelectExpr ss) { AddWrite(keys, ss.Seq); return; }
    if (lhs is MemberSelectExpr ms) { AddWrite(keys, ms.Obj); return; }
  }

  static HashSet<object> WritesOf(Statement x) {
    var keys = new HashSet<object>(ReferenceEqualityComparer.Instance);
    foreach (var d in x.DescendantsAndSelf.OfType<Statement>()) {
      if (d.IsGhost) continue;
      if (d is SingleAssignStmt sa) AddWrite(keys, sa.Lhs);
      else if (d is CallStmt cs) foreach (var l in cs.Lhs) AddWrite(keys, l);
      else if (d is AssignSuchThatStmt ast) foreach (var l in ast.Lhss) AddWrite(keys, l);
      else if (d is VarDeclStmt vd) foreach (var l in vd.Locals) keys.Add(l);
    }
    return keys;
  }

  static bool HasReturn(Statement x) => x.DescendantsAndSelf.OfType<ReturnStmt>().Any();

  // A marker argument is evaluated at its packet; the actual operation is
  // evaluated at its statement.  The two agree only if nothing in between
  // exits early or rewrites an operand the marker mentions.
  void CheckPlacement(BlockState st, TracePacket p, int s, Expected ev) {
    var body = st.Block.Body;
    bool compound = body[s] is IfStmt || body[s] is ForLoopStmt;
    var mentions = ev.Kind == "Call" || ev.Kind == "Child" || ev.Kind == "PureTrace" || ev.Kind == "Ops"
      ? new HashSet<object>(ReferenceEqualityComparer.Instance) : MentionKeys(lastArgs);
    if (p.Index < s) {
      for (int i = p.Index + 1; i < s; i++) {
        var x = body[i];
        if (x.IsGhost) continue;
        if (HasReturn(x)) { Err("CMC013", x.Tok, "early return between a trace packet and the operation it records"); return; }
        if (WritesOf(x).Overlaps(mentions)) { Err("CMC013", x.Tok, "executable statement rewrites an operand of a marker recorded before the operation"); return; }
      }
    } else {
      if (compound) { Err("CMC013", p.Stmt.Tok, "observations of a compound statement must precede it"); return; }
      for (int i = s; i < p.Index; i++) {
        var x = body[i];
        if (x.IsGhost) continue;
        if (HasReturn(x)) { Err("CMC013", x.Tok, "early return between an operation and the trace packet that records it"); return; }
        if (WritesOf(x).Overlaps(mentions)) { Err("CMC013", x.Tok, "executable statement rewrites an operand of a marker recorded after the operation"); return; }
      }
    }
  }

  TracePacket ConsumeLeaf(BlockState st, int s, Expected ev, string what) {
    var p = NextPacket(st);
    if (p == null) {
      Err(ev.Kind == "Child" || ev.Kind == "PureTrace" ? "CMC005" : "CMC004", st.Block.Body[s].Tok, "missing " + ev.Kind + " observation in " + what);
      return null;
    }
    ConsumeOne(p, ev, what);
    if (reporter.HasErrors) return null;
    CheckPlacement(st, p, s, ev);
    if (reporter.HasErrors) return null;
    return p;
  }

  TracePacket ConsumeAll(BlockState st, int s, List<Expected> events, string what) {
    TracePacket last = null;
    foreach (var ev in events) {
      last = ConsumeLeaf(st, s, ev, what);
      if (last == null) return null;
    }
    return last;
  }

  void RequireClosedBefore(BlockState st, int s, TracePacket last, string what) {
    if (last != null && !last.Consumed) { Err("CMC004", last.Stmt.Tok, what + " packet has extra observations"); return; }
    var next = NextPacket(st);
    if (next != null && next.Index < s)
      Err("CMC004", next.Stmt.Tok, what + ": trailing observations are recorded before the statement but belong after it");
  }

  // --------------------------------------------------------- statements

  void ProcessBlock(BlockState state) {
    for (int i = 0; i < state.Block.Body.Count; i++) {
      var s = state.Block.Body[i];
      if (s.IsGhost) { CheckGhostStatement(s, state); continue; }
      ProcessExecutable(s, state, i);
      if (reporter.HasErrors) return;
    }
  }

  bool IsPacketStatement(BlockState state, Statement s) => state.Packets.Any(p => ReferenceEquals(p.Stmt, s));

  void CheckGhostStatement(Statement s, BlockState state) {
    if (IsPacketStatement(state, s)) return;
    foreach (var cs in s.DescendantsAndSelf.OfType<CallStmt>()) {
      if (cs.Method == null) { Err("CMC008", cs.Tok, "unresolved ghost call target"); continue; }
      if (byMethod.ContainsKey(cs.Method))
        Err("CMC003", cs.Tok, "ghost statement cannot invoke the executable method " + cs.Method.FullName);
      else if (!cs.Method.IsGhost && !cs.Method.IsLemmaLike)
        Err("CMC004", cs.Tok, "unobserved executable call in a ghost statement: " + cs.Method.FullName);
    }
  }

  void ProcessExecutable(Statement s, BlockState state, int index) {
    if (s is ForLoopStmt fl) { ProcessLoop(fl, state, index); return; }
    if (s is IfStmt iff) { ProcessIf(iff, state, index); return; }
    if (s is ReturnStmt rs) { ProcessReturn(rs, state, index); return; }
    if (s is VarDeclStmt vd) {
      if (vd.Assign == null) return;
      if (vd.Assign is not AssignStatement asg) { Err("CMC008", vd.Tok, "unsupported variable declaration assignment form"); return; }
      ProcessAssignLike(vd, asg.Lhss, asg.Rhss, state, index);
      return;
    }
    if (s is AssignStatement a) { ProcessAssignLike(s, a.Lhss, a.Rhss, state, index); return; }
    if (s is SingleAssignStmt sa) {
      ProcessAssignLike(s, new List<Expression> { sa.Lhs }, new List<AssignmentRhs> { sa.Rhs }, state, index);
      return;
    }
    if (s is CallStmt bare) { ProcessEffectCall(s, bare, state, index); return; }
    if (s is BlockStmt nested) {
      var child = new BlockState { Block = nested, Packets = PacketsForBlock(nested) };
      ProcessBlock(child);
      if (NextPacket(child) != null) Err("CMC004", NextPacket(child).Stmt.Tok, "extra unobserved trace packet in nested block");
      return;
    }
    Err("CMC008", s.Tok, "unsupported executable statement " + s.GetType().Name);
  }

  // `return;` is the only admitted exit.  It must end its block and follow the
  // initial packet; it may sit inside a loop (IsCanonical's declassified exit).
  void ProcessReturn(ReturnStmt rs, BlockState state, int index) {
    if ((rs.Rhss != null && rs.Rhss.Count != 0) || rs.HiddenUpdate != null) {
      Err("CMC013", rs.Tok, "only a bare `return;` is admitted");
      return;
    }
    if (index != state.Block.Body.Count - 1) {
      Err("CMC013", rs.Tok, "return must be the last statement of its block");
      return;
    }
    if (initialPacketPos < 0 || Pos(rs.Tok) < initialPacketPos)
      Err("CMC013", rs.Tok, "return precedes the initial trace packet");
  }

  // ------------------------------------------------------ assignments

  static bool IsSimpleIndex(Expression idx) {
    idx = Strip(idx);
    var v = AsVar(idx);
    return idx is LiteralExpr || (v != null && !v.IsGhost);
  }

  void ProcessAssignLike(Statement top, List<Expression> lhss, List<AssignmentRhs> rhss, BlockState state, int index) {
    var calls = top.DescendantsAndSelf.OfType<CallStmt>().ToList();
    if (calls.Count > 0) {
      if (calls.Count != 1) { Err("CMC005", top.Tok, "exactly one effectful call per executable statement is supported"); return; }
      ProcessEffectCall(top, calls[0], state, index);
      return;
    }
    if (lhss.Count != 1 || rhss.Count != 1) { Err("CMC004", top.Tok, "ordinary assignment must have exactly one LHS and one RHS"); return; }
    if (rhss[0] is TypeRhs tr) {
      if (tr.ArrayDimensions == null) { Err("CMC008", tr.Tok, "object construction is not admitted in NativeCodec"); return; }
      ProcessAlloc(top, lhss[0], tr, state, index);
      return;
    }
    if (rhss[0] is not ExprRhs er) { Err("CMC008", top.Tok, "unsupported assignment RHS " + rhss[0].GetType().Name); return; }
    if (lhss.Any(l => ReferenceEquals(AsVar(l), traceVar))) { Err("CMC003", top.Tok, "trace assignment is not a well-formed packet"); return; }
    var events = new List<Expected>();
    var lhs = Strip(lhss[0]);
    if (lhs is IdentifierExpr || lhs is AutoGhostIdentifierExpr) {
      var v = AsVar(lhs);
      if (v == null || v.IsGhost) { Err("CMC004", lhs.Tok, "scalar assignment target must be a non-ghost local/formal/output"); return; }
      if (v.Type.NormalizeExpand() is UserDefinedType ut && ut.IsArrayType) {
        Err("CMC010", lhs.Tok, "array alias assignment is unsupported; only fresh allocation or call results are registered");
        return;
      }
      EvalExpr(er.Expr, events);
      if (reporter.HasErrors) return;
    } else if (lhs is SeqSelectExpr sel && sel.SelectOne && sel.E1 == null) {
      var role = RoleOf(sel.Seq);
      if (role < 0) { Err("CMC010", sel.Seq.Tok, "array write target has no registered role identity"); return; }
      if (!IsSimpleIndex(sel.E0)) { Err("CMC004", sel.E0.Tok, "array write index must be a literal or simple non-ghost variable"); return; }
      EvalExpr(er.Expr, events);
      if (reporter.HasErrors) return;
      events = Coalesce(events);
      events.Add(new Expected { Kind = "Write", Site = Site(sel), Role = role, Address = sel.E0 });
      ConsumeAll(state, index, events, "ordinary assignment");
      return;
    } else { Err("CMC008", lhs.Tok, "unsupported assignment LHS " + lhs.GetType().Name); return; }

    events = Coalesce(events);
    if (events.Count == 0) return;
    ConsumeAll(state, index, events, "ordinary assignment");
  }

  int RoleOf(Expression arrayExpr) {
    arrayExpr = Strip(arrayExpr);
    string key = null;
    var v = AsVar(arrayExpr);
    if (v != null && !v.IsGhost) {
      var ty = TypeSig(v.Type);
      if (ty != AI && ty != AB) return -1;
      key = current.Name + ":" + v.Name;
      // Inputs/outputs/locals of the current root only: the variable must be one of its own declarations.
      if (!OwnsVariable(v)) return -1;
    } else if (arrayExpr is MemberSelectExpr ms && ms.Member is DatatypeDestructor && ms.MemberName == "words" &&
               AsVar(ms.Obj) is IVariable ov && !ov.IsGhost && TypeSig(ov.Type) == DR && OwnsVariable(ov)) {
      key = current.Name + ":" + ov.Name + ".words";
    }
    return key != null && RoleTable.TryGetValue(key, out var role) ? role : -1;
  }

  bool OwnsVariable(IVariable v) {
    if (current.IsMethod)
      return current.M.Ins.Any(x => ReferenceEquals(x, v)) || current.M.Outs.Any(x => ReferenceEquals(x, v)) || v is LocalVariable;
    return current.Fn.Ins.Any(x => ReferenceEquals(x, v));
  }

  void ProcessAlloc(Statement top, Expression lhsExpr, TypeRhs tr, BlockState state, int index) {
    if (tr.ArrayDimensions == null || tr.ArrayDimensions.Count != 1) { Err("CMC010", tr.Tok, "allocation must have exactly one array dimension"); return; }
    if (tr.InitCall != null || tr.InitDisplay != null || tr.ElementInit != null || tr.Bindings != null || tr.Path != null) {
      Err("CMC010", tr.Tok, "allocation may not carry initializers, init calls or nondefault bindings/path");
      return;
    }
    var dim = tr.ArrayDimensions[0];
    var lhs = Strip(lhsExpr);
    var v = AsVar(lhs);
    string elem = TypeSig(tr.EType);
    if (v == null || v.IsGhost || !AllocTable.TryGetValue(current.Name, out var want) || v.Name != want.name || elem != want.elem ||
        !(v is LocalVariable || current.M.Outs.Any(x => ReferenceEquals(x, v)))) {
      Err("CMC010", lhsExpr.Tok, current.Name + ": allocation target/element type is not admitted");
      return;
    }
    allocations++;
    var events = new List<Expected>();
    EvalExpr(dim, events);
    if (reporter.HasErrors) return;
    events = Coalesce(events);
    events.Add(new Expected { Kind = "Alloc", Site = Site(tr), Address = dim });
    ConsumeAll(state, index, events, "allocation");
  }

  // ------------------------------------------------------------- calls

  void ProcessEffectCall(Statement top, CallStmt cs, BlockState state, int index) {
    if (cs.Method == null) { Err("CMC005", cs.Tok, "effectful call has no resolved method target"); return; }
    var m = cs.Method;
    if (!byMethod.TryGetValue(m, out var callee)) { Err("CMC005", cs.Tok, "unregistered effectful callee " + m.FullName); return; }
    if (cs.Receiver != null && cs.Receiver is not StaticReceiverExpr && Strip(cs.Receiver) is not ThisExpr) {
      Err("CMC005", cs.Tok, "NativeCodec calls must be static");
      return;
    }
    if (callee.Untraced) {
      if (cs.Lhs.Count != 0 || m.Outs.Count != 0) { Err("CMC005", cs.Tok, "untraced method " + callee.Name + " has no outputs"); return; }
      var uargs = new List<Expected>();
      foreach (var arg in cs.Args) EvalExpr(arg, uargs);
      if (reporter.HasErrors) return;
      var uev = Coalesce(uargs);
      uev.Add(new Expected { Kind = "Call", Site = Site(cs), Target = callee.Id, Arity = cs.Args.Count });
      uev.Add(new Expected { Kind = "PureTrace", CallArgs = cs.Args, Callee = callee });
      ConsumeAll(state, index, uev, "untraced effectful call");
      return;
    }
    if (cs.Lhs.Count != m.Outs.Count) { Err("CMC005", cs.Tok, "call output count does not match the exact callee signature"); return; }
    IVariable child = null;
    var writes = new List<(Expression sel, int role)>();
    for (int i = 0; i < cs.Lhs.Count; i++) {
      var formal = m.Outs[i];
      var l = Strip(cs.Lhs[i]);
      if (!formal.IsGhost && l is SeqSelectExpr sel && sel.E1 == null) {
        var role = RoleOf(sel.Seq);
        if (role < 0) { Err("CMC010", sel.Seq.Tok, "call output array element target has no registered role identity"); return; }
        if (!IsSimpleIndex(sel.E0)) { Err("CMC004", sel.E0.Tok, "array write index must be a literal or simple non-ghost variable"); return; }
        if (!TypeEq(sel.Type, formal.Type)) { Err("CMC005", l.Tok, "call output type does not match the exact callee output " + i); return; }
        writes.Add((sel, role));
        continue;
      }
      var v = AsVar(l);
      if (v == null) { Err("CMC005", cs.Lhs[i].Tok, "call output binding is not a resolved variable"); return; }
      if (v.IsGhost != formal.IsGhost) { Err("CMC005", cs.Lhs[i].Tok, "call output ghostness does not match the exact callee output " + i); return; }
      if (!TypeEq(v.Type, formal.Type)) { Err("CMC005", cs.Lhs[i].Tok, "call output type does not match the exact callee output " + i); return; }
      if (ReferenceEquals(v, traceVar)) { Err("CMC003", cs.Lhs[i].Tok, "call output cannot clobber the trace"); return; }
      if (formal.IsGhost) {
        if (child != null) { Err("CMC005", cs.Tok, "exactly one ghost trace output is supported"); return; }
        child = v;
      }
    }
    if (child == null) { Err("CMC005", cs.Tok, "effectful call has no ghost child trace output"); return; }
    if (!definitions.TryGetValue(child, out var childDefs) || childDefs.Count != 1 || !IsWithin(childDefs[0].Stmt, top)) {
      Err("CMC005", cs.Tok, "effectful child trace local must have exactly one defining output in this call");
      return;
    }
    var argEvents = new List<Expected>();
    foreach (var arg in cs.Args) EvalExpr(arg, argEvents);
    if (reporter.HasErrors) return;
    var events = Coalesce(argEvents);
    events.Add(new Expected { Kind = "Call", Site = Site(cs), Target = callee.Id, Arity = cs.Args.Count });
    events.Add(new Expected { Kind = "Child", Address = null, ChildLocal = child });
    foreach (var (sel, role) in writes)
      events.Add(new Expected { Kind = "Write", Site = Site(sel), Role = role, Address = ((SeqSelectExpr)sel).E0 });
    ConsumeAll(state, index, events, "effectful call");
  }

  // ------------------------------------------------------------- loops

  void ProcessLoop(ForLoopStmt fl, BlockState state, int index) {
    if (!fl.GoingUp) { Err("CMC011", fl.Tok, "only finite ascending for loops are supported"); return; }
    if (fl.LoopIndex == null || fl.LoopIndex.IsGhost || TypeSig(fl.LoopIndex.Type) != "NativeTypes.I") {
      Err("CMC011", fl.Tok, "loop iterator must be a non-ghost NativeTypes.I bound variable");
      return;
    }
    var start = fl.Start;
    var end = fl.End;
    if (end == null || fl.Body == null) { Err("CMC011", fl.Tok, "unbounded/bodyless for loop is unsupported"); return; }
    var endVariables = new HashSet<IVariable>(ReferenceEqualityComparer.Instance);
    foreach (var expression in end.DescendantsAndSelf.OfType<Expression>()) {
      var variable = AsVar(expression);
      if (variable != null) endVariables.Add(variable);
    }
    foreach (var variable in endVariables)
      if (definitions.TryGetValue(variable, out var defs) && defs.Any(d => IsWithin(d.Stmt, fl.Body))) {
        Err("CMC011", fl.Tok, "loop end expression variable is assigned inside the loop body");
        return;
      }
    // Dafny evaluates start and end once, before entry; their operations are one packet.
    var boundOps = new List<Expected>();
    EvalExpr(start, boundOps);
    EvalExpr(end, boundOps);
    if (reporter.HasErrors) return;
    if (boundOps.Any(e => e.Kind != "Ops")) { Err("CMC011", fl.Tok, "loop bound expressions with calls or reads are unsupported"); return; }
    int startSite = Site(fl), endSite = nextSite++, checkSite = nextSite++;
    var boundEvents = Coalesce(boundOps);
    boundEvents.Add(new Expected { Kind = "LoopBound", Site = startSite, Address = start });
    boundEvents.Add(new Expected { Kind = "LoopBound", Site = endSite, Address = end });
    var lastBound = ConsumeAll(state, index, boundEvents, "loop bound");
    if (lastBound == null) return;
    RequireClosedBefore(state, index, lastBound, "loop");
    if (reporter.HasErrors) return;

    var body = new BlockState { Block = fl.Body, Packets = PacketsForBlock(fl.Body) };
    ConsumeLoopCheck(body, checkSite, fl.LoopIndex, true);
    if (reporter.HasErrors) return;
    loopDepth++;
    ProcessBlock(body);
    loopDepth--;
    if (reporter.HasErrors) return;
    if (NextPacket(body) != null) { Err("CMC011", NextPacket(body).Stmt.Tok, "extra unobserved trace packet in loop body"); return; }

    var exit = NextPacket(state);
    if (exit == null || exit.Index <= index) { Err("CMC011", fl.Tok, "missing LoopCheck(false,end) after loop"); return; }
    for (int k = index + 1; k < exit.Index; k++)
      if (!state.Block.Body[k].IsGhost) { Err("CMC011", state.Block.Body[k].Tok, "executable statement between a loop and its LoopCheck(false,end) packet"); return; }
    var exitEvent = new Expected { Kind = "LoopCheck", Site = checkSite, Guard = false, Iteration = end };
    ConsumeOne(exit, exitEvent, "loop false exit");
    if (reporter.HasErrors) return;
    if (!exit.Consumed) Err("CMC011", exit.Stmt.Tok, "loop false-exit packet has extra observations");
  }

  void ConsumeLoopCheck(BlockState body, int checkSite, IVariable loopVar, bool guard) {
    var p = NextPacket(body);
    if (p == null) { Err("CMC011", body.Block.Tok, "missing LoopCheck(true,iterator) at loop body entry"); return; }
    for (int i = 0; i < p.Index; i++)
      if (!body.Block.Body[i].IsGhost) {
        Err("CMC011", body.Block.Body[i].Tok, "LoopCheck must precede every executable loop-body statement");
        return;
      }
    var leaf = p.Leaves[p.LeafIndex];
    if (!IsMarker(leaf.E, "LoopCheck")) { Err("CMC011", leaf.E.Tok, "loop body must begin with LoopCheck(true,iterator)"); return; }
    ConsumeOne(p, new Expected { Kind = "LoopCheck", Site = checkSite, Guard = guard, IterationVar = loopVar }, "loop entry check");
  }

  // ---------------------------------------------------------------- if

  void ProcessIf(IfStmt iff, BlockState state, int index) {
    if (iff.IsBindingGuard) { Err("CMC012", iff.Tok, "binding if-guards are unsupported"); return; }
    var events = new List<Expected>();
    EvalGuard(iff.Guard, events);
    if (reporter.HasErrors) return;
    events = Coalesce(events);
    events.Add(new Expected { Kind = "Branch", Site = Site(iff), Guard = true, Address = iff.Guard });
    var last = ConsumeAll(state, index, events, "if guard");
    if (last == null) return;
    RequireClosedBefore(state, index, last, "if");
    if (reporter.HasErrors) return;

    var thn = new BlockState { Block = iff.Thn, Packets = PacketsForBlock(iff.Thn) };
    ProcessBlock(thn);
    if (reporter.HasErrors) return;
    if (NextPacket(thn) != null) Err("CMC012", NextPacket(thn).Stmt.Tok, "extra unobserved packet in then-branch");
    if (iff.Els is BlockStmt els) {
      var eb = new BlockState { Block = els, Packets = PacketsForBlock(els) };
      ProcessBlock(eb);
      if (reporter.HasErrors) return;
      if (NextPacket(eb) != null) Err("CMC012", NextPacket(eb).Stmt.Tok, "extra unobserved packet in else-branch");
    } else if (iff.Els != null) {
      Err("CMC012", iff.Els.Tok, "else branch must be a block");
    }
  }

  // Guard evaluation.  `a || b` / `a && b` records Branch(site, a) after a's
  // events; b's events, if any, happen only when a does not short-circuit and
  // are recorded as a conditional (if a then [] else tail / if a then tail else []).
  void EvalGuard(Expression e, List<Expected> events) {
    e = Strip(e);
    if (e is LiteralExpr lit && lit.Value is bool) return;
    if (e is UnaryOpExpr u && u.ResolvedOp == UnaryOpExpr.ResolvedOpcode.BoolNot) { EvalGuard(u.E, events); return; }
    if (e is BinaryExpr o && (o.ResolvedOp == BinaryExpr.ResolvedOpcode.Or || o.ResolvedOp == BinaryExpr.ResolvedOpcode.And)) {
      bool isAnd = o.ResolvedOp == BinaryExpr.ResolvedOpcode.And;
      EvalGuard(o.E0, events);
      events.Add(new Expected { Kind = "Branch", Site = Site(o), Guard = true, Address = o.E0 });
      var tail = new List<Expected>();
      EvalGuard(o.E1, tail);
      var tailEvents = Coalesce(tail);
      if (tailEvents.Count != 0) {
        if (functionMode) { Err("CMC014", o.Tok, FnLabel + ": short-circuit operands with observable work are unsupported in functions"); return; }
        events.Add(new Expected { Kind = "Cond", Test = o.E0, TailWhenTrue = isAnd, Tail = tailEvents });
      }
      return;
    }
    if (e is BinaryExpr b && IsComparison(b.ResolvedOp)) {
      bool numeric = IsNumericType(b.E0.Type) && IsNumericType(b.E1.Type);
      bool boolean = b.E0.Type.NormalizeExpand() is BoolType && b.E1.Type.NormalizeExpand() is BoolType;
      if (!numeric && !boolean) { Err("CMC012", b.Tok, "branch guard comparison must use admitted numeric (or Boolean) operands"); return; }
      EvalExpr(b.E0, events);
      EvalExpr(b.E1, events);
      return;
    }
    if (e.Type.NormalizeExpand() is BoolType) { EvalExpr(e, events); return; }
    Err("CMC012", e.Tok, "unsupported branch guard expression " + e.GetType().Name);
  }

  // ------------------------------------------------------- expressions

  static List<Expected> Coalesce(List<Expected> events) {
    var result = new List<Expected>();
    foreach (var ev in events) {
      if (ev.Kind == "Ops" && result.Count > 0 && result[result.Count - 1].Kind == "Ops") {
        var prev = result[result.Count - 1];
        var sum = new int[7];
        for (int i = 0; i < 7; i++) sum[i] = prev.Ops[i] + ev.Ops[i];
        result[result.Count - 1] = new Expected { Kind = "Ops", Ops = sum };
      } else {
        result.Add(ev);
      }
    }
    return result;
  }

  bool IsArrayOfNumeric(Microsoft.Dafny.Type t) =>
    t.NormalizeExpand() is UserDefinedType a && a.IsArrayType && a.AsArrayType?.Dims == 1 && a.TypeArgs.Count == 1 && IsNumericType(a.TypeArgs[0]);

  void EvalExpr(Expression e, List<Expected> events) {
    if (e == null) return;
    e = Strip(e);
    if (e is IdentifierExpr || e is AutoGhostIdentifierExpr || e is LiteralExpr) {
      var v = AsVar(e);
      if (v != null && v.IsGhost) { Err("CMC008", e.Tok, "executable expression reads the ghost variable " + v.Name); return; }
      if (!IsNumericType(e.Type) && e.Type.NormalizeExpand() is not BoolType && !IsArrayOfNumeric(e.Type) && TypeSig(e.Type) != DR)
        Err("CMC008", e.Tok, "unsupported executable leaf type " + TypeSig(e.Type));
      return;
    }
    if (e is ConversionExpr cv) {
      if (!(IsNumericType(cv.E.Type) && IsNumericType(cv.Type))) {
        Err("CMC008", cv.Tok, "unreviewed conversion from " + TypeSig(cv.E.Type) + " to " + TypeSig(cv.Type));
        return;
      }
      EvalExpr(cv.E, events);
      return;
    }
    if (e is UnaryOpExpr u) {
      if (u.ResolvedOp == UnaryOpExpr.ResolvedOpcode.BVNot) {
        EvalExpr(u.E, events);
        var bit = new int[7];
        bit[5] = 1;
        events.Add(new Expected { Kind = "Ops", Ops = bit });
        return;
      }
      if (u.ResolvedOp == UnaryOpExpr.ResolvedOpcode.BoolNot) { EvalExpr(u.E, events); return; }
      Err("CMC008", u.Tok, "unsupported unary operation " + u.ResolvedOp);
      return;
    }
    if (e is BinaryExpr b) {
      if (functionMode && (IsComparison(b.ResolvedOp) || b.ResolvedOp == BinaryExpr.ResolvedOpcode.Or || b.ResolvedOp == BinaryExpr.ResolvedOpcode.And)) {
        EvalGuard(e, events); // Boolean value of a pure function (Width)
        return;
      }
      if (IsComparison(b.ResolvedOp)) { Err("CMC008", b.Tok, "comparisons are only admitted in branch guards"); return; }
      if (!IsArithmetic(b.ResolvedOp)) { Err("CMC008", b.Tok, "unsupported runtime binary operation " + b.ResolvedOp); return; }
      if (!IsNumericType(b.E0.Type) || !IsNumericType(b.E1.Type) || !IsNumericType(b.Type)) {
        Err("CMC008", b.Tok, "non-numeric runtime operation operand");
        return;
      }
      CheckVariableTime(b);
      if (reporter.HasErrors) return;
      EvalExpr(b.E0, events);
      EvalExpr(b.E1, events);
      events.Add(new Expected { Kind = "Ops", Ops = OpCounts(b.ResolvedOp) });
      return;
    }
    if (e is SeqSelectExpr slice && !slice.SelectOne) {
      Err("CMC008", slice.Tok, "array/sequence slice is not admitted in executable code (it allocates and copies)");
      return;
    }
    if (e is SeqSelectExpr sel && sel.E1 == null) {
      if (sel.Seq.Type.NormalizeExpand() is not UserDefinedType ut || !ut.IsArrayType || ut.AsArrayType == null || ut.AsArrayType.Dims != 1) {
        Err("CMC008", sel.Seq.Tok, "array read must target a rank-one array");
        return;
      }
      var role = RoleOf(sel.Seq);
      if (role < 0) { Err("CMC010", sel.Seq.Tok, "array read has no registered role identity"); return; }
      EvalExpr(sel.E0, events);
      events.Add(new Expected { Kind = "Read", Site = Site(sel), Role = role, Address = sel.E0 });
      return;
    }
    if (e is MemberSelectExpr ms) {
      if (ms.MemberName == "Length" && ms.Obj.Type.NormalizeExpand() is UserDefinedType aut && aut.IsArrayType) {
        EvalExpr(ms.Obj, events);
        return;
      }
      if (ms.Member is DatatypeDiscriminator && AsVar(ms.Obj) is IVariable dv && !dv.IsGhost && TypeSig(dv.Type) == DR) return;
      if (ms.Member is DatatypeDestructor && ms.MemberName == "words" && AsVar(ms.Obj) is IVariable wv && !wv.IsGhost && TypeSig(wv.Type) == DR) return;
      Err("CMC008", e.Tok, "unsupported executable member/field expression " + ms.MemberName);
      return;
    }
    if (e is DatatypeValue dtv && dtv.Ctor.EnclosingDatatype == decodeResult) {
      foreach (var a in dtv.Arguments) EvalExpr(a, events);
      return;
    }
    if (e is FunctionCallExpr fc) {
      if (fc.Function != null && byFunction.TryGetValue(fc.Function, out var root) && root.Untraced) {
        ProcessUntracedCall(fc, root, events);
        return;
      }
      if (markers.Values.Any(x => ReferenceEquals(x, fc.Function)))
        Err("CMC008", fc.Tok, "SourceTrace marker used in an executable expression");
      else
        Err("CMC008", fc.Tok, "unregistered executable function call " + (fc.Function?.FullName ?? "<unresolved>"));
      return;
    }
    if (e is ApplySuffix ap) {
      var call = DirectCall(ap);
      if (call != null) { EvalExpr(call, events); return; }
      Err("CMC008", e.Tok, "unsupported executable call/apply expression");
      return;
    }
    Err("CMC008", e.Tok, "unsupported executable expression " + e.GetType().Name);
  }

  // Extract/PublicDiv/PublicMod are untraced: the caller records the call marker
  // followed by the public trace function CheckUntracedTrace derived from the body.
  void ProcessUntracedCall(FunctionCallExpr call, Root callee, List<Expected> events) {
    CheckOperandPublicArgs(call, callee);
    if (reporter.HasErrors) return;
    foreach (var arg in call.Args) EvalExpr(arg, events);
    events.Add(new Expected { Kind = "Call", Site = Site(call), Target = callee.Id, Arity = call.Args.Count });
    events.Add(new Expected { Kind = "PureTrace", CallExpr = call, CallArgs = call.Args, Callee = callee });
  }

  // ------------------------------------------------- variable-time operands

  // Shifts are admitted only on bv64 (the generated Java's dafny.Helpers.bv64ShiftRight/Left
  // are branch-free on the payload; the narrower bv8/bv16/bv32 helpers branch on it) with a
  // literal or public distance, and / and % only on public operands.  The reviewed
  // operand-public formals below are public inside their function, and every call site
  // must pass public arguments for them.
  static readonly Dictionary<string, string[]> OperandPublic = new() {
    ["Extract"] = new[] { "shift" }, ["Shift"] = new[] { "shift" },
    ["PublicDiv"] = new[] { "value", "divisor" }, ["PublicMod"] = new[] { "value", "divisor" },
  };

  void CheckVariableTime(BinaryExpr b) {
    switch (b.ResolvedOp) {
      case BinaryExpr.ResolvedOpcode.LeftShift:
      case BinaryExpr.ResolvedOpcode.RightShift:
        if (TypeSig(b.Type) != "bv64" || TypeSig(b.E0.Type) != "bv64")
          Err("CMC016", b.Tok, "NativeCodec." + current.Name + ": shift outside bv64 (" + TypeSig(b.Type) + "); only bv64 shifts are branch-free on the payload");
        else if (!TryInt(b.E1, out _) && !IsPublicOperand(b.E1, null))
          Err("CMC016", b.Tok, "NativeCodec." + current.Name + ": shift distance is neither a literal nor public");
        return;
      case BinaryExpr.ResolvedOpcode.Div:
      case BinaryExpr.ResolvedOpcode.Mod:
        if (!IsPublicOperand(b.E0, null) || !IsPublicOperand(b.E1, null))
          Err("CMC016", b.Tok, "NativeCodec." + current.Name + ": / or % on a non-public operand");
        return;
    }
  }

  void CheckOperandPublicArgs(FunctionCallExpr call, Root callee) {
    if (!OperandPublic.TryGetValue(callee.Name, out var names)) return;
    for (int i = 0; i < call.Function.Ins.Count && i < call.Args.Count; i++)
      if (names.Contains(call.Function.Ins[i].Name) && !IsPublicOperand(call.Args[i], null))
        Err("CMC016", call.Args[i].Tok, "NativeCodec." + current.Name + ": non-public argument " + call.Function.Ins[i].Name + " of " + callee.Name);
  }

  // Public operands: literals, for-loop indices, array lengths, the root's declared
  // public formals and reviewed operand-public formals, arithmetic and pure calls of
  // public operands, method locals with exactly one definition (a public initializer,
  // outside every if statement), and function let bindings of a public value outside
  // every conditional branch.
  bool IsPublicOperand(Expression e, HashSet<IVariable> seen) {
    e = Strip(e);
    if (TryInt(e, out _)) return true;
    switch (e) {
      case ConversionExpr cv: return IsNumericType(cv.Type) && IsNumericType(cv.E.Type) && IsPublicOperand(cv.E, seen);
      case BinaryExpr bx when IsArithmetic(bx.ResolvedOp): return IsPublicOperand(bx.E0, seen) && IsPublicOperand(bx.E1, seen);
      case MemberSelectExpr ms: return ms.MemberName == "Length" && ms.Obj.Type.NormalizeExpand() is UserDefinedType ut && ut.IsArrayType;
      case FunctionCallExpr fc:
        return fc.Function != null && !fc.Function.IsGhost && byFunction.ContainsKey(fc.Function) && fc.Args.All(a => IsPublicOperand(a, seen));
    }
    var v = AsVar(e);
    if (v == null || v.IsGhost) return false;
    var formals = current.IsMethod ? current.M.Ins : current.Fn.Ins;
    if (v is Formal f && formals.Contains(f))
      return current.Public.Contains(f.Name) || OperandPublic.TryGetValue(current.Name, out var op) && op.Contains(f.Name);
    seen ??= new HashSet<IVariable>(ReferenceEqualityComparer.Instance);
    if (!seen.Add(v)) return false;
    if (current.IsMethod) {
      var m = current.M;
      if (m.Body.DescendantsAndSelf.OfType<ForLoopStmt>().Any(fl => ReferenceEquals(fl.LoopIndex, v))) return true;
      if (!definitions.TryGetValue(v, out var defs) || defs.Count != 1) return false;
      if (defs[0].Stmt is not AssignStatement a || a.Lhss.Count != 1 || a.Rhss.Count != 1 || a.Rhss[0] is not ExprRhs er) return false;
      if (m.Body.DescendantsAndSelf.OfType<IfStmt>().Any(ifs => IsWithin(a, ifs))) return false;
      return IsPublicOperand(er.Expr, seen);
    }
    var body = current.Fn.Body;
    var lets = body.DescendantsAndSelf.OfType<LetExpr>().Where(l => l.Exact && l.LHSs.Count == 1 && l.RHSs.Count == 1 && ReferenceEquals(l.LHSs[0].Var, v)).ToList();
    if (lets.Count != 1) return false;
    foreach (var ite in body.DescendantsAndSelf.OfType<ITEExpr>())
      if (ite.Thn.DescendantsAndSelf.Contains(lets[0]) || ite.Els.DescendantsAndSelf.Contains(lets[0])) return false;
    return IsPublicOperand(lets[0].RHSs[0], seen);
  }

  // ------------------------------------------------------- leaf matching

  static bool IsMarker(Expression leaf, string kind) {
    var call = DirectCall(leaf);
    return call != null && call.Function != null && call.Function.Name == kind &&
           call.Function.FullName.StartsWith("SourceTrace._default.");
  }

  // Arguments of the public trace function of `callee` for an actual call: each
  // trace formal is bound to the actual argument of the callee formal of that name.
  bool PublicCallMatches(FunctionCallExpr leafCall, Root callee, IList<Expression> actual, Dictionary<IVariable, Expression> env) {
    if (!ReferenceEquals(leafCall.Function, callee.Trace) || callee.Trace == null) return false;
    var tf = callee.Trace;
    var formals = callee.IsMethod ? callee.M.Ins : callee.Fn.Ins;
    if (leafCall.Args.Count != tf.Ins.Count) return false;
    for (int i = 0; i < tf.Ins.Count; i++) {
      if (!callee.Public.Contains(tf.Ins[i].Name)) return false;
      int at = formals.FindIndex(x => x.Name == tf.Ins[i].Name);
      if (at < 0 && callee.Name == "Wipe" && tf.Ins[i].Name == "length") {
        // WipeTrace(length): the length of the (single) array argument.
        if (Strip(leafCall.Args[i]) is not MemberSelectExpr lm || lm.MemberName != "Length" || actual.Count != 1 || !TypedEq(actual[0], lm.Obj)) return false;
        continue;
      }
      if (at < 0 || at >= actual.Count) return false;
      if (!ArgEq(actual[at], Res(leafCall.Args[i], env))) return false;
    }
    return true;
  }

  // Trace-argument equality: identical typed expressions, or identical up to
  // the reviewed outer NativeTypes.I -> int widening / mathematical literal.
  static bool ArgEq(Expression actual, Expression leaf) => BoundEq(actual, leaf);

  void ConsumeOne(TracePacket p, Expected ev, string what) {
    var saved = ActiveEnv;
    ActiveEnv = p.LeafIndex < p.Leaves.Count ? p.Leaves[p.LeafIndex].Env : null;
    try { ConsumeOneCore(p, ev, what); } finally { ActiveEnv = saved; }
  }

  void ConsumeOneCore(TracePacket p, Expected ev, string what) {
    lastArgs = new List<Expression>();
    var where = p.Stmt?.Tok ?? (current.IsMethod ? current.M?.Tok : current.Fn?.Tok);
    if (p.LeafIndex >= p.Leaves.Count) {
      Err(ev.Kind == "Child" || ev.Kind == "PureTrace" ? "CMC005" : "CMC004", where, "missing " + ev.Kind + " observation in " + what);
      return;
    }
    var lf = p.Leaves[p.LeafIndex];
    var leaf = lf.E;
    var env = lf.Env;
    if (ev.Kind == "Child") {
      if (!ReferenceEquals(AsVar(leaf), ev.ChildLocal)) Err("CMC005", leaf.Tok, "expected the exact actual child trace local");
      else p.LeafIndex++;
      return;
    }
    if (ev.Kind == "PureTrace") {
      var c = DirectCall(leaf);
      if (c == null || !PublicCallMatches(c, ev.Callee, ev.CallArgs, env))
        Err("CMC006", leaf.Tok, "expected the exact untraced-call trace function on the actual arguments immediately after the Call event");
      else p.LeafIndex++;
      return;
    }
    if (ev.Kind == "Cond") {
      if (Strip(leaf) is not ITEExpr ci || !TypedEq(ev.Test, ci.Test)) {
        Err("CMC012", leaf.Tok, "short-circuit work must be recorded as a conditional on the exact left operand");
        return;
      }
      var tailBranch = ev.TailWhenTrue ? ci.Thn : ci.Els;
      var skipBranch = ev.TailWhenTrue ? ci.Els : ci.Thn;
      if (!IsEmptySeq(skipBranch)) { Err("CMC012", leaf.Tok, "short-circuited branch of the conditional must be empty"); return; }
      var tailLeaves = ConcatLeaves(tailBranch).Select(l => new Leaf { E = l, Env = env }).ToList();
      var sub = new TracePacket { Stmt = p.Stmt, Leaves = tailLeaves, LeafIndex = 0 };
      foreach (var t in ev.Tail) {
        ConsumeOne(sub, t, what + " (short-circuit tail)");
        if (reporter.HasErrors) return;
      }
      if (!sub.Consumed) { Err("CMC012", leaf.Tok, "conditional records observations the short-circuit tail does not perform"); return; }
      p.LeafIndex++;
      return;
    }
    var call = DirectCall(leaf);
    if (call == null || call.Function == null) { Err("CMC004", leaf.Tok, "trace packet leaf is not an exact SourceTrace marker"); return; }
    if (!markers.TryGetValue(ev.Kind, out var expectedMarker) || !ReferenceEquals(call.Function, expectedMarker)) {
      Err("CMC004", leaf.Tok, "trace packet event order mismatch: expected " + ev.Kind);
      return;
    }
    Expression A(int k) => Res(call.Args[k], env);
    for (int k = 0; k < call.Args.Count; k++) lastArgs.Add(A(k));
    switch (ev.Kind) {
      case "Call":
        if (call.Args.Count != 3 || !TryInt(A(0), out var site) || site != ev.Site ||
            !TryInt(A(1), out var target) || target != ev.Target ||
            !TryInt(A(2), out var arity) || arity != ev.Arity) {
          Err("CMC005", call.Tok, "Call event does not match the exact actual callsite/target/arity");
          return;
        }
        break;
      case "Read":
      case "Write":
        if (call.Args.Count != 3 || !TryInt(A(0), out var rsite) || rsite != ev.Site || !TryInt(A(1), out var role) || role != ev.Role) {
          Err("CMC010", call.Tok, ev.Kind + " event site/role does not match the actual access");
          return;
        }
        if (!BoundEq(ev.Address, A(2))) {
          Err("CMC007", call.Args[2].Tok, ev.Kind + " address is not typed-identical to the actual index expression");
          return;
        }
        break;
      case "Alloc":
        if (call.Args.Count != 2 || !TryInt(A(0), out var asite) || asite != ev.Site || !BoundEq(ev.Address, A(1))) {
          Err("CMC010", call.Tok, "Alloc event does not match the actual allocation size/site");
          return;
        }
        break;
      case "LoopBound":
        if (call.Args.Count != 2 || !TryInt(A(0), out var bsite) || bsite != ev.Site || !BoundEq(ev.Address, A(1))) {
          Err("CMC011", call.Tok, "LoopBound event does not match the actual loop bound/site");
          return;
        }
        break;
      case "LoopCheck":
        if (call.Args.Count != 3) { Err("CMC011", call.Tok, "LoopCheck must retain its exact three fields"); return; }
        bool iterOk = ev.IterationVar != null ? BoundEqVar(ev.IterationVar, A(2)) : BoundEq(ev.Iteration, A(2));
        if (!TryInt(A(0), out var csite) || csite != ev.Site ||
            Strip(A(1)) is not LiteralExpr g || g.Value is not bool gv || gv != ev.Guard || !iterOk) {
          Err("CMC011", call.Tok, "LoopCheck event does not match the actual guard/iteration/site");
          return;
        }
        break;
      case "Ops":
        if (call.Args.Count != 7) { Err("CMC004", call.Tok, "Ops event must have exactly seven counts"); return; }
        for (int i = 0; i < 7; i++)
          if (!TryInt(A(i), out var count) || count != ev.Ops[i]) {
            Err("CMC004", call.Args[i].Tok, "Ops count does not match the actual executable operations at family " + i);
            return;
          }
        break;
      case "Branch": {
        if (call.Args.Count != 2 || !TryInt(A(0), out var brsite) || brsite != ev.Site) {
          Err("CMC012", call.Tok, "Branch event does not match the actual guard/site");
          return;
        }
        var arg = Strip(A(1));
        bool ok;
        if (ev.Outcome.HasValue && arg is LiteralExpr bl && bl.Value is bool bv) ok = bv == ev.Outcome.Value;
        else ok = TypedEq(ev.Address, arg);
        if (!ok) { Err("CMC012", call.Tok, "Branch event does not match the actual guard/site"); return; }
        break;
      }
      default:
        Err("CMC004", leaf.Tok, "unsupported trace event kind " + ev.Kind);
        return;
    }
    p.LeafIndex++;
  }

  // ------------------------------------------------------------- text

  static string TypeText(Microsoft.Dafny.Type t) {
    var sig = TypeSig(t);
    switch (sig) {
      case "NativeTypes.I": return "T.I";
      case "NativeTypes.L": return "T.L";
      default: return sig;
    }
  }

  static readonly Dictionary<BinaryExpr.ResolvedOpcode, string> OpText = new() {
    [BinaryExpr.ResolvedOpcode.Add] = "+", [BinaryExpr.ResolvedOpcode.Sub] = "-", [BinaryExpr.ResolvedOpcode.Mul] = "*",
    [BinaryExpr.ResolvedOpcode.Div] = "/", [BinaryExpr.ResolvedOpcode.Mod] = "%", [BinaryExpr.ResolvedOpcode.BitwiseAnd] = "&",
    [BinaryExpr.ResolvedOpcode.BitwiseOr] = "|", [BinaryExpr.ResolvedOpcode.BitwiseXor] = "^",
    [BinaryExpr.ResolvedOpcode.LeftShift] = "<<", [BinaryExpr.ResolvedOpcode.RightShift] = ">>",
    [BinaryExpr.ResolvedOpcode.EqCommon] = "==", [BinaryExpr.ResolvedOpcode.NeqCommon] = "!=", [BinaryExpr.ResolvedOpcode.Lt] = "<",
    [BinaryExpr.ResolvedOpcode.Le] = "<=", [BinaryExpr.ResolvedOpcode.Gt] = ">", [BinaryExpr.ResolvedOpcode.Ge] = ">=",
    [BinaryExpr.ResolvedOpcode.And] = "&&", [BinaryExpr.ResolvedOpcode.Or] = "||"
  };

  string Str(Expression e) {
    e = Strip(e);
    switch (e) {
      case IdentifierExpr id: return id.Var.Name;
      case LiteralExpr lit: return lit.Value is bool bv ? (bv ? "true" : "false") : lit.Value?.ToString();
      case BinaryExpr b when OpText.TryGetValue(b.ResolvedOp, out var op): return "(" + Str(b.E0) + " " + op + " " + Str(b.E1) + ")";
      case UnaryOpExpr u when u.ResolvedOp == UnaryOpExpr.ResolvedOpcode.BoolNot: return "!" + Str(u.E);
      case ConversionExpr c: return "(" + Str(c.E) + " as " + TypeText(c.Type) + ")";
      case SeqSelectExpr s when s.E1 == null: return Str(s.Seq) + "[" + Str(s.E0) + "]";
      case MemberSelectExpr ms: return Str(ms.Obj) + "." + ms.MemberName;
      case FunctionCallExpr fc:
        var name = fc.Function.FullName.StartsWith(CodecModule + "._default.") ? fc.Function.Name : fc.Function.FullName.Replace("._default", "");
        return name + "(" + string.Join(",", fc.Args.Select(Str)) + ")";
      case ITEExpr ite: return "(if " + Str(ite.Test) + " then " + Str(ite.Thn) + " else " + Str(ite.Els) + ")";
      default: return "<" + e.GetType().Name + ">";
    }
  }

  string IntText(Expression e) {
    var t = TypeSig(Strip(e).Type);
    if (TryInt(e, out var v)) return v.ToString();
    return t == "int" ? Str(e) : "(" + Str(e) + ") as int";
  }

  string PublicCallText(Expected ev) {
    var callee = ev.Callee;
    var args = new List<string>();
    foreach (var p in callee.Trace.Ins) {
      int at = callee.Fn.Ins.FindIndex(x => x.Name == p.Name);
      args.Add(Str(ev.CallExpr.Args[at]));
    }
    return callee.TraceFn + "(" + string.Join(",", args) + ")";
  }

  string EventsText(List<Expected> events, bool pub) {
    var parts = new List<string>();
    foreach (var ev in events) {
      switch (ev.Kind) {
        case "Ops": parts.Add("ST.Ops(" + string.Join(",", ev.Ops) + ")"); break;
        case "Read": parts.Add("ST.Read(" + ev.Site + "," + ev.Role + "," + IntText(ev.Address) + ")"); break;
        case "Write": parts.Add("ST.Write(" + ev.Site + "," + ev.Role + "," + IntText(ev.Address) + ")"); break;
        case "Call": parts.Add("ST.Call(" + ev.Site + "," + ev.Target + "," + ev.Arity + ")"); break;
        case "Child": parts.Add(pub ? PublicCallText(ev) : Str(ev.CallExpr) + ".1"); break;
        case "PureTrace": parts.Add(PublicCallText(ev)); break;
        case "Branch":
          parts.Add("ST.Branch(" + ev.Site + "," + (ev.Outcome.HasValue ? (ev.Outcome.Value ? "true" : "false") : Str(ev.Address)) + ")");
          break;
        default: parts.Add("/*" + ev.Kind + "*/"); break;
      }
    }
    return string.Join(" + ", parts);
  }
}
