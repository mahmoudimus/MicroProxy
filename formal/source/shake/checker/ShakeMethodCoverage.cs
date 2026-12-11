using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Microsoft.Dafny;
using Microsoft.Dafny.Plugins;

// Defensive resolved-AST coverage checker for the complete NativeShake
// executable inventory (module-level Xof plus class Sponge: constructor,
// XorByte, Permute, AbsorbOne, Update, Start, Next, Read, Destroy).  It is
// derived from KeccakMethodCoverage and keeps its fail-closed posture: exact
// declaration inventory, ordered event packets, child-trace locals bound to the
// call whose Call marker was consumed, loop bound/check pattern, no hidden
// ghost writes, and rejection of every statement/expression form it does not
// explicitly model.  This is a trusted structural observer, not a formal
// semantics of Dafny and not a noninterference, delivery or timing proof.
public sealed class ShakeMethodCoverageConfiguration : PluginConfiguration {
  public override Rewriter[] GetRewriters(ErrorReporter reporter) =>
    new Rewriter[] { new ShakeMethodCoverageRewriter(reporter) };
}

public sealed class ShakeMethodCoverageRewriter : Rewriter {
  const string ShakeModule = "NativeShake";
  const string KeccakModule = "NativeKeccak";
  const string TraceModule = "SourceTrace";
  const string VocabularyModule = "SourceObservationVocabulary";
  const int KeccakNamespace = 1000;

  static readonly string[] MarkerNames = { "Call", "Branch", "Read", "Write", "LoopBound", "LoopCheck", "Ops", "Alloc" };

  // Local call ids inside NativeShake (class Sponge); the constructor is 10.
  static readonly Dictionary<string, int> spongeTargets = new() {
    ["XorByte"] = 1, ["Permute"] = 2, ["AbsorbOne"] = 3, ["Update"] = 4,
    ["Start"] = 5, ["Next"] = 6, ["Read"] = 7, ["Destroy"] = 8, ["_ctor"] = 10
  };
  const int XorWordTarget = 11;

  // NativeKeccak local ids (identical to KeccakMethodCoverage.methodTargetsByName);
  // NativeShake calls them in the joint namespace 1000 + id.
  static readonly Dictionary<string, int> keccakTargets = new() {
    ["SetLane"] = 10, ["Iota"] = 11, ["Wipe"] = 12, ["Chi"] = 13, ["Theta"] = 14,
    ["RhoPi"] = 15, ["Round"] = 16, ["PermuteScratch"] = 17, ["Permute"] = 18,
    ["NewOffsets"] = 19, ["NewSources"] = 21
  };
  static readonly string[] KeccakCalled = { "SetLane", "Wipe", "PermuteScratch", "NewOffsets", "NewSources" };

  static readonly string[] SpongeFieldScalars = { "rate", "position", "squeezing" };
  static readonly string[] SpongeFieldArrays = { "lanes", "scratch", "parity", "offsets", "sources" };

  sealed class MethodShape {
    public string[] Ins;
    public string[] InNames;   // null: names unconstrained
    public string[] Outs;
    public string[] OutNames;  // null: names unconstrained
    public bool[] OutGhost;
  }

  static MethodShape Shape(string[] ins, string[] inNames, string[] outs, string[] outNames, bool[] outGhost) =>
    new MethodShape { Ins = ins, InNames = inNames, Outs = outs, OutNames = outNames, OutGhost = outGhost };

  static readonly string[] TraceOut = { "seq<int>" };
  static readonly string[] TraceName = { "trace" };
  static readonly bool[] TraceGhost = { true };

  static readonly Dictionary<string, MethodShape> keccakShapes = new() {
    ["NewOffsets"] = Shape(new string[0], null, new[] { "array<NativeTypes.I>", "seq<int>" }, null, new[] { false, true }),
    ["NewSources"] = Shape(new string[0], null, new[] { "array<NativeTypes.I>", "seq<int>" }, null, new[] { false, true }),
    ["SetLane"] = Shape(new[] { "array<bv64>", "NativeTypes.I", "bv64" }, null, TraceOut, null, TraceGhost),
    ["PermuteScratch"] = Shape(new[] { "array<bv64>", "array<bv64>", "array<bv64>", "array<NativeTypes.I>", "array<NativeTypes.I>" }, null, TraceOut, null, TraceGhost),
    ["Wipe"] = Shape(new[] { "array<bv64>" }, null, TraceOut, null, TraceGhost)
  };

  // Keys: "Xof" for the module-level method, otherwise the Sponge member name.
  static readonly Dictionary<string, MethodShape> shakeShapes = new() {
    ["Xof"] = Shape(new[] { "NativeTypes.I", "array<bv8>", "NativeTypes.I" }, new[] { "rate", "input", "length" },
      new[] { "array<bv8>", "seq<int>" }, new[] { "output", "trace" }, new[] { false, true }),
    ["_ctor"] = Shape(new[] { "NativeTypes.I" }, new[] { "r" }, new string[0], new string[0], new bool[0]),
    ["XorByte"] = Shape(new[] { "NativeTypes.I", "bv8" }, new[] { "at", "value" }, TraceOut, TraceName, TraceGhost),
    ["Permute"] = Shape(new string[0], new string[0], TraceOut, TraceName, TraceGhost),
    ["AbsorbOne"] = Shape(new[] { "bv8" }, new[] { "value" }, TraceOut, TraceName, TraceGhost),
    ["Update"] = Shape(new[] { "array<bv8>", "NativeTypes.I", "NativeTypes.I" }, new[] { "input", "offset", "length" },
      new[] { "NativeTypes.I", "seq<int>" }, new[] { "status", "trace" }, new[] { false, true }),
    ["Start"] = Shape(new string[0], new string[0], TraceOut, TraceName, TraceGhost),
    ["Next"] = Shape(new string[0], new string[0], new[] { "bv8", "seq<int>" }, new[] { "value", "trace" }, new[] { false, true }),
    ["Read"] = Shape(new[] { "array<bv8>" }, new[] { "output" }, TraceOut, TraceName, TraceGhost),
    ["Destroy"] = Shape(new string[0], new string[0], TraceOut, TraceName, TraceGhost)
  };

  static readonly string[] RootOrder = { "Xof", "_ctor", "XorByte", "Permute", "AbsorbOne", "Update", "Start", "Next", "Read", "Destroy" };
  static string RootName(string key) =>
    key == "Xof" ? "NativeShake.Xof" : key == "_ctor" ? "NativeShake.Sponge.constructor" : "NativeShake.Sponge." + key;

  readonly ErrorReporter reporter;
  readonly Dictionary<string, Function> markers = new();
  readonly Dictionary<string, DatatypeCtor> eventCtors = new();
  Function canonicalEncode;

  // Resolved declarations.
  DefaultClassDecl shakeDefault;
  ClassDecl spongeClass;
  readonly Dictionary<string, Method> rootMethods = new();     // keyed like shakeShapes
  readonly Dictionary<string, Field> spongeFields = new();
  readonly Dictionary<string, Method> keccakMethods = new();
  Function xorWord, xorWordTrace, clearStep, boundsHelper, rejectsPredicate;

  // Per-method state.
  Method currentMethod;
  string currentKey;
  IVariable traceVar;
  int nextSite;
  int loopDepth;
  int initialPacketPos;
  IVariable spongeVar;
  List<Expression> lastArgs = new();
  readonly Dictionary<BlockStmt, List<TracePacket>> packetsByBlock = new(ReferenceEqualityComparer.Instance);
  readonly List<TracePacket> allPackets = new();
  readonly Dictionary<IVariable, List<Definition>> definitions = new(ReferenceEqualityComparer.Instance);
  readonly Dictionary<string, int> allocatedTargets = new();
  readonly Dictionary<IVariable, string> factoryResults = new(ReferenceEqualityComparer.Instance);
  readonly Dictionary<string, int> fieldArrayAssigned = new();

  sealed class Definition {
    public IVariable Var;
    public Statement Stmt;
    public AssignStatement Assign;
    public Expression Rhs;
  }

  // A packet leaf: an expression, plus (for expanded helper calls) the
  // parameter-to-actual substitution under which its marker arguments read.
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
    public string Kind;           // Read Write Call Alloc Branch LoopBound LoopCheck Ops Child PureTrace ShortCircuit
    public int Site = -1;
    public int Role = -1;
    public Expression Address;    // Read/Write address, Alloc dimension, LoopBound bound, Branch guard
    public int Target = -1;
    public int Arity = -1;
    public int[] Ops;
    public bool Guard;
    public Expression Iteration;
    public IVariable IterationVar;
    public IVariable Child;       // Child: local child trace, or the constructed object for ChildKind "field"
    public string ChildKind;      // "local" | "field"
    public Function Func;         // PureTrace: the registered untraced-call trace function
    public List<Expression> Prefix; // ShortCircuit: disjuncts that guard the tail events
    public List<Expected> Tail;     // ShortCircuit: events of the last disjunct
  }

  sealed class EvalContext {
    public int PureCalls;
  }

  sealed class Footprint {
    public readonly HashSet<object> Keys = new(ReferenceEqualityComparer.Instance);
    public bool AllFields;
  }

  public ShakeMethodCoverageRewriter(ErrorReporter reporter) : base(reporter) {
    this.reporter = reporter;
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
    return false; // Unknown resolved type kinds are never equal by spelling.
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

  static bool TryInt(Expression e, out BigInteger value) {
    e = Strip(e);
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

  static bool IsNumericType(Microsoft.Dafny.Type t) {
    t = t.NormalizeExpand();
    if (t is IntType) return true;
    if (t is BitvectorType bv) return bv.Width >= 1 && bv.Width <= 64;
    if (t is UserDefinedType u && u.ResolvedClass != null) return u.ResolvedClass.FullName == "NativeTypes.I";
    return false;
  }

  static bool IsAdmittedConversion(ConversionExpr cv) =>
    IsNumericType(cv.E.Type) && IsNumericType(cv.Type);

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

  static bool TypedEq(Expression a, Expression b) {
    if (a == null || b == null) return false;
    a = Unwrap(a);
    b = Unwrap(b);
    if (a is ParensExpression pa) return TypedEq(pa.E, b);
    if (b is ParensExpression pb) return TypedEq(a, pb.E);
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
      return qa.E1 == null && qb.E1 == null && TypedEq(qa.Seq, qb.Seq) && TypedEq(qa.E0, qb.E0);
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

  // Field of `this` (implicit or explicit receiver), or null.
  static Field ThisField(Expression e) {
    e = Strip(e);
    if (e is MemberSelectExpr ms && ms.Member is Field f && Strip(ms.Obj) is ThisExpr) return f;
    return null;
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
      Err("SMC001", program.GetStartOfFirstFileToken(), "missing, duplicate or shadowed exact module " + name);
      return null;
    }
    return matches[0];
  }

  DefaultClassDecl ExactDefault(ModuleDefinition module) {
    if (module == null) return null;
    var defaults = module.TopLevelDecls.OfType<DefaultClassDecl>().ToList();
    if (defaults.Count != 1) {
      Err("SMC001", module.Tok, "missing exact default class in " + module.FullName);
      return null;
    }
    return defaults[0];
  }

  public override void PostResolve(Program program) {
    try {
      Check(program);
    } catch (Exception ex) {
      // Fail closed: an internal checker fault is a rejection, never a pass.
      Err("SMC999", program.GetStartOfFirstFileToken(), "internal checker fault: " + ex.GetType().Name + ": " + ex.Message);
    }
  }

  void Check(Program program) {
    var shake = ExactModule(program, ShakeModule);
    var keccak = ExactModule(program, KeccakModule);
    var trace = ExactModule(program, TraceModule);
    var vocabulary = ExactModule(program, VocabularyModule);
    if (shake == null || keccak == null || trace == null || vocabulary == null) return;
    var shakeDef = ExactDefault(shake);
    var keccakDef = ExactDefault(keccak);
    var traceDefault = ExactDefault(trace);
    var vocabularyDefault = ExactDefault(vocabulary);
    if (shakeDef == null || keccakDef == null || traceDefault == null || vocabularyDefault == null) return;
    shakeDefault = shakeDef;

    CheckVocabulary(vocabulary, vocabularyDefault);
    CheckMarkers(trace, traceDefault);
    CheckKeccakTargets(keccakDef);
    CheckInventory(program, shake, shakeDef);
    if (reporter.HasErrors) return;

    CheckXorWord();
    CheckXorWordTrace();
    CheckClearStep();
    CheckBoundsHelpers();
    if (reporter.HasErrors) return;

    foreach (var key in RootOrder) {
      CheckMethod(rootMethods[key], key);
      if (reporter.HasErrors) return;
    }

    if (!reporter.HasErrors) {
      foreach (var key in RootOrder) Console.WriteLine("SHAKE-METHOD-COVERAGE ROOT OK: " + RootName(key));
      Console.WriteLine("SHAKE-METHOD-COVERAGE OK: exact methods [" +
        string.Join(",", RootOrder.Select(RootName)) +
        "]; exact functions [NativeShake.XorWord]; qualification=false");
    }
  }

  void CheckVocabulary(ModuleDefinition module, DefaultClassDecl def) {
    var encoders = def.Members.OfType<Function>().Where(f => f.Name == "Encode").ToList();
    if (encoders.Count != 1 || !encoders[0].IsGhost || encoders[0].FullName != VocabularyModule + "._default.Encode" ||
        encoders[0].Ins.Count != 1 || encoders[0].Body == null || encoders[0].HasExternAttribute ||
        encoders[0].ByMethodDecl != null || encoders[0].ByMethodBody != null ||
        TypeSig(encoders[0].ResultType) != "seq<int>") {
      Err("SMC009", module.Tok, "missing exact concrete ghost canonical vocabulary Encode");
      return;
    }
    canonicalEncode = encoders[0];
    var events = module.TopLevelDecls.OfType<DatatypeDecl>()
      .Where(d => d.Name == "Event" && d.FullName == VocabularyModule + ".Event").ToList();
    if (events.Count != 1) {
      Err("SMC009", module.Tok, "missing exact canonical Event datatype");
      return;
    }
    foreach (var ctor in events[0].Ctors)
      if (!eventCtors.TryAdd(ctor.Name, ctor)) Err("SMC009", ctor.Tok, "duplicate canonical event constructor " + ctor.Name);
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
      Err("SMC009", canonicalEncode.Tok, "canonical encoder/schema signature is not the exact read-free Event -> seq<int> contract");
    foreach (var kv in schema) {
      if (!eventCtors.TryGetValue(kv.Key, out var ctor) || ctor.Formals.Count != kv.Value.Length) {
        Err("SMC009", module.Tok, "canonical constructor schema mismatch: " + kv.Key);
        continue;
      }
      for (int i = 0; i < kv.Value.Length; i++)
        if (TypeSig(ctor.Formals[i].Type) != kv.Value[i])
          Err("SMC009", ctor.Tok, "canonical constructor field type mismatch: " + kv.Key + "/" + i);
    }
    NativeCanonicalEncoderPolicy.Check(canonicalEncode, eventCtors, (tok, msg) => Err("SMC009", tok, msg));

    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>()) {
      if (ReferenceEquals(td, def)) continue;
      foreach (var member in td.Members)
        if (member.Name == "Encode" || member.Name == "Event")
          Err("SMC001", member.Tok, "reserved vocabulary name shadowed outside the exact default declaration: " + member.FullName);
    }
  }

  void CheckMarkers(ModuleDefinition module, DefaultClassDecl def) {
    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>()) {
      if (ReferenceEquals(td, def)) continue;
      foreach (var member in td.Members)
        if (MarkerNames.Contains(member.Name))
          Err("SMC001", member.Tok, "reserved marker name shadowed outside the exact default declaration: " + member.FullName);
    }
    foreach (var name in MarkerNames) {
      var matches = def.Members.OfType<Function>().Where(f => f.Name == name).ToList();
      if (matches.Count != 1 || matches[0].FullName != TraceModule + "._default." + name) {
        Err("SMC001", module.Tok, "expected exactly one exact SourceTrace." + name);
        continue;
      }
      var fn = matches[0];
      if (!fn.IsGhost || fn.HasExternAttribute || fn.ByMethodDecl != null || fn.ByMethodBody != null ||
          fn.ByMethodTok != null || fn.TypeArgs.Count != 0 ||
          fn.Body == null || fn.ReadsHeap || (fn.Reads != null && fn.Reads.Children.Any()) ||
          TypeSig(fn.ResultType) != "seq<int>") {
        Err("SMC009", fn.Tok, "SourceTrace." + name + " is not the exact ghost, read-free, concrete marker declaration");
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
      Err("SMC009", fn.Tok, "marker body is not exact canonical Encode(constructor(positional formals)): " + fn.FullName);
      return;
    }
    for (int i = 0; i < fn.Ins.Count; i++) {
      if (!TypeEq(fn.Ins[i].Type, ctor.Formals[i].Type))
        Err("SMC009", fn.Tok, "marker formal type differs from its canonical constructor: " + name + "/" + i);
      if (!ReferenceEquals(AsVar(value.Arguments[i]), fn.Ins[i]))
        Err("SMC009", value.Arguments[i].Tok, "marker helper changes or reorders positional formal " + i + ": " + fn.FullName);
    }
  }

  bool CheckShape(Method m, MethodShape shape, string label, string code) {
    bool ok = true;
    if (m.TypeArgs.Count != 0 || Attributes.Contains(m.Attributes, "opaque")) {
      Err(code, m.Tok, label + ": generic/opaque method is outside the exact declaration contract");
      ok = false;
    }
    if (m.Ins.Count != shape.Ins.Length) {
      Err(code, m.Tok, label + ": expected " + shape.Ins.Length + " inputs, found " + m.Ins.Count);
      ok = false;
    } else {
      for (int i = 0; i < shape.Ins.Length; i++) {
        if (TypeSig(m.Ins[i].Type) != shape.Ins[i] || m.Ins[i].IsGhost ||
            (shape.InNames != null && m.Ins[i].Name != shape.InNames[i])) {
          Err(code, m.Ins[i].Tok, label + ": input " + i + " expected " + shape.Ins[i] + (shape.InNames != null ? " " + shape.InNames[i] : "") + ", found " + TypeSig(m.Ins[i].Type) + " " + m.Ins[i].Name);
          ok = false;
        }
      }
    }
    if (m.Outs.Count != shape.Outs.Length) {
      Err(code, m.Tok, label + ": expected " + shape.Outs.Length + " outputs, found " + m.Outs.Count);
      ok = false;
    } else {
      for (int i = 0; i < shape.Outs.Length; i++) {
        if (TypeSig(m.Outs[i].Type) != shape.Outs[i] || m.Outs[i].IsGhost != shape.OutGhost[i] ||
            (shape.OutNames != null && m.Outs[i].Name != shape.OutNames[i])) {
          Err(code, m.Outs[i].Tok, label + ": output " + i + " expected " + shape.Outs[i] + (shape.OutGhost[i] ? " ghost" : "") + ", found " + TypeSig(m.Outs[i].Type));
          ok = false;
        }
      }
    }
    return ok;
  }

  void CheckKeccakTargets(DefaultClassDecl def) {
    foreach (var name in keccakTargets.Keys) {
      var matches = def.Members.OfType<Method>()
        .Where(m => m.Name == name && m.FullName == KeccakModule + "._default." + name).ToList();
      if (matches.Count != 1) {
        Err("SMC001", def.Tok, "expected exactly one exact method NativeKeccak." + name);
        continue;
      }
      if (matches[0].IsGhost || matches[0].IsLemmaLike || matches[0].HasExternAttribute || matches[0].Body == null) {
        Err("SMC002", matches[0].Tok, "NativeKeccak." + name + " must be a concrete executable non-lemma, non-extern method");
        continue;
      }
      keccakMethods[name] = matches[0];
    }
    foreach (var name in KeccakCalled) {
      if (!keccakMethods.TryGetValue(name, out var m)) continue;
      CheckShape(m, keccakShapes[name], "NativeKeccak." + name, "SMC002");
      if (m.Outs.Count(o => o.IsGhost && o.Name == "trace" && TypeSig(o.Type) == "seq<int>") != 1)
        Err("SMC002", m.Tok, "NativeKeccak." + name + ": expected exactly one ghost seq<int> output named trace");
    }
  }

  void CheckInventory(Program program, ModuleDefinition module, DefaultClassDecl def) {
    var importNames = new Dictionary<string, string> {
      ["T"] = "NativeTypes", ["S"] = "SpongeSpec", ["K"] = "NativeKeccak", ["P"] = "KeccakSpec", ["ST"] = "SourceTrace"
    };
    var seenImports = new HashSet<string>();
    var classes = new List<ClassDecl>();
    foreach (var declaration in module.TopLevelDecls) {
      if (ReferenceEquals(declaration, def)) continue;
      if (declaration is ClassDecl cd && declaration is not DefaultClassDecl && cd.Name == "Sponge" &&
          cd.FullName == ShakeModule + ".Sponge") {
        classes.Add(cd);
        continue;
      }
      if (declaration is not AliasModuleDecl alias || !importNames.TryGetValue(alias.Name, out var targetName)) {
        Err("SMC001", declaration.Tok, "unsupported NativeShake top-level declaration outside exact default class/Sponge/imports: " + declaration.GetType().Name);
        continue;
      }
      var targets = program.Modules().Where(m => m.FullName == targetName).ToList();
      if (!seenImports.Add(alias.Name) || targets.Count != 1 || alias.Opened || alias.ShadowsLiteralModule ||
          alias.Exports != null && alias.Exports.Count != 0 ||
          alias.TargetQId?.Decl is not LiteralModuleDecl importedModule ||
          !ReferenceEquals(importedModule.ModuleDef, targets.FirstOrDefault()) ||
          !ReferenceEquals(alias.Signature?.ModuleDef, targets.FirstOrDefault()))
        Err("SMC001", alias.Tok, "NativeShake import is not the exact resolved admitted module: " + alias.Name);
    }
    if (seenImports.Count != importNames.Count)
      Err("SMC001", module.Tok, "NativeShake must retain the exact five resolved admitted imports");
    if (classes.Count != 1) {
      Err("SMC001", module.Tok, "expected exactly one class NativeShake.Sponge");
      return;
    }
    spongeClass = classes[0];
    if (spongeClass.TypeArgs.Count != 0 || spongeClass.ParentTraits.Count != 0) {
      Err("SMC001", spongeClass.Tok, "Sponge must be a plain non-generic class without traits");
      return;
    }

    // Member kinds, fields and non-ghost executable inventory.
    foreach (var td in new TopLevelDeclWithMembers[] { def, spongeClass }) {
      foreach (var member in td.Members) {
        if (member is not (Function or Method or Field))
          Err("SMC001", member.Tok, "unsupported member declaration kind in NativeShake: " + member.GetType().Name);
        if (ReferenceEquals(td, def) && member is Field df && !df.IsGhost)
          Err("SMC001", df.Tok, "non-ghost field/constant in the default class is outside the exact NativeShake inventory: " + df.FullName);
      }
    }
    var wantedFields = new Dictionary<string, (string type, bool ghost, bool isConst)> {
      ["lanes"] = ("array<bv64>", false, true), ["scratch"] = ("array<bv64>", false, true),
      ["parity"] = ("array<bv64>", false, true), ["offsets"] = ("array<NativeTypes.I>", false, true),
      ["sources"] = ("array<NativeTypes.I>", false, true), ["rate"] = ("NativeTypes.I", false, true),
      ["position"] = ("NativeTypes.I", false, false), ["squeezing"] = ("bool", false, false),
      ["constructTrace"] = ("seq<int>", true, false)
    };
    var fields = spongeClass.Members.OfType<Field>().ToList();
    if (fields.Count != wantedFields.Count) Err("SMC001", spongeClass.Tok, "Sponge field inventory differs from the exact nine fields");
    foreach (var f in fields) {
      if (!wantedFields.TryGetValue(f.Name, out var want) || TypeSig(f.Type) != want.type || f.IsGhost != want.ghost ||
          (f is ConstantField) != want.isConst || f.IsStatic || (f is ConstantField cf && cf.Rhs != null)) {
        Err("SMC001", f.Tok, "unexpected Sponge field shape: " + f.Name);
        continue;
      }
      if (!spongeFields.TryAdd(f.Name, f)) Err("SMC001", f.Tok, "duplicate Sponge field " + f.Name);
    }
    if (spongeFields.Count != wantedFields.Count) Err("SMC001", spongeClass.Tok, "Sponge field inventory is incomplete");

    var defMethods = def.Members.OfType<Method>().Where(m => !m.IsGhost && !m.IsLemmaLike).ToList();
    if (defMethods.Count != 1 || defMethods[0].Name != "Xof" || defMethods[0].FullName != ShakeModule + "._default.Xof" || !defMethods[0].IsStatic)
      Err("SMC001", def.Tok, "non-ghost method inventory of the NativeShake default class differs from exactly Xof");
    var defFunctions = def.Members.OfType<Function>().Where(f => !f.IsGhost).ToList();
    if (defFunctions.Count != 1 || defFunctions[0].Name != "XorWord" || defFunctions[0].FullName != ShakeModule + "._default.XorWord")
      Err("SMC001", def.Tok, "non-ghost function inventory of the NativeShake default class differs from exactly XorWord");
    var spongeMs = spongeClass.Members.OfType<Method>().Where(m => !m.IsGhost && !m.IsLemmaLike).ToList();
    if (spongeMs.Count != spongeTargets.Count || spongeMs.Any(m => !spongeTargets.ContainsKey(m.Name)) ||
        spongeMs.Select(m => m.Name).Distinct().Count() != spongeMs.Count)
      Err("SMC001", spongeClass.Tok, "non-ghost method inventory of Sponge differs from the exact constructor and eight methods");
    if (spongeClass.Members.OfType<Function>().Any(f => !f.IsGhost))
      Err("SMC001", spongeClass.Tok, "Sponge may not define non-ghost functions");
    if (reporter.HasErrors) return;

    // Reserved executable/helper names may not be shadowed by Sponge members.
    var reserved = new[] { "Xof", "XorWord", "XorWordTrace", "ClearStep", "UpdateBoundsTrace", "UpdateRejects" };
    foreach (var member in spongeClass.Members)
      if (reserved.Contains(member.Name))
        Err("SMC001", member.Tok, "reserved NativeShake name shadowed inside Sponge: " + member.FullName);

    foreach (var m in spongeMs) {
      if (m.HasExternAttribute || m.Body == null) {
        Err("SMC002", m.Tok, "Sponge." + m.Name + " must be a concrete non-extern method");
        continue;
      }
      if (m.IsStatic || (m.Name == "_ctor") != (m is Constructor)) {
        Err("SMC002", m.Tok, "Sponge." + m.Name + " must be an instance method (constructor for _ctor)");
        continue;
      }
      rootMethods[m.Name] = m;
    }
    var xofM = defMethods[0];
    if (xofM.HasExternAttribute || xofM.Body == null) Err("SMC002", xofM.Tok, "Xof must be a concrete non-extern method");
    rootMethods["Xof"] = xofM;

    xorWord = defFunctions[0];
    Function Ghost(string name) {
      var matches = def.Members.OfType<Function>().Where(f => f.Name == name && f.IsGhost &&
        f.FullName == ShakeModule + "._default." + name).ToList();
      if (matches.Count != 1) { Err("SMC001", def.Tok, "expected exactly one exact ghost function NativeShake." + name); return null; }
      return matches[0];
    }
    xorWordTrace = Ghost("XorWordTrace");
    clearStep = Ghost("ClearStep");
    boundsHelper = Ghost("UpdateBoundsTrace");
    rejectsPredicate = Ghost("UpdateRejects");
  }

  // ----------------------------------------------- pure/untraced + helpers

  static bool PlainBody(Function fn) =>
    fn.TypeArgs.Count == 0 && fn.Body != null && !fn.HasExternAttribute && fn.ByMethodDecl == null &&
    fn.ByMethodBody == null && fn.ByMethodTok == null && !fn.ReadsHeap &&
    (fn.Reads == null || !fn.Reads.Children.Any()) && !Attributes.Contains(fn.Attributes, "opaque");

  void CheckXorWord() {
    var fn = xorWord;
    if (fn == null) return;
    if (!PlainBody(fn) || fn.IsGhost) {
      Err("SMC006", fn.Tok, "XorWord must be a concrete, non-opaque, heap-free executable function");
      return;
    }
    var want = new[] { "bv64", "NativeTypes.I", "bv8" };
    if (fn.Ins.Count != 3 || fn.Ins.Where((f, i) => f.IsGhost || TypeSig(f.Type) != want[i]).Any() ||
        TypeSig(fn.ResultType) != "bv64")
      Err("SMC006", fn.Tok, "XorWord signature mismatch");
  }

  // The recorded cost of a call to the untraced function is derived from its
  // actual body: exactly the Ops the checker computes for the expression.
  void CheckXorWordTrace() {
    var fn = xorWordTrace;
    if (fn == null || xorWord == null || reporter.HasErrors) return;
    if (!PlainBody(fn) || !fn.IsGhost || fn.Ins.Count != 0 || TypeSig(fn.ResultType) != "seq<int>") {
      Err("SMC006", fn.Tok, "XorWordTrace must be a concrete ghost nullary function returning seq<int>");
      return;
    }
    var events = new List<Expected>();
    var ctx = new EvalContext();
    var saveSite = nextSite;
    EvalExpr(xorWord.Body, events, ctx, false);
    nextSite = saveSite;
    if (reporter.HasErrors) return;
    if (events.Any(e => e.Kind != "Ops")) {
      Err("SMC006", xorWord.Tok, "XorWord body has observations other than operation counts");
      return;
    }
    var coalesced = Coalesce(events);
    var leaves = ConcatLeaves(fn.Body).Select(l => new Leaf { E = l }).ToList();
    var packet = new TracePacket { Stmt = null, Leaves = leaves, LeafIndex = 0 };
    if (coalesced.Count == 0) {
      if (leaves.Count != 1 || !IsEmptySeq(leaves[0].E)) Err("SMC006", fn.Tok, "XorWordTrace must be empty when XorWord performs no operation");
      return;
    }
    foreach (var ev in coalesced) {
      ConsumeOne(packet, ev, "XorWordTrace");
      if (reporter.HasErrors) return;
    }
    if (!packet.Consumed) Err("SMC006", fn.Tok, "XorWordTrace has observations beyond XorWord's own operations");
  }

  // ClearStep(i) is expanded inline: its body must consist solely of marker
  // calls whose arguments are literals or the parameter itself.
  void CheckClearStep() {
    var fn = clearStep;
    if (fn == null || reporter.HasErrors) return;
    if (!PlainBody(fn) || !fn.IsGhost || fn.Ins.Count != 1 || TypeSig(fn.Ins[0].Type) != "int" ||
        TypeSig(fn.ResultType) != "seq<int>") {
      Err("SMC014", fn.Tok, "ClearStep must be a concrete ghost function (int) -> seq<int>");
      return;
    }
    foreach (var leaf in ConcatLeaves(fn.Body)) {
      var call = DirectCall(leaf);
      if (call == null || call.Function == null || !markers.Values.Any(x => ReferenceEquals(x, call.Function))) {
        Err("SMC014", leaf.Tok, "ClearStep body must be a concatenation of SourceTrace markers only");
        return;
      }
      foreach (var arg in call.Args) {
        var s = Strip(arg);
        if (!(s is LiteralExpr) && !ReferenceEquals(AsVar(s), fn.Ins[0]))
          Err("SMC014", arg.Tok, "ClearStep marker arguments must be literals or the parameter itself");
      }
    }
  }

  void CheckBoundsHelpers() {
    if (boundsHelper != null && !reporter.HasErrors) {
      var fn = boundsHelper;
      if (!PlainBody(fn) || !fn.IsGhost || fn.Ins.Count != 3 || fn.Ins.Any(f => TypeSig(f.Type) != "int") ||
          TypeSig(fn.ResultType) != "seq<int>" || Unwrap(fn.Body) is not ITEExpr ite || !IsEmptySeq(ite.Thn))
        Err("SMC014", fn.Tok, "UpdateBoundsTrace must be a concrete ghost (int,int,int) -> seq<int> of the form if guard then [] else markers");
    }
    if (rejectsPredicate != null && !reporter.HasErrors) {
      var fn = rejectsPredicate;
      if (!PlainBody(fn) || !fn.IsGhost || fn.Ins.Count != 3 || fn.Ins.Any(f => TypeSig(f.Type) != "int") ||
          TypeSig(fn.ResultType) != "bool")
        Err("SMC014", fn.Tok, "UpdateRejects must be a concrete ghost (int,int,int) -> bool predicate");
    }
  }

  static IEnumerable<Expression> FlattenOr(Expression e) {
    e = Strip(e);
    if (e is BinaryExpr b && b.ResolvedOp == BinaryExpr.ResolvedOpcode.Or)
      return FlattenOr(b.E0).Concat(FlattenOr(b.E1));
    return new[] { e };
  }

  // Structural equality of an executable guard against a ghost specification
  // expression, with spec parameters mapped to the actual variables.
  static bool ShapeEq(Expression actual, Expression spec, Dictionary<IVariable, IVariable> map) {
    actual = Strip(actual);
    spec = Strip(spec);
    if (spec is IdentifierExpr si)
      return map.TryGetValue(si.Var, out var av) && ReferenceEquals(AsVar(actual), av);
    if (spec is LiteralExpr) {
      if (TryInt(spec, out var sv) && TryInt(actual, out var xv)) return sv == xv;
      return false;
    }
    if (spec is BinaryExpr sb && actual is BinaryExpr ab)
      return sb.ResolvedOp == ab.ResolvedOp && ShapeEq(ab.E0, sb.E0, map) && ShapeEq(ab.E1, sb.E1, map);
    if (spec is UnaryOpExpr su && actual is UnaryOpExpr au)
      return su.ResolvedOp == au.ResolvedOp && ShapeEq(au.E, su.E, map);
    return false;
  }

  // Bind the (int,int,int) helper parameters to the actual non-ghost variables
  // passed as `v as int`.
  Dictionary<IVariable, IVariable> BindParams(FunctionCallExpr call, Function fn, IOrigin tok) {
    var map = new Dictionary<IVariable, IVariable>(ReferenceEqualityComparer.Instance);
    if (call.Args.Count != fn.Ins.Count) { Err("SMC014", tok, "helper call arity mismatch"); return null; }
    for (int i = 0; i < fn.Ins.Count; i++) {
      var a = Strip(call.Args[i]);
      IVariable v = null;
      if (a is ConversionExpr cv && TypeSig(cv.Type) == "int" && IsNumericType(cv.E.Type)) v = AsVar(cv.E);
      else if (TypeSig(a.Type) == "int") v = AsVar(a);
      if (v == null || v.IsGhost) {
        Err("SMC014", call.Args[i].Tok, "helper argument must be a non-ghost variable (optionally widened to int)");
        return null;
      }
      map[fn.Ins[i]] = v;
    }
    return map;
  }

  bool GuardMatchesPredicate(Expression guard, FunctionCallExpr pcall) {
    var map = BindParams(pcall, rejectsPredicate, pcall.Tok);
    if (map == null) return false;
    var a = FlattenOr(guard).ToList();
    var s = FlattenOr(rejectsPredicate.Body).ToList();
    if (a.Count != s.Count) return false;
    for (int i = 0; i < a.Count; i++) if (!ShapeEq(a[i], s[i], map)) return false;
    return true;
  }

  void MatchShortCircuit(FunctionCallExpr call, Expected ev) {
    if (!ReferenceEquals(call.Function, boundsHelper)) {
      Err("SMC014", call.Tok, "short-circuit operation counts must be the exact UpdateBoundsTrace helper");
      return;
    }
    var map = BindParams(call, boundsHelper, call.Tok);
    if (map == null) return;
    var ite = (ITEExpr)Unwrap(boundsHelper.Body);
    var spec = FlattenOr(ite.Test).ToList();
    if (spec.Count != ev.Prefix.Count) {
      Err("SMC014", call.Tok, "UpdateBoundsTrace condition does not have the guard's short-circuit prefix shape");
      return;
    }
    for (int i = 0; i < spec.Count; i++)
      if (!ShapeEq(ev.Prefix[i], spec[i], map)) {
        Err("SMC014", call.Tok, "UpdateBoundsTrace condition differs from the actual guard prefix");
        return;
      }
    var leaves = ConcatLeaves(ite.Els).Select(l => new Leaf { E = l }).ToList();
    var packet = new TracePacket { Stmt = null, Leaves = leaves, LeafIndex = 0 };
    foreach (var t in ev.Tail) {
      ConsumeOne(packet, t, "UpdateBoundsTrace tail");
      if (reporter.HasErrors) return;
    }
    if (!packet.Consumed) Err("SMC014", call.Tok, "UpdateBoundsTrace records observations the guard tail does not perform");
  }

  // ----------------------------------------------------------- method roots

  void CheckMethod(Method m, string key) {
    currentMethod = m;
    currentKey = key;
    nextSite = 1;
    loopDepth = 0;
    spongeVar = null;
    traceVar = null;
    allocatedTargets.Clear();
    factoryResults.Clear();
    fieldArrayAssigned.Clear();
    if (!CheckShape(m, shakeShapes[key], RootName(key), "SMC002")) return;
    if (m.Body is not BlockStmt) {
      Err("SMC002", m.Tok, RootName(key) + ": method body is not a block");
      return;
    }
    if (!FindTraceVar(m)) return;
    CollectPackets(m);
    ValidatePacketStructure();
    CollectDefinitions(m);
    CheckHiddenGhostWrites(m);
    if (reporter.HasErrors) return;

    var state = new BlockState { Block = m.Body, Packets = PacketsForBlock(m.Body) };
    // A pure empty reset is not attached to a runtime statement.
    if (state.Current != null && state.Current.Initial && state.Current.Leaves.Count == 0) state.PacketIndex++;
    ProcessBlock(state);
    if (reporter.HasErrors) return;
    var left = NextPacket(state);
    if (left != null) {
      Err("SMC004", left.Stmt.Tok, RootName(key) + ": extra unobserved trace packet");
      return;
    }
    foreach (var kv in packetsByBlock) {
      if (kv.Key == m.Body) continue;
      if (kv.Value.Any(p => !p.Consumed))
        Err("SMC004", kv.Value.First(p => !p.Consumed).Stmt.Tok, RootName(key) + ": extra unobserved trace packet in nested block");
    }
    if (reporter.HasErrors) return;
    CheckPostconditions(m, key);
  }

  bool FindTraceVar(Method m) {
    if (m is Constructor) {
      var decls = m.Body.Body.OfType<VarDeclStmt>()
        .Where(v => v.IsGhost && v.Locals.Count == 1 && v.Locals[0].Name == "t" && TypeSig(v.Locals[0].Type) == "seq<int>").ToList();
      if (decls.Count != 1 || decls[0].Assign == null) {
        Err("SMC003", m.Tok, "constructor must declare exactly one initialized ghost local t: seq<int> as its trace");
        return false;
      }
      traceVar = decls[0].Locals[0];
      return true;
    }
    var traces = m.Outs.Where(o => o.IsGhost && o.Name == "trace" && TypeSig(o.Type) == "seq<int>").ToList();
    if (traces.Count != 1) {
      Err("SMC002", m.Tok, RootName(currentKey) + ": expected exactly one ghost seq<int> output named trace");
      return false;
    }
    traceVar = traces[0];
    return true;
  }

  void CheckPostconditions(Method m, string key) {
    if (key == "Xof") {
      if (spongeVar == null) Err("SMC005", m.Tok, "Xof never constructs its Sponge");
      if (!allocatedTargets.TryGetValue("output", out var n) || n != 1)
        Err("SMC010", m.Tok, "Xof must allocate its output array exactly once");
    }
    if (key == "_ctor") {
      foreach (var f in new[] { "lanes", "scratch", "parity" })
        if (!allocatedTargets.TryGetValue(f, out var n) || n != 1)
          Err("SMC010", m.Tok, "constructor must allocate field " + f + " exactly once");
      foreach (var f in new[] { "offsets", "sources" })
        if (!fieldArrayAssigned.TryGetValue(f, out var n) || n != 1)
          Err("SMC010", m.Tok, "constructor must assign field " + f + " exactly once from the actual factory result");
      var last = m.Body.Body.LastOrDefault();
      if (last is not AssignStatement a || !a.IsGhost || a.Lhss.Count != 1 || a.Rhss.Count != 1 ||
          a.Rhss[0] is not ExprRhs er || !ReferenceEquals(AsVar(er.Expr), traceVar) ||
          Strip(a.Lhss[0]) is not MemberSelectExpr ms || !ReferenceEquals(ms.Member, spongeFields["constructTrace"]) ||
          Strip(ms.Obj) is not ThisExpr)
        Err("SMC003", m.Tok, "constructor must end with the single ghost assignment constructTrace := t");
    }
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

  List<Leaf> BuildLeaves(Expression e) {
    var result = new List<Leaf>();
    foreach (var l in ConcatLeaves(e)) {
      var call = DirectCall(l);
      if (call != null && clearStep != null && ReferenceEquals(call.Function, clearStep) && call.Args.Count == 1) {
        var env = new Dictionary<IVariable, Expression>(ReferenceEqualityComparer.Instance);
        env[clearStep.Ins[0]] = call.Args[0];
        foreach (var inner in ConcatLeaves(clearStep.Body)) result.Add(new Leaf { E = inner, Env = env });
      } else {
        result.Add(new Leaf { E = l });
      }
    }
    return result;
  }

  List<TracePacket> PacketsForBlock(BlockStmt block) {
    if (packetsByBlock.TryGetValue(block, out var cached)) return cached;
    var list = new List<TracePacket>();
    for (int i = 0; i < block.Body.Count; i++) {
      var s = block.Body[i];
      if (!IsTraceAssignment(s, out var assign)) continue;
      var packet = new TracePacket { Stmt = s, Block = block, Index = i };
      Expression rhsExpr = null;
      if (assign != null) {
        if (assign.Rhss.Count != 1 || assign.Rhss[0] is not ExprRhs er) {
          Err("SMC003", s.Tok, "trace packet must have exactly one expression RHS");
          continue;
        }
        rhsExpr = er.Expr;
      } else {
        var sa = (SingleAssignStmt)s;
        if (sa.Rhs is not ExprRhs er) {
          Err("SMC003", s.Tok, "trace packet must have exactly one expression RHS");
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
      Err("SMC003", currentMethod.Tok, RootName(currentKey) + ": no trace assignment");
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
      if (!p.Stmt.IsGhost) Err("SMC003", p.Stmt.Tok, "trace packet must be a ghost assignment");
      if (p.Initial) {
        initialPacketPos = Pos(p.Stmt.Tok);
        if (p.Block != currentMethod.Body) {
          Err("SMC003", p.Stmt.Tok, "initial trace packet must be a direct top-level method statement");
        }
        if (p.Leaves.Count == 0) {
          Expression resetExpr = null;
          var ra = p.Stmt as AssignStatement ?? (p.Stmt as VarDeclStmt)?.Assign as AssignStatement;
          if (ra != null && ra.Rhss.Count == 1 && ra.Rhss[0] is ExprRhs aer) resetExpr = aer.Expr;
          if (p.Stmt is SingleAssignStmt saReset && saReset.Rhs is ExprRhs ser) resetExpr = ser.Expr;
          if (!IsEmptySeq(resetExpr))
            Err("SMC003", p.Stmt.Tok, "initial trace reset must be the actual empty sequence");
        } else {
          foreach (var leaf in p.Leaves)
            if (Mentions(leaf.E, traceVar))
              Err("SMC003", leaf.E.Tok, "initial event packet may not read the trace");
        }
      } else {
        if (p.Leaves.Count == 0 || !ReferenceEquals(AsVar(p.Leaves[0].E), traceVar)) {
          Err("SMC003", p.Stmt.Tok, "later trace update must append to the same trace as its first leaf");
          continue;
        }
        for (int j = 1; j < p.Leaves.Count; j++)
          if (Mentions(p.Leaves[j].E, traceVar))
            Err("SMC003", p.Leaves[j].E.Tok, "trace may appear only once, as the first leaf");
        if (p.Leaves.Count == 1)
          Err("SMC003", p.Stmt.Tok, "later trace packet must contain observations, not an empty reset");
        p.LeafIndex = 1; // skip the immutable trace prefix
      }
    }
  }

  void CollectDefinitions(Method m) {
    definitions.Clear();
    var assigns = m.Body.DescendantsAndSelf.OfType<AssignStatement>().ToList();
    var wrapped = new HashSet<SingleAssignStmt>(ReferenceEqualityComparer.Instance);
    foreach (var a in assigns)
      foreach (var sa in a.DescendantsAndSelf.OfType<SingleAssignStmt>()) wrapped.Add(sa);
    foreach (var a in assigns) {
      for (int i = 0; i < a.Lhss.Count; i++) {
        var v = AsVar(a.Lhss[i]);
        if (v == null) continue;
        Expression rhs = i < a.Rhss.Count && a.Rhss[i] is ExprRhs er ? er.Expr : null;
        AddDefinition(v, a, a, rhs);
      }
    }
    foreach (var sa in m.Body.DescendantsAndSelf.OfType<SingleAssignStmt>()) {
      if (wrapped.Contains(sa)) continue;
      var v = AsVar(sa.Lhs);
      if (v == null) continue;
      Expression rhs = sa.Rhs is ExprRhs er ? er.Expr : null;
      AddDefinition(v, sa, null, rhs);
    }
    foreach (var ast in m.Body.DescendantsAndSelf.OfType<AssignSuchThatStmt>())
      foreach (var lhs in ast.Lhss) {
        var v = AsVar(lhs);
        if (v != null) AddDefinition(v, ast, null, null);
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
        if (v != null) AddDefinition(v, cs, null, null);
      }
    }
  }

  void AddDefinition(IVariable v, Statement stmt, AssignStatement assign, Expression rhs) {
    if (!definitions.TryGetValue(v, out var list)) definitions[v] = list = new List<Definition>();
    list.Add(new Definition { Var = v, Stmt = stmt, Assign = assign, Rhs = rhs });
  }

  static bool IsWithin(Statement inner, Statement outer) {
    if (ReferenceEquals(inner, outer)) return true;
    foreach (var s in outer.DescendantsAndSelf.OfType<Statement>())
      if (ReferenceEquals(s, inner)) return true;
    return false;
  }

  void CheckHiddenGhostWrites(Method m) {
    var constructTrace = spongeFields["constructTrace"];
    int constructTraceWrites = 0;
    foreach (var s in m.Body.DescendantsAndSelf.OfType<Statement>()) {
      if (s is CallStmt cs) {
        if (cs.Lhs.Any(l => ReferenceEquals(AsVar(l), traceVar)))
          Err("SMC003", cs.Tok, "call output cannot clobber the trace");
        if (cs.Lhs.Any(l => Strip(l) is MemberSelectExpr lm && ReferenceEquals(lm.Member, constructTrace)))
          Err("SMC003", cs.Tok, "call output cannot write constructTrace");
      }
      if (s is AssignStatement a && a.Lhss.Count > 1 && a.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
        Err("SMC003", a.Tok, "trace may not be assigned in a parallel statement");
      if (s is AssignSuchThatStmt ast && ast.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar) ||
                                                       Strip(l) is MemberSelectExpr lm && ReferenceEquals(lm.Member, constructTrace)))
        Err("SMC003", ast.Tok, "trace may not be assigned by a such-that statement");
      if (s is SingleAssignStmt sa && Strip(sa.Lhs) is MemberSelectExpr sm && ReferenceEquals(sm.Member, constructTrace))
        constructTraceWrites++;
      if (s is IfStmt || s is WhileStmt || s is ForLoopStmt || s is ForallStmt ||
          s is AlternativeLoopStmt || s is MatchStmt || s is NestedMatchStmt) {
        if (s.IsGhost) {
          foreach (var hidden in s.DescendantsAndSelf.OfType<AssignStatement>())
            if (hidden.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
              Err("SMC003", hidden.Tok, "hidden ghost-branch trace assignment is not supported");
          foreach (var x in s.DescendantsAndSelf.OfType<SingleAssignStmt>())
            if (ReferenceEquals(AsVar(x.Lhs), traceVar))
              Err("SMC003", x.Tok, "hidden ghost-branch trace assignment is not supported");
        }
      }
    }
    int allowed = m is Constructor ? 1 : 0;
    if (constructTraceWrites != allowed)
      Err("SMC003", m.Tok, RootName(currentKey) + ": constructTrace must be written exactly by the constructor's final statement");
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

  static void AddWrite(Footprint fp, Expression lhs) {
    lhs = Strip(lhs);
    if (lhs is IdentifierExpr || lhs is AutoGhostIdentifierExpr) { fp.Keys.Add(AsVar(lhs)); return; }
    if (lhs is MemberSelectExpr ms && ms.Member is Field f) { fp.Keys.Add(f); return; }
    if (lhs is SeqSelectExpr ss) { AddWrite(fp, ss.Seq); return; }
    fp.AllFields = true;
  }

  static Footprint WritesOf(Statement x) {
    var fp = new Footprint();
    foreach (var d in x.DescendantsAndSelf.OfType<Statement>()) {
      if (d.IsGhost) continue;
      if (d is SingleAssignStmt sa) AddWrite(fp, sa.Lhs);
      else if (d is CallStmt cs) {
        foreach (var l in cs.Lhs) AddWrite(fp, l);
        if (cs.Method == null || !cs.Method.IsGhost) fp.AllFields = true;
      } else if (d is AssignSuchThatStmt ast) {
        foreach (var l in ast.Lhss) AddWrite(fp, l);
      } else if (d is VarDeclStmt vd) {
        foreach (var l in vd.Locals) fp.Keys.Add(l);
      }
    }
    return fp;
  }

  static bool Conflicts(Footprint w, HashSet<object> mentions) {
    foreach (var k in mentions) {
      if (w.Keys.Contains(k)) return true;
      if (w.AllFields && k is Field) return true;
    }
    return false;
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
      if (ev.Kind == "Child" && ev.ChildKind != "pure") {
        Err("SMC005", p.Stmt.Tok, "child trace is recorded before the call that defines it");
        return;
      }
      for (int i = p.Index + 1; i < s; i++) {
        var x = body[i];
        if (x.IsGhost) continue;
        if (HasReturn(x)) {
          Err("SMC013", x.Tok, "early return between a trace packet and the operation it records");
          return;
        }
        if (Conflicts(WritesOf(x), mentions)) {
          Err("SMC013", x.Tok, "executable statement rewrites an operand of a marker recorded before the operation");
          return;
        }
      }
    } else {
      if (compound) {
        Err("SMC013", p.Stmt.Tok, "observations of a compound statement must precede it");
        return;
      }
      for (int i = s; i < p.Index; i++) {
        var x = body[i];
        if (x.IsGhost) continue;
        if (HasReturn(x)) {
          Err("SMC013", x.Tok, "early return between an operation and the trace packet that records it");
          return;
        }
        if (Conflicts(WritesOf(x), mentions)) {
          Err("SMC013", x.Tok, "executable statement rewrites an operand of a marker recorded after the operation");
          return;
        }
      }
    }
  }

  TracePacket ConsumeLeaf(BlockState st, int s, Expected ev, string what) {
    var p = NextPacket(st);
    if (p == null) {
      Err(ev.Kind == "Child" ? "SMC005" : "SMC004", st.Block.Body[s].Tok, "missing " + ev.Kind + " observation in " + what);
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

  // After the PRE observations of an if/for: the packet must end there and no
  // later packet may still precede the statement (it would be recorded before
  // the nested events but belong after them).
  void RequireClosedBefore(BlockState st, int s, TracePacket last, string what) {
    if (last != null && !last.Consumed) {
      Err("SMC004", last.Stmt.Tok, what + " packet has extra observations");
      return;
    }
    var next = NextPacket(st);
    if (next != null && next.Index < s)
      Err("SMC004", next.Stmt.Tok, what + ": trailing observations are recorded before the statement but belong after it");
  }

  // --------------------------------------------------------- statements

  void ProcessBlock(BlockState state) {
    for (int i = 0; i < state.Block.Body.Count; i++) {
      var s = state.Block.Body[i];
      if (s.IsGhost) {
        CheckGhostStatement(s, state);
        continue;
      }
      ProcessExecutable(s, state, i);
      if (reporter.HasErrors) return;
    }
  }

  bool IsPacketStatement(BlockState state, Statement s) =>
    state.Packets.Any(p => ReferenceEquals(p.Stmt, s));

  bool IsRegisteredExecutable(Method m) =>
    rootMethods.Values.Any(x => ReferenceEquals(x, m)) || keccakMethods.Values.Any(x => ReferenceEquals(x, m));

  void CheckGhostStatement(Statement s, BlockState state) {
    if (IsPacketStatement(state, s)) return;
    foreach (var cs in s.DescendantsAndSelf.OfType<CallStmt>()) {
      if (cs.Method == null) {
        Err("SMC008", cs.Tok, "unresolved ghost call target");
        continue;
      }
      if (IsRegisteredExecutable(cs.Method))
        Err("SMC003", cs.Tok, "ghost statement cannot invoke the executable method " + cs.Method.FullName);
      else if (!cs.Method.IsGhost && !cs.Method.IsLemmaLike)
        Err("SMC004", cs.Tok, "unobserved executable call in a ghost statement: " + cs.Method.FullName);
    }
  }

  void ProcessExecutable(Statement s, BlockState state, int index) {
    if (s is ForLoopStmt fl) { ProcessLoop(fl, state, index); return; }
    if (s is IfStmt iff) { ProcessIf(iff, state, index); return; }
    if (s is ReturnStmt rs) { ProcessReturn(rs, state, index); return; }
    if (s is VarDeclStmt vd) {
      if (vd.Assign == null) return; // no initializer; no runtime event
      if (vd.Assign is not AssignStatement asg) { Err("SMC008", vd.Tok, "unsupported variable declaration assignment form"); return; }
      ProcessAssignLike(vd, asg, asg.Lhss, asg.Rhss, state, index);
      return;
    }
    if (s is AssignStatement a) { ProcessAssignLike(s, a, a.Lhss, a.Rhss, state, index); return; }
    if (s is SingleAssignStmt sa) {
      var lhs = new List<Expression> { sa.Lhs };
      var rhs = new List<AssignmentRhs> { sa.Rhs };
      ProcessAssignLike(s, null, lhs, rhs, state, index);
      return;
    }
    if (s is CallStmt bare) {
      ProcessEffectCall(s, bare, state, index);
      return;
    }
    if (s is BlockStmt nested) {
      var child = new BlockState { Block = nested, Packets = PacketsForBlock(nested) };
      ProcessBlock(child);
      if (NextPacket(child) != null)
        Err("SMC004", NextPacket(child).Stmt.Tok, "extra unobserved trace packet in nested block");
      return;
    }
    Err("SMC008", s.Tok, "unsupported executable statement " + s.GetType().Name);
  }

  void ProcessReturn(ReturnStmt rs, BlockState state, int index) {
    if (currentMethod is Constructor) { Err("SMC013", rs.Tok, "return is not admitted in the constructor"); return; }
    if ((rs.Rhss != null && rs.Rhss.Count != 0) || rs.HiddenUpdate != null) {
      Err("SMC013", rs.Tok, "only a bare `return;` is admitted");
      return;
    }
    if (ReferenceEquals(state.Block, currentMethod.Body) || loopDepth != 0) {
      Err("SMC013", rs.Tok, "return must be an early return inside an if-block outside every loop");
      return;
    }
    if (index != state.Block.Body.Count - 1) {
      Err("SMC013", rs.Tok, "return must be the last statement of its block");
      return;
    }
    if (initialPacketPos < 0 || Pos(rs.Tok) < initialPacketPos)
      Err("SMC013", rs.Tok, "return precedes the initial trace packet");
  }

  // ------------------------------------------------------ assignments

  static bool IsSimpleIndex(Expression idx) {
    idx = Strip(idx);
    var v = AsVar(idx);
    return idx is LiteralExpr || (v != null && !v.IsGhost);
  }

  void ProcessAssignLike(Statement top, AssignStatement assign, List<Expression> lhss, List<AssignmentRhs> rhss,
                         BlockState state, int index) {
    if (rhss.Count == 1 && rhss[0] is TypeRhs ctr && ctr.ArrayDimensions == null) {
      ProcessConstruct(top, lhss, ctr, state, index);
      return;
    }
    var calls = top.DescendantsAndSelf.OfType<CallStmt>().ToList();
    if (calls.Count > 0) {
      if (calls.Count != 1) {
        Err("SMC005", top.Tok, "exactly one effectful call per executable statement is supported");
        return;
      }
      ProcessEffectCall(top, calls[0], state, index);
      return;
    }
    if (lhss.Count != 1 || rhss.Count != 1) {
      Err("SMC004", top.Tok, "ordinary assignment must have exactly one LHS and one RHS");
      return;
    }
    if (rhss[0] is TypeRhs tr) {
      ProcessAlloc(top, lhss[0], tr, state, index);
      return;
    }
    if (rhss[0] is not ExprRhs er) {
      Err("SMC008", top.Tok, "unsupported assignment RHS " + rhss[0].GetType().Name);
      return;
    }
    if (lhss.Any(l => ReferenceEquals(AsVar(l), traceVar))) {
      Err("SMC003", top.Tok, "trace assignment is not a well-formed packet");
      return;
    }
    var ctx = new EvalContext();
    var events = new List<Expected>();
    var lhs = Strip(lhss[0]);

    var fieldLhs = ThisField(lhs);
    if (fieldLhs != null) {
      // Field of this: public scalar configuration/phase, or the constructor's
      // registered array fields.  Scalar fields are not memory observations.
      if (fieldLhs.IsGhost) { Err("SMC008", lhs.Tok, "executable assignment to a ghost field"); return; }
      if (SpongeFieldScalars.Contains(fieldLhs.Name)) {
        if (fieldLhs.Name == "rate" && currentKey != "_ctor") { Err("SMC008", lhs.Tok, "rate may only be initialized by the constructor"); return; }
        EvalExpr(er.Expr, events, ctx, true);
        if (reporter.HasErrors) return;
      } else if ((fieldLhs.Name == "offsets" || fieldLhs.Name == "sources") && currentKey == "_ctor") {
        var rv = AsVar(er.Expr);
        string want = fieldLhs.Name == "offsets" ? "NewOffsets" : "NewSources";
        if (rv == null || rv.IsGhost || !factoryResults.TryGetValue(rv, out var got) || got != want) {
          Err("SMC010", er.Tok, "constructor field " + fieldLhs.Name + " must be assigned the actual " + want + " result");
          return;
        }
        if (!definitions.TryGetValue(rv, out var rdefs) || rdefs.Count != 1) {
          Err("SMC010", er.Tok, "factory result " + rv.Name + " must have exactly one definition");
          return;
        }
        fieldArrayAssigned[fieldLhs.Name] = fieldArrayAssigned.GetValueOrDefault(fieldLhs.Name) + 1;
      } else {
        Err("SMC010", lhs.Tok, "assignment to field " + fieldLhs.Name + " is not admitted here");
        return;
      }
    } else if (lhs is IdentifierExpr || lhs is AutoGhostIdentifierExpr) {
      var v = AsVar(lhs);
      if (v == null || v.IsGhost) {
        Err("SMC004", lhs.Tok, "scalar assignment target must be a non-ghost local/formal/output");
        return;
      }
      if (v.Type.NormalizeExpand() is UserDefinedType ut && ut.IsArrayType) {
        Err("SMC010", lhs.Tok, "array alias assignment is unsupported; only fresh allocation or factory results are registered");
        return;
      }
      EvalExpr(er.Expr, events, ctx, true);
      if (reporter.HasErrors) return;
    } else if (lhs is SeqSelectExpr sel && sel.E1 == null) {
      var role = RoleOf(sel.Seq);
      if (role < 0) {
        Err("SMC010", sel.Seq.Tok, "array write target has no registered role identity");
        return;
      }
      if (!IsSimpleIndex(sel.E0)) {
        Err("SMC004", sel.E0.Tok, "array write index must be a literal or simple non-ghost variable");
        return;
      }
      EvalExpr(er.Expr, events, ctx, true);
      if (reporter.HasErrors) return;
      events.Add(new Expected { Kind = "Write", Site = nextSite++, Role = role, Address = sel.E0 });
    } else {
      Err("SMC008", lhs.Tok, "unsupported assignment LHS " + lhs.GetType().Name);
      return;
    }

    events = Coalesce(events);
    if (events.Count == 0) return; // scalar copy/literal/length is unobserved by this vocabulary
    var last = ConsumeAll(state, index, events, "ordinary assignment");
    if (last == null) return;
  }

  int RoleOf(Expression arrayExpr) {
    var f = ThisField(arrayExpr);
    if (f != null) return f.Name == "lanes" && spongeFields.TryGetValue("lanes", out var lf) && ReferenceEquals(f, lf) ? 0 : -1;
    var v = AsVar(arrayExpr);
    if (v == null || v.IsGhost || TypeSig(v.Type) != "array<bv8>") return -1;
    if (currentMethod.Ins.Any(x => ReferenceEquals(x, v))) {
      if (v.Name == "input" && (currentKey == "Update" || currentKey == "Xof")) return 5;
      if (v.Name == "output" && currentKey == "Read") return 6;
    }
    if (currentMethod.Outs.Any(x => ReferenceEquals(x, v)) && v.Name == "output" && currentKey == "Xof") return 6;
    return -1;
  }

  void ProcessAlloc(Statement top, Expression lhsExpr, TypeRhs tr, BlockState state, int index) {
    if (tr.ArrayDimensions == null || tr.ArrayDimensions.Count != 1) {
      Err("SMC010", tr.Tok, "allocation must have exactly one array dimension");
      return;
    }
    if (tr.InitCall != null || tr.InitDisplay != null || tr.ElementInit != null || tr.Bindings != null || tr.Path != null) {
      Err("SMC010", tr.Tok, "allocation may not carry initializers, init calls or nondefault bindings/path");
      return;
    }
    var dim = tr.ArrayDimensions[0];
    var dimStripped = Strip(dim);
    if (!(dimStripped is LiteralExpr) && AsVar(dimStripped) == null) {
      Err("SMC010", dim.Tok, "allocation dimension must be a literal or simple non-ghost variable");
      return;
    }
    if (AsVar(dimStripped) is IVariable dv && dv.IsGhost) {
      Err("SMC010", dim.Tok, "allocation dimension variable must be non-ghost");
      return;
    }
    var lhs = Strip(lhsExpr);
    string target = null;
    string elem = TypeSig(tr.EType);
    var fieldLhs = ThisField(lhs);
    if (currentKey == "_ctor" && fieldLhs != null && !fieldLhs.IsGhost &&
        (fieldLhs.Name == "lanes" || fieldLhs.Name == "scratch" || fieldLhs.Name == "parity") && elem == "bv64") {
      target = fieldLhs.Name;
    } else if (currentKey == "Xof" && AsVar(lhs) is IVariable ov && !ov.IsGhost && ov.Name == "output" &&
               currentMethod.Outs.Any(x => ReferenceEquals(x, ov)) && elem == "bv8") {
      target = "output";
    }
    if (target == null) {
      Err("SMC010", lhsExpr.Tok, currentKey + ": allocation target/element type is not admitted");
      return;
    }
    allocatedTargets[target] = allocatedTargets.GetValueOrDefault(target) + 1;
    var site = nextSite++;
    var events = new List<Expected> { new Expected { Kind = "Alloc", Site = site, Address = dim } };
    ConsumeAll(state, index, events, "allocation");
  }

  // `var sponge := new Sponge(rate)` inside Xof: Call(site,10,arity) followed
  // by the constructed object's own recorded constructTrace.
  void ProcessConstruct(Statement top, List<Expression> lhss, TypeRhs tr, BlockState state, int index) {
    if (currentKey != "Xof") { Err("SMC005", tr.Tok, "object construction is only admitted in Xof"); return; }
    if (lhss.Count != 1 || tr.InitCall == null || tr.InitCall.Method == null || tr.ElementInit != null || tr.InitDisplay != null ||
        tr.Type.NormalizeExpand() is not UserDefinedType ud || !ReferenceEquals(ud.ResolvedClass, spongeClass) ||
        !ReferenceEquals(tr.InitCall.Method, rootMethods["_ctor"])) {
      Err("SMC005", tr.Tok, "only `new Sponge(args)` through the exact constructor is admitted");
      return;
    }
    if (spongeVar != null) { Err("SMC005", tr.Tok, "Xof may construct exactly one Sponge"); return; }
    var v = AsVar(lhss[0]);
    if (v == null || v.IsGhost || v is not LocalVariable || !definitions.TryGetValue(v, out var defs) || defs.Count != 1 ||
        !IsWithin(defs[0].Stmt, top)) {
      Err("SMC005", lhss[0].Tok, "constructed Sponge must be bound to a fresh non-ghost local with exactly one definition");
      return;
    }
    var ctx = new EvalContext();
    var events = new List<Expected>();
    foreach (var arg in tr.InitCall.Args) EvalExpr(arg, events, ctx, false);
    if (reporter.HasErrors) return;
    events = Coalesce(events);
    events.Add(new Expected { Kind = "Call", Site = nextSite++, Target = spongeTargets["_ctor"], Arity = tr.InitCall.Args.Count });
    events.Add(new Expected { Kind = "Child", Child = v, ChildKind = "field" });
    spongeVar = v;
    ConsumeAll(state, index, events, "constructor call");
  }

  // ------------------------------------------------------------- calls

  void ProcessEffectCall(Statement top, CallStmt cs, BlockState state, int index) {
    if (cs.Method == null) {
      Err("SMC005", cs.Tok, "effectful call has no resolved method target");
      return;
    }
    int target;
    string calleeName;
    var m = cs.Method;
    var kecc = keccakMethods.FirstOrDefault(kv => ReferenceEquals(kv.Value, m));
    var sponge = spongeClass.Members.OfType<Method>().Any(x => ReferenceEquals(x, m)) && m is not Constructor;
    if (kecc.Value != null) {
      calleeName = kecc.Key;
      if (!KeccakCalled.Contains(calleeName)) {
        Err("SMC005", cs.Tok, "NativeKeccak." + calleeName + " is outside the admitted cross-module call set");
        return;
      }
      if (cs.Receiver != null && cs.Receiver is not StaticReceiverExpr) {
        Err("SMC005", cs.Tok, "NativeKeccak calls must be static");
        return;
      }
      target = KeccakNamespace + keccakTargets[calleeName];
    } else if (sponge && spongeTargets.TryGetValue(m.Name, out var local)) {
      calleeName = m.Name;
      target = local;
      var recv = cs.Receiver == null ? null : Strip(cs.Receiver);
      if (currentKey == "Xof") {
        if (recv == null || spongeVar == null || !ReferenceEquals(AsVar(recv), spongeVar)) {
          Err("SMC005", cs.Tok, "Xof may only call methods on the Sponge it constructed");
          return;
        }
      } else if (recv is not ThisExpr || currentMethod.IsStatic) {
        Err("SMC005", cs.Tok, "Sponge methods may only call Sponge methods on this");
        return;
      }
    } else {
      Err("SMC005", cs.Tok, "unregistered effectful callee " + m.FullName);
      return;
    }
    if (cs.Lhs.Count != m.Outs.Count) {
      Err("SMC005", cs.Tok, "call output count does not match the exact callee signature");
      return;
    }
    IVariable child = null;
    var writes = new List<(Expression sel, int role)>();
    for (int i = 0; i < cs.Lhs.Count; i++) {
      var formal = m.Outs[i];
      var l = Strip(cs.Lhs[i]);
      if (!formal.IsGhost && l is SeqSelectExpr sel && sel.E1 == null) {
        var role = RoleOf(sel.Seq);
        if (role < 0) { Err("SMC010", sel.Seq.Tok, "call output array element target has no registered role identity"); return; }
        if (!IsSimpleIndex(sel.E0)) { Err("SMC004", sel.E0.Tok, "array write index must be a literal or simple non-ghost variable"); return; }
        if (!TypeEq(sel.Type, formal.Type)) { Err("SMC005", l.Tok, "call output type does not match the exact callee output " + i); return; }
        writes.Add((sel, role));
        continue;
      }
      var v = AsVar(l);
      if (v == null) {
        Err("SMC005", cs.Lhs[i].Tok, "call output binding is not a resolved variable");
        return;
      }
      if (v.IsGhost != formal.IsGhost) {
        Err("SMC005", cs.Lhs[i].Tok, "call output ghostness does not match the exact callee output " + i);
        return;
      }
      if (!TypeEq(v.Type, formal.Type)) {
        Err("SMC005", cs.Lhs[i].Tok, "call output type does not match the exact callee output " + i);
        return;
      }
      if (ReferenceEquals(v, traceVar)) {
        Err("SMC003", cs.Lhs[i].Tok, "call output cannot clobber the trace");
        return;
      }
      if (formal.IsGhost) {
        if (child != null) {
          Err("SMC005", cs.Tok, "exactly one ghost trace output is supported");
          return;
        }
        child = v;
      }
    }
    if (child == null) {
      Err("SMC005", cs.Tok, "effectful call has no ghost child trace output");
      return;
    }
    if (!definitions.TryGetValue(child, out var childDefs) || childDefs.Count != 1 || !IsWithin(childDefs[0].Stmt, top)) {
      Err("SMC005", cs.Tok, "effectful child trace local must have exactly one defining output in this call");
      return;
    }

    if (kecc.Value != null && (calleeName == "NewOffsets" || calleeName == "NewSources")) {
      for (int i = 0; i < cs.Lhs.Count; i++) {
        if (m.Outs[i].IsGhost) continue;
        var v = AsVar(cs.Lhs[i]);
        if (v is not LocalVariable) {
          Err("SMC010", cs.Lhs[i].Tok, "factory result must bind a fresh local array");
          return;
        }
        factoryResults[v] = calleeName;
      }
    }

    var ctx = new EvalContext();
    var argEvents = new List<Expected>();
    foreach (var arg in cs.Args) EvalExpr(arg, argEvents, ctx, true);
    if (reporter.HasErrors) return;
    if (ctx.PureCalls > 1) {
      Err("SMC006", cs.Tok, "only one untraced pure call is supported in an effectful argument list");
      return;
    }
    var events = Coalesce(argEvents);
    events.Add(new Expected { Kind = "Call", Site = nextSite++, Target = target, Arity = cs.Args.Count });
    events.Add(new Expected { Kind = "Child", Child = child, ChildKind = "local" });
    foreach (var (sel, role) in writes)
      events.Add(new Expected { Kind = "Write", Site = nextSite++, Role = role, Address = ((SeqSelectExpr)sel).E0 });
    ConsumeAll(state, index, events, "effectful call");
  }

  // ------------------------------------------------------------- loops

  void ProcessLoop(ForLoopStmt fl, BlockState state, int index) {
    if (!fl.GoingUp) {
      Err("SMC011", fl.Tok, "only finite ascending for loops are supported");
      return;
    }
    if (fl.LoopIndex == null || fl.LoopIndex.IsGhost || TypeSig(fl.LoopIndex.Type) != "NativeTypes.I") {
      Err("SMC011", fl.Tok, "loop iterator must be a non-ghost NativeTypes.I bound variable");
      return;
    }
    var start = fl.Start;
    var end = fl.End;
    if (end == null || fl.Body == null) {
      Err("SMC011", fl.Tok, "unbounded/bodyless for loop is unsupported");
      return;
    }
    // Dafny evaluates a for-loop end once, before entry. Reusing its expression
    // after a body assignment would observe a different value at the exit.
    var endVariables = new HashSet<IVariable>(ReferenceEqualityComparer.Instance);
    foreach (var expression in end.DescendantsAndSelf.OfType<Expression>()) {
      var variable = AsVar(expression);
      if (variable != null) endVariables.Add(variable);
    }
    foreach (var variable in endVariables)
      if (definitions.TryGetValue(variable, out var defs) && defs.Any(d => IsWithin(d.Stmt, fl.Body))) {
        Err("SMC011", fl.Tok, "loop end expression variable is assigned inside the loop body");
        return;
      }
    var startEvents = new List<Expected>();
    var endEvents = new List<Expected>();
    var dummy = new EvalContext();
    EvalExpr(start, startEvents, dummy, false);
    EvalExpr(end, endEvents, dummy, false);
    if (startEvents.Count != 0 || endEvents.Count != 0) {
      Err("SMC011", fl.Tok, "loop bound expressions with runtime observations are unsupported");
      return;
    }
    int startSite = nextSite++;
    int endSite = nextSite++;
    int checkSite = nextSite++;
    var boundEvents = new List<Expected> {
      new Expected { Kind = "LoopBound", Site = startSite, Address = start },
      new Expected { Kind = "LoopBound", Site = endSite, Address = end }
    };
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
    if (NextPacket(body) != null) {
      Err("SMC011", NextPacket(body).Stmt.Tok, "extra unobserved trace packet in loop body");
      return;
    }

    // The false-exit check reuses the static loop check site.
    var exit = NextPacket(state);
    if (exit == null || exit.Index != index + 1) {
      Err("SMC011", fl.Tok, "missing LoopCheck(false,end) immediately after loop");
      return;
    }
    var exitEvents = new List<Expected> { new Expected { Kind = "LoopCheck", Site = checkSite, Guard = false, Iteration = end } };
    ConsumeOne(exit, exitEvents[0], "loop false exit");
    if (reporter.HasErrors) return;
    if (!exit.Consumed) Err("SMC011", exit.Stmt.Tok, "loop false-exit packet has extra observations");
  }

  void ConsumeLoopCheck(BlockState body, int checkSite, IVariable loopVar, bool guard) {
    var p = NextPacket(body);
    if (p == null) {
      Err("SMC011", body.Block.Tok, "missing LoopCheck(true,iterator) at loop body entry");
      return;
    }
    for (int i = 0; i < p.Index; i++)
      if (!body.Block.Body[i].IsGhost) {
        Err("SMC011", body.Block.Body[i].Tok, "LoopCheck must precede every executable loop-body statement");
        return;
      }
    var leaf = p.Leaves[p.LeafIndex];
    if (!IsMarker(leaf.E, "LoopCheck")) {
      Err("SMC011", leaf.E.Tok, "loop body must begin with LoopCheck(true,iterator)");
      return;
    }
    var ev = new Expected { Kind = "LoopCheck", Site = checkSite, Guard = guard, IterationVar = loopVar };
    ConsumeOne(p, ev, "loop entry check");
  }

  // ---------------------------------------------------------------- if

  void ProcessIf(IfStmt iff, BlockState state, int index) {
    if (iff.IsBindingGuard) {
      Err("SMC012", iff.Tok, "binding if-guards are unsupported");
      return;
    }
    var ctx = new EvalContext();
    var events = new List<Expected>();
    EvalGuard(iff.Guard, events, ctx);
    if (reporter.HasErrors) return;
    events = Coalesce(events);
    int branchSite = nextSite++;
    events.Add(new Expected { Kind = "Branch", Site = branchSite, Guard = true, Address = iff.Guard });
    var last = ConsumeAll(state, index, events, "if guard");
    if (last == null) return;
    RequireClosedBefore(state, index, last, "if");
    if (reporter.HasErrors) return;

    var thn = new BlockState { Block = iff.Thn, Packets = PacketsForBlock(iff.Thn) };
    ProcessBlock(thn);
    if (reporter.HasErrors) return;
    if (NextPacket(thn) != null) Err("SMC012", NextPacket(thn).Stmt.Tok, "extra unobserved packet in then-branch");
    if (iff.Els is BlockStmt els) {
      var eb = new BlockState { Block = els, Packets = PacketsForBlock(els) };
      ProcessBlock(eb);
      if (reporter.HasErrors) return;
      if (NextPacket(eb) != null) Err("SMC012", NextPacket(eb).Stmt.Tok, "extra unobserved packet in else-branch");
    } else if (iff.Els != null) {
      Err("SMC012", iff.Els.Tok, "else branch must be a block");
    }
  }

  void EvalGuard(Expression e, List<Expected> events, EvalContext ctx) {
    e = Strip(e);
    if (e is LiteralExpr lit && lit.Value is bool) return;
    if (e is IdentifierExpr || e is AutoGhostIdentifierExpr) return;
    if (e is MemberSelectExpr && ThisField(e) is Field gf && !gf.IsGhost && TypeSig(gf.Type) == "bool") return;
    if (e is UnaryOpExpr u && u.ResolvedOp == UnaryOpExpr.ResolvedOpcode.BoolNot) {
      EvalGuard(u.E, events, ctx);
      return;
    }
    if (e is BinaryExpr o && o.ResolvedOp == BinaryExpr.ResolvedOpcode.Or) {
      // Short-circuit disjunction: only the last disjunct may perform
      // observable work, and that work is recorded through the exact
      // UpdateBoundsTrace helper under the same guard prefix.
      var disjuncts = FlattenOr(e).ToList();
      var perDisjunct = new List<List<Expected>>();
      foreach (var d in disjuncts) {
        var de = new List<Expected>();
        EvalGuard(d, de, ctx);
        if (reporter.HasErrors) return;
        perDisjunct.Add(Coalesce(de));
      }
      for (int i = 0; i < perDisjunct.Count - 1; i++)
        if (perDisjunct[i].Count != 0) {
          Err("SMC012", e.Tok, "only the last disjunct of a short-circuit guard may perform observable work");
          return;
        }
      var tail = perDisjunct[perDisjunct.Count - 1];
      if (tail.Count != 0)
        events.Add(new Expected { Kind = "ShortCircuit", Prefix = disjuncts.Take(disjuncts.Count - 1).ToList(), Tail = tail });
      return;
    }
    if (e is BinaryExpr b && IsComparison(b.ResolvedOp)) {
      bool numeric = IsNumericType(b.E0.Type) && IsNumericType(b.E1.Type);
      bool boolean = b.E0.Type.NormalizeExpand() is BoolType && b.E1.Type.NormalizeExpand() is BoolType;
      if (!numeric && !boolean) {
        Err("SMC012", b.Tok, "branch guard comparison must use admitted numeric (or Boolean) operands");
        return;
      }
      EvalExpr(b.E0, events, ctx, false);
      EvalExpr(b.E1, events, ctx, false);
      return;
    }
    Err("SMC012", e.Tok, "unsupported branch guard expression " + e.GetType().Name);
  }

  // ------------------------------------------------------- expressions

  // Adjacent Ops events of one statement are recorded as one summed Ops event.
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

  void EvalExpr(Expression e, List<Expected> events, EvalContext ctx, bool allowPure) {
    if (e == null) return;
    e = Strip(e);
    if (e is IdentifierExpr || e is AutoGhostIdentifierExpr || e is LiteralExpr) {
      bool array = e.Type.NormalizeExpand() is UserDefinedType a && a.IsArrayType &&
        a.AsArrayType?.Dims == 1 && a.TypeArgs.Count == 1 && IsNumericType(a.TypeArgs[0]);
      if (!IsNumericType(e.Type) && e.Type.NormalizeExpand() is not BoolType && !array)
        Err("SMC008", e.Tok, "unsupported executable leaf type " + TypeSig(e.Type));
      return;
    }

    if (e is ConversionExpr cv) {
      if (!IsAdmittedConversion(cv)) {
        Err("SMC008", cv.Tok, "unreviewed conversion from " + TypeSig(cv.E.Type) + " to " + TypeSig(cv.Type));
        return;
      }
      EvalExpr(cv.E, events, ctx, allowPure);
      return;
    }
    if (e is UnaryOpExpr u) {
      if (u.ResolvedOp == UnaryOpExpr.ResolvedOpcode.BVNot) {
        EvalExpr(u.E, events, ctx, allowPure);
        var bit = new int[7];
        bit[5] = 1;
        events.Add(new Expected { Kind = "Ops", Ops = bit });
        return;
      }
      if (u.ResolvedOp == UnaryOpExpr.ResolvedOpcode.BoolNot) {
        EvalExpr(u.E, events, ctx, allowPure);
        return;
      }
      Err("SMC008", u.Tok, "unsupported unary operation " + u.ResolvedOp);
      return;
    }
    if (e is BinaryExpr b) {
      if (IsComparison(b.ResolvedOp)) {
        Err("SMC008", b.Tok, "comparisons are only admitted in branch guards");
        return;
      }
      if (!IsArithmetic(b.ResolvedOp)) {
        Err("SMC008", b.Tok, "unsupported runtime binary operation " + b.ResolvedOp);
        return;
      }
      if (!IsNumericType(b.E0.Type) || !IsNumericType(b.E1.Type) || !IsNumericType(b.Type)) {
        Err("SMC008", b.Tok, "non-numeric runtime operation operand");
        return;
      }
      EvalExpr(b.E0, events, ctx, allowPure);
      EvalExpr(b.E1, events, ctx, allowPure);
      events.Add(new Expected { Kind = "Ops", Ops = OpCounts(b.ResolvedOp) });
      return;
    }
    if (e is SeqSelectExpr sel && sel.E1 == null) {
      if (sel.Seq.Type.NormalizeExpand() is not UserDefinedType ut || !ut.IsArrayType ||
          ut.AsArrayType == null || ut.AsArrayType.Dims != 1) {
        Err("SMC008", sel.Seq.Tok, "array read must target a rank-one array");
        return;
      }
      var role = RoleOf(sel.Seq);
      if (role < 0) {
        Err("SMC010", sel.Seq.Tok, "array read has no registered role identity");
        return;
      }
      EvalExpr(sel.E0, events, ctx, allowPure);
      events.Add(new Expected { Kind = "Read", Site = nextSite++, Role = role, Address = sel.E0 });
      return;
    }
    if (e is MemberSelectExpr ms) {
      if (ms.MemberName == "Length" && ms.Obj.Type.NormalizeExpand() is UserDefinedType aut && aut.IsArrayType) {
        EvalExpr(ms.Obj, events, ctx, allowPure);
        return;
      }
      var field = ThisField(ms);
      if (field != null) {
        // Public scalar configuration/phase and array references are not
        // memory observations; element reads/writes are.
        if (field.IsGhost) { Err("SMC008", e.Tok, "executable expression reads a ghost field"); return; }
        bool scalar = SpongeFieldScalars.Contains(field.Name) && spongeFields.TryGetValue(field.Name, out var sf) && ReferenceEquals(sf, field);
        bool arr = SpongeFieldArrays.Contains(field.Name) && spongeFields.TryGetValue(field.Name, out var af) && ReferenceEquals(af, field);
        if (!scalar && !arr) { Err("SMC008", e.Tok, "unregistered field read " + field.Name); return; }
        return;
      }
      Err("SMC008", e.Tok, "unsupported executable member/field expression " + ms.MemberName);
      return;
    }
    if (e is FunctionCallExpr fc) {
      if (xorWord != null && ReferenceEquals(fc.Function, xorWord)) {
        if (!allowPure) {
          Err("SMC006", fc.Tok, "untraced pure call is not admitted in this expression context");
          return;
        }
        ProcessXorWordCall(fc, events, ctx);
        return;
      }
      if (markers.Values.Any(x => ReferenceEquals(x, fc.Function)))
        Err("SMC008", fc.Tok, "SourceTrace marker used in an executable expression");
      else
        Err("SMC008", fc.Tok, "unregistered executable function call " + (fc.Function?.FullName ?? "<unresolved>"));
      return;
    }
    if (e is ApplySuffix ap) {
      var call = DirectCall(ap);
      if (call != null) { EvalExpr(call, events, ctx, allowPure); return; }
      Err("SMC008", e.Tok, "unsupported executable call/apply expression");
      return;
    }
    Err("SMC008", e.Tok, "unsupported executable expression " + e.GetType().Name);
  }

  // XorWord is an untraced pure function.  The caller records its call
  // marker followed by XorWordTrace(), whose operation counts CheckXorWordTrace
  // derived from XorWord's own body.
  void ProcessXorWordCall(FunctionCallExpr call, List<Expected> events, EvalContext ctx) {
    ctx.PureCalls++;
    if (ctx.PureCalls > 1) {
      Err("SMC006", call.Tok, "exactly one untraced pure call per executable statement is supported");
      return;
    }
    var argEvents = new List<Expected>();
    foreach (var arg in call.Args) EvalExpr(arg, argEvents, ctx, false);
    if (reporter.HasErrors) return;
    events.AddRange(argEvents);
    events.Add(new Expected { Kind = "Call", Site = nextSite++, Target = XorWordTarget, Arity = call.Args.Count });
    events.Add(new Expected { Kind = "PureTrace", Func = xorWordTrace });
  }

  // ------------------------------------------------------- leaf matching

  static bool IsMarker(Expression leaf, string kind) {
    var call = DirectCall(leaf);
    return call != null && call.Function != null && call.Function.Name == kind &&
           call.Function.FullName.StartsWith("SourceTrace._default.");
  }

  void ConsumeOne(TracePacket p, Expected ev, string what) {
    lastArgs = new List<Expression>();
    var where = p.Stmt?.Tok ?? currentMethod?.Tok ?? xorWordTrace?.Tok ?? boundsHelper?.Tok;
    if (p.LeafIndex >= p.Leaves.Count) {
      Err(ev.Kind == "Child" ? "SMC005" : "SMC004", where, "missing " + ev.Kind + " observation in " + what);
      return;
    }
    var lf = p.Leaves[p.LeafIndex];
    var leaf = lf.E;
    var env = lf.Env;
    if (ev.Kind == "Child") {
      if (env != null) {
        Err("SMC005", leaf.Tok, "child trace may not come from an expanded helper");
        return;
      }
      if (ev.ChildKind == "field") {
        if (Strip(leaf) is not MemberSelectExpr cm || !ReferenceEquals(cm.Member, spongeFields["constructTrace"]) ||
            !ReferenceEquals(AsVar(cm.Obj), ev.Child))
          Err("SMC005", leaf.Tok, "expected the constructed object's own constructTrace immediately after the Call event");
      } else if (!ReferenceEquals(AsVar(leaf), ev.Child)) {
        Err("SMC005", leaf.Tok, "expected the exact actual child trace local");
      }
      if (!reporter.HasErrors) p.LeafIndex++;
      return;
    }
    if (ev.Kind == "PureTrace") {
      var c = DirectCall(leaf);
      if (env != null || c == null || !ReferenceEquals(c.Function, ev.Func) || c.Args.Count != 0)
        Err("SMC006", leaf.Tok, "expected the exact untraced-call trace function immediately after the Call event");
      else p.LeafIndex++;
      return;
    }
    var call = DirectCall(leaf);
    if (call == null || call.Function == null) {
      Err("SMC004", leaf.Tok, "trace packet leaf is not an exact SourceTrace marker");
      return;
    }
    if (ev.Kind == "ShortCircuit") {
      if (env != null) { Err("SMC014", leaf.Tok, "short-circuit helper may not be expanded"); return; }
      lastArgs.AddRange(call.Args);
      MatchShortCircuit(call, ev);
      if (!reporter.HasErrors) p.LeafIndex++;
      return;
    }
    if (!markers.TryGetValue(ev.Kind, out var expectedMarker) || !ReferenceEquals(call.Function, expectedMarker)) {
      Err("SMC004", leaf.Tok, "trace packet event order mismatch: expected " + ev.Kind);
      return;
    }
    Expression A(int k) => Res(call.Args[k], env);
    for (int k = 0; k < call.Args.Count; k++) lastArgs.Add(A(k));
    switch (ev.Kind) {
      case "Call":
        if (call.Args.Count != 3 || !TryInt(A(0), out var site) || site != ev.Site ||
            !TryInt(A(1), out var target) || target != ev.Target ||
            !TryInt(A(2), out var arity) || arity != ev.Arity) {
          Err("SMC005", call.Tok, "Call event does not match the exact actual callsite/target/arity");
          return;
        }
        break;
      case "Read":
      case "Write":
        if (call.Args.Count != 3 || !TryInt(A(0), out var rsite) || rsite != ev.Site ||
            !TryInt(A(1), out var role) || role != ev.Role) {
          Err("SMC010", call.Tok, ev.Kind + " event site/role does not match the actual access");
          return;
        }
        if (!BoundEq(ev.Address, A(2))) {
          Err("SMC007", call.Args[2].Tok, ev.Kind + " address is not typed-identical to the actual index expression");
          return;
        }
        break;
      case "Alloc":
        if (call.Args.Count != 2 || !TryInt(A(0), out var asite) || asite != ev.Site ||
            !BoundEq(ev.Address, A(1))) {
          Err("SMC010", call.Tok, "Alloc event does not match the actual allocation size/site");
          return;
        }
        break;
      case "LoopBound":
        if (call.Args.Count != 2 || !TryInt(A(0), out var bsite) || bsite != ev.Site ||
            !BoundEq(ev.Address, A(1))) {
          Err("SMC011", call.Tok, "LoopBound event does not match the actual loop bound/site");
          return;
        }
        break;
      case "LoopCheck":
        if (call.Args.Count != 3) {
          Err("SMC011", call.Tok, "LoopCheck must retain its exact three fields");
          return;
        }
        bool iterOk = ev.IterationVar != null ? BoundEqVar(ev.IterationVar, A(2)) : BoundEq(ev.Iteration, A(2));
        if (!TryInt(A(0), out var csite) || csite != ev.Site ||
            Strip(A(1)) is not LiteralExpr g || g.Value is not bool gv || gv != ev.Guard || !iterOk) {
          Err("SMC011", call.Tok, "LoopCheck event does not match the actual guard/iteration/site");
          return;
        }
        break;
      case "Ops":
        if (call.Args.Count != 7) {
          Err("SMC004", call.Tok, "Ops event must have exactly seven counts");
          return;
        }
        for (int i = 0; i < 7; i++) {
          if (!TryInt(A(i), out var count) || count != ev.Ops[i]) {
            Err("SMC004", call.Args[i].Tok, "Ops count does not match the actual executable operations at family " + i);
            return;
          }
        }
        break;
      case "Branch": {
        if (call.Args.Count != 2 || !TryInt(A(0), out var brsite) || brsite != ev.Site) {
          Err("SMC012", call.Tok, "Branch event does not match the actual guard/site");
          return;
        }
        var arg = A(1);
        var pcall = DirectCall(arg);
        bool ok;
        if (pcall != null && rejectsPredicate != null && ReferenceEquals(pcall.Function, rejectsPredicate))
          ok = GuardMatchesPredicate(ev.Address, pcall);
        else
          ok = TypedEq(ev.Address, arg);
        if (!ok) {
          Err("SMC012", call.Tok, "Branch event does not match the actual guard/site");
          return;
        }
        break;
      }
      default:
        Err("SMC004", leaf.Tok, "unsupported trace event kind " + ev.Kind);
        return;
    }
    p.LeafIndex++;
  }
}
