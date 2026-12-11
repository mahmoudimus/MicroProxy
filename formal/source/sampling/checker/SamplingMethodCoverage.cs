using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Text;
using Microsoft.Dafny;
using Microsoft.Dafny.Plugins;

// Defensive resolved-AST coverage checker for the complete NativeSampling
// executable inventory (methods IsPrefix, Cbd2, Feed; no executable functions)
// and for the two NativeJdkHash provider bindings (extern Hash, Expand).  It is
// derived from ../../codec/checker/CodecMethodCoverage.cs and keeps its
// fail-closed posture: exact declaration inventory, ordered event packets,
// child traces bound to the call whose Call marker was consumed, for-loop
// bound/check pattern, no hidden ghost writes, rejection of every statement or
// expression form it does not model, and a published trace that is a call of
// the exact public trace function whose arguments mention only declared public
// formals, array lengths and the exactly approved released forms.  Additions:
// a while loop (guard events plus LoopCheck(site,guard,progress) at every guard
// evaluation), several reviewed allocations per method, calls into NativeCodec
// (1300+id) and NativeField (1500+id), Boolean and seq<bool> trace-function
// parameters, and the NativeJdkHash ProviderCall axioms.  This is a trusted
// structural observer, not a formal semantics of Dafny and not a
// noninterference, delivery or timing proof.
public sealed class SamplingMethodCoverageConfiguration : PluginConfiguration {
  public override Rewriter[] GetRewriters(ErrorReporter reporter) =>
    new Rewriter[] { new SamplingMethodCoverageRewriter(reporter) };
}

public sealed class SamplingMethodCoverageRewriter : Rewriter {
  const string SamplingModule = "NativeSampling";
  const string CodecModule = "NativeCodec";
  const string FieldModule = "NativeField";
  const string HashModule = "NativeJdkHash";
  const string TraceModule = "SourceTrace";
  const string VocabularyModule = "SourceObservationVocabulary";

  static readonly string[] MarkerNames = { "Call", "Branch", "Read", "Write", "LoopBound", "LoopCheck", "Ops", "Alloc" };

  sealed class Root {
    public string Module;       // declaring module
    public string Name;
    public int Id;              // Call target as recorded by a NativeSampling caller
    public bool IsMethod;
    public bool Untraced;       // no ghost trace output: the caller records its public trace function
    public string[] Ins;        // "name:type"
    public string[] Outs;       // methods: "name:type" or "ghost name:type"; functions: value type
    public string TraceFn;      // public trace function name (in Module)
    public string[] Public;     // public formal names the trace function may mention
    public string[] Released;   // declassification function names permitted in the trace arguments
    public Function Fn;
    public Method M;
    public Function Trace;
    public string Label => Module + "." + Name;
  }

  const string I = "NativeTypes.I", L = "NativeTypes.L";
  const string AI = "array<NativeTypes.I>", AB = "array<bv8>", FR = "NativeSampling.FeedResult";
  static readonly string[] None = new string[0];

  // The three NativeSampling methods (local ids 1..3).
  static readonly Root[] Roots = {
    new Root { Module = SamplingModule, Name = "IsPrefix", Id = 1, IsMethod = true, Ins = new[] { "a:" + AI },
      Outs = new[] { "ok:bool", "ghost trace:seq<int>" }, TraceFn = "IsPrefixTrace", Public = None,
      Released = new[] { "FirstInvalid", "FirstNegative" } },
    new Root { Module = SamplingModule, Name = "Cbd2", Id = 2, IsMethod = true, Ins = new[] { "b:" + AB },
      Outs = new[] { "f:" + AI, "ghost trace:seq<int>" }, TraceFn = "Cbd2Trace", Public = None, Released = None },
    new Root { Module = SamplingModule, Name = "Feed", Id = 3, IsMethod = true, Ins = new[] { "current:" + AI, "b:" + AB },
      Outs = new[] { "r:" + FR, "ghost trace:seq<int>" }, TraceFn = "FeedTrace", Public = None,
      Released = new[] { "FirstInvalid", "FirstNegative", "AcceptPattern" } },
  };
  // Callees in other modules, with the target id a NativeSampling caller records.
  // Their own bodies and trace functions are checked by the NativeCodec checker
  // (Extract, PublicDiv, PublicMod, Wipe) and by NativeField's proof (ReduceOnce);
  // here the signature, the trace function and its public parameters are pinned.
  static readonly Root[] Externals = {
    new Root { Module = CodecModule, Name = "Wipe", Id = 1301, IsMethod = true, Untraced = true, Ins = new[] { "a:" + AI },
      Outs = None, TraceFn = "WipeTrace", Public = new[] { "length" }, Released = None },
    new Root { Module = CodecModule, Name = "Extract", Id = 1308, IsMethod = false, Untraced = true,
      Ins = new[] { "value:" + L, "shift:" + I, "bits:" + I }, Outs = new[] { I }, TraceFn = "ExtractTrace", Public = new[] { "bits" }, Released = None },
    new Root { Module = CodecModule, Name = "PublicDiv", Id = 1310, IsMethod = false, Untraced = true,
      Ins = new[] { "value:" + I, "divisor:" + I }, Outs = new[] { I }, TraceFn = "PublicDivTrace", Public = None, Released = None },
    new Root { Module = CodecModule, Name = "PublicMod", Id = 1311, IsMethod = false, Untraced = true,
      Ins = new[] { "value:" + I, "divisor:" + I }, Outs = new[] { I }, TraceFn = "PublicModTrace", Public = None, Released = None },
    new Root { Module = FieldModule, Name = "ReduceOnce", Id = 1501, IsMethod = true, Ins = new[] { "a:" + I },
      Outs = new[] { "r:" + I, "ghost trace:seq<int>" }, TraceFn = null, Public = None, Released = None },
  };
  static readonly string[] MethodOrder = Roots.Select(r => r.Name).ToArray();

  // Array roles: input/primary coefficient array 0, byte array 1, Feed's fresh
  // 256-word buffer 2, Feed's fresh partial result 3.
  static readonly Dictionary<string, int> RoleTable = new() {
    ["IsPrefix:a"] = 0, ["Cbd2:b"] = 1, ["Cbd2:f"] = 0,
    ["Feed:current"] = 0, ["Feed:b"] = 1, ["Feed:a"] = 2, ["Feed:partial"] = 3
  };
  // Allocation targets (local or output) and element types per method, each exactly once.
  static readonly Dictionary<string, (string name, string elem)[]> AllocTable = new() {
    ["Cbd2"] = new[] { ("f", "NativeTypes.I") },
    ["Feed"] = new[] { ("a", "NativeTypes.I"), ("partial", "NativeTypes.I") }
  };
  // While loops: the progress variable recorded by LoopCheck(site,guard,progress).
  static readonly Dictionary<string, string> WhileTable = new() { ["Feed"] = "off" };

  readonly ErrorReporter reporter;
  readonly Dictionary<string, Function> markers = new();
  readonly Dictionary<string, DatatypeCtor> eventCtors = new();
  Function canonicalEncode;
  DefaultClassDecl samplingDefault;
  DatatypeDecl feedResult;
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
  List<Expression> lastArgs = new();
  readonly Dictionary<BlockStmt, List<TracePacket>> packetsByBlock = new(ReferenceEqualityComparer.Instance);
  readonly List<TracePacket> allPackets = new();
  readonly Dictionary<IVariable, List<Definition>> definitions = new(ReferenceEqualityComparer.Instance);
  readonly Dictionary<string, int> allocations = new();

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
    public FunctionCallExpr CallExpr; // PureTrace of a function call: the actual call
    public IList<Expression> CallArgs; // PureTrace: the actual arguments
    public IVariable ChildLocal;      // Child of a method call: the actual ghost trace output local
    public Root Callee;
    public bool? Outcome;
    public Expression Test;       // Cond: left operand
    public bool TailWhenTrue;     // Cond: tail events happen when Test is true (&&) rather than false (||)
    public List<Expected> Tail;
  }

  public SamplingMethodCoverageRewriter(ErrorReporter reporter) : base(reporter) {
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
      Err("SMP001", program.GetStartOfFirstFileToken(), "missing, duplicate or shadowed exact module " + name);
      return null;
    }
    return matches[0];
  }

  DefaultClassDecl ExactDefault(ModuleDefinition module) {
    if (module == null) return null;
    var defaults = module.TopLevelDecls.OfType<DefaultClassDecl>().ToList();
    if (defaults.Count != 1) {
      Err("SMP001", module.Tok, "missing exact default class in " + module.FullName);
      return null;
    }
    return defaults[0];
  }


  public override void PostResolve(Program program) {
    try {
      Check(program);
    } catch (Exception ex) {
      Err("SMP999", program.GetStartOfFirstFileToken(), "internal checker fault: " + ex.GetType().Name + ": " + ex.Message);
    }
  }

  void Check(Program program) {
    var sampling = ExactModule(program, SamplingModule);
    var codec = ExactModule(program, CodecModule);
    var field = ExactModule(program, FieldModule);
    var hash = ExactModule(program, HashModule);
    var trace = ExactModule(program, TraceModule);
    var vocabulary = ExactModule(program, VocabularyModule);
    if (sampling == null || codec == null || field == null || hash == null || trace == null || vocabulary == null) return;
    var samplingDef = ExactDefault(sampling);
    var codecDef = ExactDefault(codec);
    var fieldDef = ExactDefault(field);
    var hashDef = ExactDefault(hash);
    var traceDefault = ExactDefault(trace);
    var vocabularyDefault = ExactDefault(vocabulary);
    if (samplingDef == null || codecDef == null || fieldDef == null || hashDef == null || traceDefault == null || vocabularyDefault == null) return;
    samplingDefault = samplingDef;

    CheckVocabulary(vocabulary, vocabularyDefault);
    CheckMarkers(trace, traceDefault);
    CheckInventory(program, sampling, samplingDef);
    CheckExternals(new Dictionary<string, DefaultClassDecl> { [CodecModule] = codecDef, [FieldModule] = fieldDef });
    CheckJdkHash(program, hash, hashDef);
    if (reporter.HasErrors) return;

    foreach (var name in MethodOrder) {
      CheckMethod(byName[name]);
      if (reporter.HasErrors) return;
    }
    foreach (var r in Roots) CheckPublicEnsures(r);
    if (reporter.HasErrors) return;

    foreach (var r in Roots) Console.WriteLine("SAMPLING-METHOD-COVERAGE ROOT OK: " + r.Label);
    Console.WriteLine("SAMPLING-METHOD-COVERAGE ROOT OK: NativeJdkHash.Hash (extern provider axiom)");
    Console.WriteLine("SAMPLING-METHOD-COVERAGE ROOT OK: NativeJdkHash.Expand (extern provider axiom)");
    var released = Roots.Where(r => r.Released.Length > 0).Select(r => r.Name + "->" + string.Join("+", r.Released));
    Console.WriteLine("SAMPLING-METHOD-COVERAGE OK: exact methods [" + string.Join(",", Roots.Select(r => r.Label)) +
      "]; external callees [" + string.Join(",", Externals.Select(r => r.Label + "=" + r.Id)) +
      "]; provider axioms [NativeJdkHash.Hash,NativeJdkHash.Expand] (contract pinned); released declassification [" + string.Join(",", released) +
      "]; pinned released definitions " + PinnedReleased.Length + "; qualification=false");
  }
  void CheckVocabulary(ModuleDefinition module, DefaultClassDecl def) {
    var encoders = def.Members.OfType<Function>().Where(f => f.Name == "Encode").ToList();
    if (encoders.Count != 1 || !encoders[0].IsGhost || encoders[0].FullName != VocabularyModule + "._default.Encode" ||
        encoders[0].Ins.Count != 1 || encoders[0].Body == null || encoders[0].HasExternAttribute ||
        encoders[0].ByMethodDecl != null || encoders[0].ByMethodBody != null ||
        TypeSig(encoders[0].ResultType) != "seq<int>") {
      Err("SMP009", module.Tok, "missing exact concrete ghost canonical vocabulary Encode");
      return;
    }
    canonicalEncode = encoders[0];
    var events = module.TopLevelDecls.OfType<DatatypeDecl>()
      .Where(d => d.Name == "Event" && d.FullName == VocabularyModule + ".Event").ToList();
    if (events.Count != 1) {
      Err("SMP009", module.Tok, "missing exact canonical Event datatype");
      return;
    }
    foreach (var ctor in events[0].Ctors)
      if (!eventCtors.TryAdd(ctor.Name, ctor)) Err("SMP009", ctor.Tok, "duplicate canonical event constructor " + ctor.Name);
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
      Err("SMP009", canonicalEncode.Tok, "canonical encoder/schema signature is not the exact read-free Event -> seq<int> contract");
    foreach (var kv in schema) {
      if (!eventCtors.TryGetValue(kv.Key, out var ctor) || ctor.Formals.Count != kv.Value.Length) {
        Err("SMP009", module.Tok, "canonical constructor schema mismatch: " + kv.Key);
        continue;
      }
      for (int i = 0; i < kv.Value.Length; i++)
        if (TypeSig(ctor.Formals[i].Type) != kv.Value[i])
          Err("SMP009", ctor.Tok, "canonical constructor field type mismatch: " + kv.Key + "/" + i);
    }
    NativeCanonicalEncoderPolicy.Check(canonicalEncode, eventCtors, (tok, msg) => Err("SMP009", tok, msg));

    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>()) {
      if (ReferenceEquals(td, def)) continue;
      foreach (var member in td.Members)
        if (member.Name == "Encode" || member.Name == "Event")
          Err("SMP001", member.Tok, "reserved vocabulary name shadowed outside the exact default declaration: " + member.FullName);
    }
  }

  void CheckMarkers(ModuleDefinition module, DefaultClassDecl def) {
    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>()) {
      if (ReferenceEquals(td, def)) continue;
      foreach (var member in td.Members)
        if (MarkerNames.Contains(member.Name))
          Err("SMP001", member.Tok, "reserved marker name shadowed outside the exact default declaration: " + member.FullName);
    }
    foreach (var name in MarkerNames) {
      var matches = def.Members.OfType<Function>().Where(f => f.Name == name).ToList();
      if (matches.Count != 1 || matches[0].FullName != TraceModule + "._default." + name) {
        Err("SMP001", module.Tok, "expected exactly one exact SourceTrace." + name);
        continue;
      }
      var fn = matches[0];
      if (!fn.IsGhost || fn.HasExternAttribute || fn.ByMethodDecl != null || fn.ByMethodBody != null ||
          fn.ByMethodTok != null || fn.TypeArgs.Count != 0 ||
          fn.Body == null || fn.ReadsHeap || (fn.Reads != null && fn.Reads.Children.Any()) ||
          TypeSig(fn.ResultType) != "seq<int>") {
        Err("SMP009", fn.Tok, "SourceTrace." + name + " is not the exact ghost, read-free, concrete marker declaration");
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
      Err("SMP009", fn.Tok, "marker body is not exact canonical Encode(constructor(positional formals)): " + fn.FullName);
      return;
    }
    for (int i = 0; i < fn.Ins.Count; i++) {
      if (!TypeEq(fn.Ins[i].Type, ctor.Formals[i].Type))
        Err("SMP009", fn.Tok, "marker formal type differs from its canonical constructor: " + name + "/" + i);
      if (!ReferenceEquals(AsVar(value.Arguments[i]), fn.Ins[i]))
        Err("SMP009", value.Arguments[i].Tok, "marker helper changes or reorders positional formal " + i + ": " + fn.FullName);
    }
  }

  static string Formal(IVariable v) => v.Name + ":" + TypeSig(v.Type);


  static bool TraceParamType(Microsoft.Dafny.Type t) {
    var sig = TypeSig(t);
    return sig == "int" || sig == "NativeTypes.I" || sig == "nat" || sig == "bool" || sig == "seq<bool>";
  }

  void CheckInventory(Program program, ModuleDefinition module, DefaultClassDecl def) {
    var importNames = new Dictionary<string, string> {
      ["T"] = "NativeTypes", ["C"] = "CodecSpec", ["N"] = "NativeCodec", ["F"] = "NativeField",
      ["S"] = "SamplingSpec", ["V"] = "VerifiedSampling", ["ST"] = "SourceTrace"
    };
    var seenImports = new HashSet<string>();
    var datatypes = new List<DatatypeDecl>();
    foreach (var declaration in module.TopLevelDecls) {
      if (ReferenceEquals(declaration, def)) continue;
      if (declaration is DatatypeDecl dd && dd.Name == "FeedResult" && dd.FullName == SamplingModule + ".FeedResult") {
        datatypes.Add(dd);
        continue;
      }
      if (declaration is not AliasModuleDecl alias || !importNames.TryGetValue(alias.Name, out var targetName)) {
        Err("SMP001", declaration.Tok, "unsupported NativeSampling top-level declaration outside exact default class/FeedResult/imports: " + declaration.GetType().Name);
        continue;
      }
      var targets = program.Modules().Where(m => m.FullName == targetName).ToList();
      if (!seenImports.Add(alias.Name) || targets.Count != 1 || alias.Opened || alias.ShadowsLiteralModule ||
          alias.Exports != null && alias.Exports.Count != 0 ||
          alias.TargetQId?.Decl is not LiteralModuleDecl importedModule ||
          !ReferenceEquals(importedModule.ModuleDef, targets.FirstOrDefault()) ||
          !ReferenceEquals(alias.Signature?.ModuleDef, targets.FirstOrDefault()))
        Err("SMP001", alias.Tok, "NativeSampling import is not the exact resolved admitted module: " + alias.Name);
    }
    if (seenImports.Count != importNames.Count)
      Err("SMP001", module.Tok, "NativeSampling must retain the exact seven resolved admitted imports");
    if (datatypes.Count != 1) {
      Err("SMP001", module.Tok, "expected exactly one datatype NativeSampling.FeedResult");
      return;
    }
    feedResult = datatypes[0];
    var ctorNames = feedResult.Ctors.Select(c => c.Name).ToArray();
    bool shape = feedResult.TypeArgs.Count == 0 && ctorNames.SequenceEqual(new[] { "InvalidPrefix", "InvalidBlockLength", "Full", "NeedMore" }) &&
      feedResult.Ctors[0].Formals.Count == 0 && feedResult.Ctors[1].Formals.Count == 0;
    for (int c = 2; shape && c < 4; c++)
      shape = feedResult.Ctors[c].Formals.Count == 2 && Formal(feedResult.Ctors[c].Formals[0]) == "coeffs:" + AI &&
              Formal(feedResult.Ctors[c].Formals[1]) == "consumed:" + I;
    if (!shape) Err("SMP001", feedResult.Tok, "FeedResult is not the exact four-variant datatype");

    foreach (var member in def.Members) {
      if (member is not (Function or Method or Field))
        Err("SMP001", member.Tok, "unsupported member declaration kind in NativeSampling: " + member.GetType().Name);
      if (member is Field df && !df.IsGhost)
        Err("SMP001", df.Tok, "non-ghost field/constant in the default class is outside the exact NativeSampling inventory: " + df.FullName);
      if (MarkerNames.Contains(member.Name))
        Err("SMP001", member.Tok, "reserved name shadowed in NativeSampling: " + member.FullName);
    }
    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>())
      if (!ReferenceEquals(td, def) && td.Members.Any())
        Err("SMP001", td.Tok, "unexpected declaration with members in NativeSampling");

    var defMethods = def.Members.OfType<Method>().Where(m => !m.IsGhost && !m.IsLemmaLike).ToList();
    var wantMethods = Roots.Select(r => r.Name).ToHashSet();
    if (defMethods.Count != wantMethods.Count || defMethods.Any(m => !wantMethods.Contains(m.Name)) ||
        defMethods.Select(m => m.Name).Distinct().Count() != defMethods.Count)
      Err("SMP001", def.Tok, "non-ghost method inventory of NativeSampling differs from exactly IsPrefix, Cbd2, Feed");
    if (def.Members.OfType<Function>().Any(f => !f.IsGhost))
      Err("SMP001", def.Tok, "NativeSampling may not define executable functions");
    if (reporter.HasErrors) return;

    foreach (var m in defMethods) {
      var r = byName[m.Name];
      if (m.HasExternAttribute || m.Body == null || !m.IsStatic || m is Constructor) {
        Err("SMP002", m.Tok, "NativeSampling." + m.Name + " must be a concrete static non-extern method");
        continue;
      }
      r.M = m;
      byMethod[m] = r;
      CheckSignature(r, m.TypeArgs.Count, m.Ins, m.Outs.Select(o => (o.Name, o.Type, o.IsGhost)).ToList(), Attributes.Contains(m.Attributes, "opaque"), m.Tok);
    }
    if (reporter.HasErrors) return;

    foreach (var r in Roots) {
      var tf = ExactGhostFunction(def, r.Module, r.TraceFn);
      if (tf == null) continue;
      foreach (var p in tf.Ins)
        if (p.IsGhost || !TraceParamType(p.Type))
          Err("SMP002", p.Tok, "trace function " + r.TraceFn + " takes a parameter outside int/nat/T.I/bool/seq<bool>: " + Formal(p));
      r.Trace = tf;
      byTraceFn[tf] = r;
    }
    CheckReleasedBodies(program);
  }

  // ------------------------------------------------- released definitions

  // The released declassification functions, the functions they call and the
  // T.Ints/T.Bytes wrappers of the approved released forms are pinned to their
  // exact resolved declarations (signature, requires, reads, ensures, body) in
  // the canonical text below; the closure is checked: every function they call
  // is itself pinned.  Widening a release (a new disjunct, another coefficient)
  // changes the text and is rejected.
  static readonly (string name, string text)[] PinnedReleased = {
    ("NativeCodec._default.FirstInvalid", 
      "ghost function NativeCodec._default.FirstInvalid(f:seq<int>):int ensures ((0:int Le NativeCodec._default.FirstInvalid(f)) And (NativeCodec._default.FirstInvalid(f) Le SeqLength(f))) { NativeCodec._default.FirstInvalidFrom(f,0:int) }"),
    ("NativeCodec._default.FirstInvalidFrom", 
      "ghost function NativeCodec._default.FirstInvalidFrom(f:seq<int>,i:int):int requires (i Le SeqLength(f)) ensures ((i Le NativeCodec._default.FirstInvalidFrom(f,i)) And (NativeCodec._default.FirstInvalidFrom(f,i) Le SeqLength(f))) ensures (forall j:int :: (((i Le j) And (j Lt NativeCodec._default.FirstInvalidFrom(f,i))) Imp ((0:int Le f[j]) And (f[j] Lt 3329:int)))) ensures ((NativeCodec._default.FirstInvalidFrom(f,i) Lt SeqLength(f)) Imp BoolNot(((0:int Le f[NativeCodec._default.FirstInvalidFrom(f,i)]) And (f[NativeCodec._default.FirstInvalidFrom(f,i)] Lt 3329:int)))) { (if (i EqCommon SeqLength(f)) then i else (if ((0:int Le f[i]) And (f[i] Lt 3329:int)) then NativeCodec._default.FirstInvalidFrom(f,(i Add 1:int)) else i)) }"),
    ("NativeSampling._default.FirstNegative", 
      "ghost function NativeSampling._default.FirstNegative(f:seq<int>):bool { ((NativeCodec._default.FirstInvalid(f) Lt SeqLength(f)) And (f[NativeCodec._default.FirstInvalid(f)] Lt 0:int)) }"),
    ("NativeSampling._default.AcceptPattern", 
      "ghost function NativeSampling._default.AcceptPattern(bytes:seq<bv8>):seq<bool> ensures (SeqLength(NativeSampling._default.AcceptPattern(bytes)) EqCommon (2:int Mul (SeqLength(bytes) Div 3:int))) { seq((2:int Mul (SeqLength(bytes) Div 3:int)),(k:int requires ((0:int Le k) And (k Lt (2:int Mul (SeqLength(bytes) Div 3:int)))) => (if ((k Mod 2:int) EqCommon 0:int) then (SamplingSpec._default.First(bytes,(3:int Mul (k Div 2:int))) Lt 3329:int) else (SamplingSpec._default.Second(bytes,(3:int Mul (k Div 2:int))) Lt 3329:int)))) }"),
    ("SamplingSpec._default.First", 
      "function SamplingSpec._default.First(b:seq<bv8>,off:int):int requires ((0:int Le off) And ((off Add 3:int) Le SeqLength(b))) ensures ((0:int Le SamplingSpec._default.First(b,off)) And (SamplingSpec._default.First(b,off) Lt 4096:int)) { ((b[off] as int) Add (256:int Mul ((b[(off Add 1:int)] as int) Mod 16:int))) }"),
    ("SamplingSpec._default.Second", 
      "function SamplingSpec._default.Second(b:seq<bv8>,off:int):int requires ((0:int Le off) And ((off Add 3:int) Le SeqLength(b))) ensures ((0:int Le SamplingSpec._default.Second(b,off)) And (SamplingSpec._default.Second(b,off) Lt 4096:int)) { (((b[(off Add 1:int)] as int) Div 16:int) Add (16:int Mul (b[(off Add 2:int)] as int))) }"),
    ("NativeTypes._default.Ints", 
      "ghost function NativeTypes._default.Ints(a:array<NativeTypes.I>):seq<int> reads a ensures (SeqLength(NativeTypes._default.Ints(a)) EqCommon a.Length) { seq(a.Length,(i:int requires ((0:int Le i) And (i Lt a.Length)) reads a => (a[i] as int))) }"),
    ("NativeTypes._default.Bytes", 
      "ghost function NativeTypes._default.Bytes(a:array<bv8>):seq<bv8> reads a ensures (SeqLength(NativeTypes._default.Bytes(a)) EqCommon a.Length) { a[..] }"),
  };

  void CheckReleasedBodies(Program program) {
    var all = program.Modules().SelectMany(m => m.TopLevelDecls.OfType<DefaultClassDecl>()).SelectMany(d => d.Members.OfType<Function>()).ToList();
    var pinned = PinnedReleased.Select(x => x.name).ToHashSet();
    foreach (var (name, text) in PinnedReleased) {
      var fs = all.Where(f => f.FullName == name).ToList();
      if (fs.Count != 1) { Err("SMP015", program.GetStartOfFirstFileToken(), "released function " + name + " is missing or duplicated"); continue; }
      var fn = fs[0];
      var actual = CanonFunction(fn);
      if (actual != text)
        Err("SMP015", fn.Tok, "released function " + name + " differs from its pinned definition; actual: " + actual);
      foreach (var call in FunctionExprs(fn).SelectMany(x => x.DescendantsAndSelf).OfType<FunctionCallExpr>())
        if (call.Function == null || !pinned.Contains(call.Function.FullName))
          Err("SMP015", call.Tok, "released function " + name + " calls the unpinned function " + (call.Function?.FullName ?? "<unresolved>"));
    }
  }

  static IEnumerable<Expression> FunctionExprs(Function f) {
    foreach (var r in f.Req) yield return r.E;
    foreach (var fe in f.Reads.Expressions) yield return fe.E;
    foreach (var e in f.Ens) yield return e.E;
    if (f.Body != null) yield return f.Body;
  }

  static string CanonFunction(Function f) {
    var sb = new StringBuilder();
    sb.Append(f.IsGhost ? "ghost " : "").Append(f is Predicate ? "predicate " : "function ").Append(f.FullName);
    if (f.IsOpaque || Attributes.Contains(f.Attributes, "opaque")) sb.Append(" opaque");
    if (f.HasExternAttribute || f.ByMethodDecl != null || f.TypeArgs.Count != 0) sb.Append(" UNSUPPORTED");
    sb.Append('(').Append(string.Join(",", f.Ins.Select(x => (x.IsGhost ? "ghost " : "") + x.Name + ":" + TypeSig(x.Type)))).Append("):").Append(TypeSig(f.ResultType));
    foreach (var r in f.Req) sb.Append(" requires ").Append(Canon(r.E));
    foreach (var fe in f.Reads.Expressions) sb.Append(" reads ").Append(Canon(fe.E)).Append(fe.FieldName == null ? "" : "`" + fe.FieldName);
    foreach (var e in f.Ens) sb.Append(" ensures ").Append(Canon(e.E));
    sb.Append(" { ").Append(f.Body == null ? "<none>" : Canon(f.Body)).Append(" }");
    return sb.ToString();
  }

  // Canonical text of a resolved expression: resolved operators, full callee names,
  // explicit conversions and types of bound variables.  Every other form prints as
  // an unsupported marker, so it can never equal a pinned text by accident.
  static string Canon(Expression e) {
    if (e == null) return "_";
    e = Strip(e);
    switch (e) {
      case LiteralExpr lit:
        return lit.Value is bool bv ? (bv ? "true" : "false") : lit.Value == null ? "null" : lit.Value.ToString() + ":" + TypeSig(lit.Type);
      case IdentifierExpr id: return id.Var.Name;
      case BinaryExpr b: return "(" + Canon(b.E0) + " " + b.ResolvedOp + " " + Canon(b.E1) + ")";
      case FreshExpr fr: return "fresh(" + Canon(fr.E) + ")";
      case UnaryOpExpr u: return u.ResolvedOp + "(" + Canon(u.E) + ")";
      case ConversionExpr c: return "(" + Canon(c.E) + " as " + TypeSig(c.Type) + ")";
      case SeqSelectExpr q: return Canon(q.Seq) + "[" + (q.SelectOne ? Canon(q.E0) : (q.E0 == null ? "" : Canon(q.E0)) + ".." + (q.E1 == null ? "" : Canon(q.E1))) + "]";
      case MemberSelectExpr ms: return Canon(ms.Obj) + "." + ms.MemberName;
      case FunctionCallExpr fc: return (fc.Function?.FullName ?? "<unresolved>") + "(" + string.Join(",", fc.Args.Select(Canon)) + ")";
      case ITEExpr ite: return "(if " + Canon(ite.Test) + " then " + Canon(ite.Thn) + " else " + Canon(ite.Els) + ")";
      case SeqConstructionExpr sc: return "seq(" + Canon(sc.N) + "," + Canon(sc.Initializer) + ")";
      case LambdaExpr lam:
        return "(" + string.Join(",", lam.BoundVars.Select(x => x.Name + ":" + TypeSig(x.Type))) +
               (lam.Range == null ? "" : " requires " + Canon(lam.Range)) +
               string.Concat(lam.Reads.Expressions.Select(fe => " reads " + Canon(fe.E))) + " => " + Canon(lam.Term) + ")";
      case OldExpr old: return "old(" + Canon(old.E) + ")";
      case QuantifierExpr qe:
        return "(" + (qe is ForallExpr ? "forall " : qe is ExistsExpr ? "exists " : "<unsupported quantifier> ") +
               string.Join(",", qe.BoundVars.Select(x => x.Name + ":" + TypeSig(x.Type))) +
               (qe.Range == null ? "" : " | " + Canon(qe.Range)) + " :: " + Canon(qe.Term) + ")";
      case ThisExpr: return "this";
      default: return "<unsupported " + e.GetType().Name + ">";
    }
  }

  Function ExactGhostFunction(DefaultClassDecl def, string module, string name, string ignoredResult = null) {
    var matches = def.Members.OfType<Function>().Where(f => f.Name == name && f.IsGhost && f.FullName == module + "._default." + name).ToList();
    if (matches.Count != 1) { Err("SMP001", def.Tok, "expected exactly one exact ghost function " + module + "." + name); return null; }
    var tf = matches[0];
    bool seqInt = ignoredResult == null;
    if (tf.Body == null || tf.HasExternAttribute || tf.ByMethodDecl != null || tf.ReadsHeap || (tf.Reads != null && tf.Reads.Children.Any()) ||
        tf.TypeArgs.Count != 0 || (seqInt && TypeSig(tf.ResultType) != "seq<int>")) {
      Err("SMP002", tf.Tok, module + "." + name + " must be a concrete, read-free, non-generic ghost function" + (seqInt ? " returning seq<int>" : ""));
      return null;
    }
    return tf;
  }

  void CheckSignature(Root r, int typeArgs, IList<Formal> ins, List<(string name, Microsoft.Dafny.Type type, bool ghost)> outs, bool opaque, IOrigin tok) {
    string label = r.Label;
    if (typeArgs != 0 || opaque) Err("SMP002", tok, label + ": generic/opaque method is outside the exact declaration contract");
    if (ins.Count != r.Ins.Length || ins.Any(p => p.IsGhost)) { Err("SMP002", tok, label + ": input signature mismatch"); return; }
    for (int i = 0; i < r.Ins.Length; i++)
      if (Formal(ins[i]) != r.Ins[i])
        Err("SMP002", ins[i].Tok, label + ": input " + i + " expected " + r.Ins[i] + ", found " + Formal(ins[i]));
    if (outs.Count != r.Outs.Length) { Err("SMP002", tok, label + ": expected " + r.Outs.Length + " outputs, found " + outs.Count); return; }
    for (int i = 0; i < r.Outs.Length; i++) {
      var want = r.Outs[i];
      bool ghost = want.StartsWith("ghost ");
      if (ghost) want = want.Substring(6);
      var got = outs[i].name + ":" + TypeSig(outs[i].type);
      if (got != want || outs[i].ghost != ghost)
        Err("SMP002", tok, label + ": output " + i + " expected " + (ghost ? "ghost " : "") + want + ", found " + (outs[i].ghost ? "ghost " : "") + got);
    }
  }

  // Cross-module callees: exact signature, and for untraced ones a trace function
  // whose every parameter is a declared public formal of the callee (Wipe: the
  // length of its array).
  void CheckExternals(Dictionary<string, DefaultClassDecl> defs) {
    foreach (var r in Externals) {
      var def = defs[r.Module];
      if (r.IsMethod) {
        var ms = def.Members.OfType<Method>().Where(m => m.Name == r.Name && !m.IsGhost && m.FullName == r.Module + "._default." + r.Name).ToList();
        if (ms.Count != 1 || ms[0].HasExternAttribute || ms[0].Body == null || !ms[0].IsStatic) {
          Err("SMP001", def.Tok, "expected exactly one concrete static method " + r.Label); continue;
        }
        r.M = ms[0];
        byMethod[r.M] = r;
        CheckSignature(r, r.M.TypeArgs.Count, r.M.Ins, r.M.Outs.Select(o => (o.Name, o.Type, o.IsGhost)).ToList(), Attributes.Contains(r.M.Attributes, "opaque"), r.M.Tok);
      } else {
        var fs = def.Members.OfType<Function>().Where(f => f.Name == r.Name && !f.IsGhost && f.FullName == r.Module + "._default." + r.Name).ToList();
        if (fs.Count != 1 || fs[0].HasExternAttribute || fs[0].Body == null || fs[0].TypeArgs.Count != 0 ||
            fs[0].Ins.Count != r.Ins.Length || TypeSig(fs[0].ResultType) != r.Outs[0]) {
          Err("SMP001", def.Tok, "expected exactly one concrete executable function " + r.Label + " with its reviewed signature"); continue;
        }
        for (int i = 0; i < r.Ins.Length; i++)
          if (fs[0].Ins[i].IsGhost || Formal(fs[0].Ins[i]) != r.Ins[i]) Err("SMP002", fs[0].Ins[i].Tok, r.Label + ": input " + i + " expected " + r.Ins[i]);
        r.Fn = fs[0];
        byFunction[r.Fn] = r;
      }
      if (r.TraceFn == null) continue;
      var tf = ExactGhostFunction(def, r.Module, r.TraceFn);
      if (tf == null) continue;
      var formals = r.IsMethod ? r.M.Ins : r.Fn.Ins;
      foreach (var p in tf.Ins) {
        bool wipeLength = r.Name == "Wipe" && p.Name == "length";
        if (!r.Public.Contains(p.Name) || (!wipeLength && !formals.Any(f => f.Name == p.Name)))
          Err("SMP015", p.Tok, r.Label + ": trace function " + r.TraceFn + " takes the non-public parameter " + p.Name);
        else if (p.IsGhost || !TraceParamType(p.Type))
          Err("SMP002", p.Tok, "trace function " + r.TraceFn + " takes a non-scalar parameter " + Formal(p));
      }
      r.Trace = tf;
    }
  }

  // NativeJdkHash: exactly the two extern {:axiom} provider methods, each
  // publishing `trace == XTrace(input.Length)`, XTrace(length) being exactly
  // Encode(ProviderCall(1,1700,op,digest,0,length,digest)).
  void CheckJdkHash(Program program, ModuleDefinition module, DefaultClassDecl def) {
    var spec = new[] { ("Hash", "HashTrace", 1, 32), ("Expand", "ExpandTrace", 2, 64) };
    foreach (var member in def.Members) {
      if (member is Method mm && !mm.IsGhost && !spec.Any(x => x.Item1 == mm.Name))
        Err("SMP001", mm.Tok, "unexpected executable method in NativeJdkHash: " + mm.Name);
      if (member is Function ff && !ff.IsGhost)
        Err("SMP001", ff.Tok, "NativeJdkHash may not define executable functions");
      if (member is Field fd && !fd.IsGhost)
        Err("SMP001", fd.Tok, "NativeJdkHash may not define executable fields");
    }
    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>())
      if (!ReferenceEquals(td, def) && td.Members.Any())
        Err("SMP001", td.Tok, "unexpected declaration with members in NativeJdkHash");
    foreach (var (name, traceName, op, digest) in spec) {
      var ms = def.Members.OfType<Method>().Where(m => m.Name == name && !m.IsGhost).ToList();
      if (ms.Count != 1) { Err("SMP001", def.Tok, "expected exactly one method NativeJdkHash." + name); continue; }
      var m = ms[0];
      if (!m.HasExternAttribute || m.Body != null || !Attributes.Contains(m.Attributes, "axiom") || !m.IsStatic) {
        Err("SMP016", m.Tok, "NativeJdkHash." + name + " must be a bodiless static extern {:axiom} provider binding"); continue;
      }
      if (m.Ins.Count != 1 || m.Ins[0].IsGhost || Formal(m.Ins[0]) != "input:" + AB || m.Outs.Count != 2 ||
          m.Outs[0].IsGhost || Formal(m.Outs[0]) != "output:" + AB || !m.Outs[1].IsGhost || Formal(m.Outs[1]) != "trace:seq<int>") {
        Err("SMP016", m.Tok, "NativeJdkHash." + name + " must be (input: array<bv8>) returns (output: array<bv8>, ghost trace: seq<int>)"); continue;
      }
      var tf = ExactGhostFunction(def, HashModule, traceName);
      if (tf == null) continue;
      bool Lit(Expression e, int v) => TryInt(e, out var x) && x == v;
      var body = Unwrap(tf.Body);
      if (tf.Ins.Count != 1 || TypeSig(tf.Ins[0].Type) != "int" || body is not FunctionCallExpr enc || !ReferenceEquals(enc.Function, canonicalEncode) ||
          enc.Args.Count != 1 || Unwrap(enc.Args[0]) is not DatatypeValue pc || !eventCtors.TryGetValue("ProviderCall", out var ctor) ||
          !ReferenceEquals(pc.Ctor, ctor) || pc.Arguments.Count != 7 || !Lit(pc.Arguments[0], 1) || !Lit(pc.Arguments[1], 1700) ||
          !Lit(pc.Arguments[2], op) || !Lit(pc.Arguments[3], digest) || !Lit(pc.Arguments[4], 0) ||
          !ReferenceEquals(AsVar(pc.Arguments[5]), tf.Ins[0]) || !Lit(pc.Arguments[6], digest)) {
        Err("SMP016", tf.Tok, "NativeJdkHash." + traceName + " must be exactly Encode(ProviderCall(1,1700," + op + "," + digest + ",0,length," + digest + "))");
        continue;
      }
      // An {:axiom} ensures clause is assumed at every call: the complete contract is
      // pinned (no requires/modifies/reads, exactly these ensures clauses in order),
      // so no clause can state a fact about the secret input through the trace.
      var want = new[] {
        "(fresh(output) And (output.Length EqCommon " + digest + ":int))",
        "(output[..] SeqEq JdkHash._default." + (name == "Hash" ? "H" : "G") + "(input[..]))",
        "(input[..] SeqEq old(input[..]))",
        "(trace SeqEq NativeJdkHash._default." + traceName + "(input.Length))",
      };
      var ens = m.Ens.Select(e => Canon(e.E)).ToList();
      if (m.Req.Count != 0 || m.Mod.Expressions.Count != 0 || m.Reads.Expressions.Count != 0)
        Err("SMP016", m.Tok, "NativeJdkHash." + name + ": the provider binding may not have requires, modifies or reads clauses");
      if (ens.Count != want.Length) {
        Err("SMP016", m.Tok, "NativeJdkHash." + name + ": expected exactly " + want.Length + " pinned ensures clauses (one trace axiom trace == " + traceName + "(input.Length)), found " + ens.Count);
        continue;
      }
      for (int i = 0; i < want.Length; i++)
        if (ens[i] != want[i])
          Err("SMP016", m.Ens[i].E.Tok, "NativeJdkHash." + name + ": ensures clause " + i + " is not the pinned " +
              (i == want.Length - 1 ? "trace axiom" : "provider contract clause") + " " + want[i] + "; actual: " + ens[i]);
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

  // ------------------------------------------------- public-only ensures

  // The published trace of every root must be `trace == Trace(args)`, where the
  // arguments mention only the root's public formals, array lengths of its
  // formals, and the exactly approved released declassification calls.
  void CheckPublicEnsures(Root r) {
    var formals = r.M.Ins;
    int found = 0;
    foreach (var raw in r.M.Ens.Select(e => e.E)) {
      bool mentionsTrace = raw.DescendantsAndSelf.Any(x => AsVar(x) is IVariable tv && ReferenceEquals(tv, traceVarOf(r)));
      var e = Strip(raw);
      bool isTraceEq = e is BinaryExpr eq0 && (eq0.ResolvedOp == BinaryExpr.ResolvedOpcode.SeqEq || eq0.ResolvedOp == BinaryExpr.ResolvedOpcode.EqCommon) &&
        ReferenceEquals(AsVar(eq0.E0), traceVarOf(r));
      if (!isTraceEq) {
        if (mentionsTrace) Err("SMP015", raw.Tok, r.Name + ": the trace may appear only in its single publishing ensures clause");
        continue;
      }
      var eq = (BinaryExpr)e;
      found++;
      var rhs = Strip(eq.E1);
      if (rhs is not FunctionCallExpr call || !ReferenceEquals(call.Function, r.Trace)) {
        Err("SMP015", raw.Tok, r.Name + ": the published trace is not a call of the exact public trace function " + r.TraceFn);
        continue;
      }
      foreach (var arg in call.Args) CheckPublicArg(r, arg, formals);
    }
    if (found != 1) Err("SMP015", r.M.Tok, r.Name + ": expected exactly one ensures clause publishing the trace as " + r.TraceFn + "(public arguments)");
  }

  static IVariable traceVarOf(Root r) => r.M.Outs.FirstOrDefault(o => o.IsGhost && o.Name == "trace");

  static bool CallOf(Expression e, string fullName, int arity, out FunctionCallExpr call) {
    call = Strip(e) as FunctionCallExpr;
    return call != null && call.Function != null && call.Function.FullName == fullName && call.Args.Count == arity;
  }

  // The only admitted declassification forms, compared structurally after resolution:
  //   IsPrefix: N.FirstInvalid(T.Ints(a)), FirstNegative(T.Ints(a))
  //   Feed:     N.FirstInvalid(T.Ints(current)), FirstNegative(T.Ints(current)), AcceptPattern(T.Bytes(b))
  bool ApprovedReleased(Root r, FunctionCallExpr fc, IList<Formal> formals) {
    Formal Named(Expression e) => AsVar(e) is Formal f && formals.Contains(f) ? f : null;
    if (fc.Function == null || !r.Released.Contains(fc.Function.Name) || fc.Args.Count != 1) return false;
    var name = fc.Function.Name;
    var owner = name == "FirstInvalid" ? CodecModule : SamplingModule;
    if (fc.Function.FullName != owner + "._default." + name) return false;
    string wanted = name == "AcceptPattern" ? "b" : r.Name == "IsPrefix" ? "a" : "current";
    string wrapper = name == "AcceptPattern" ? "NativeTypes._default.Bytes" : "NativeTypes._default.Ints";
    return CallOf(fc.Args[0], wrapper, 1, out var inner) && Named(inner.Args[0]) is Formal fa && fa.Name == wanted;
  }

  void CheckPublicArg(Root r, Expression e, IList<Formal> formals) {
    e = Strip(e);
    if (e is FunctionCallExpr fc && fc.Function != null && r.Released.Contains(fc.Function.Name)) {
      if (!ApprovedReleased(r, fc, formals))
        Err("SMP015", e.Tok, r.Name + ": released call is not in its exact approved form");
      return;
    }
    if (e is MemberSelectExpr ms && ms.MemberName == "Length" && AsVar(ms.Obj) is Formal lf && formals.Contains(lf)) return;
    if (e is IdentifierExpr || e is AutoGhostIdentifierExpr) {
      var v = AsVar(e);
      if (!(v is Formal f && formals.Contains(f) && r.Public.Contains(f.Name)))
        Err("SMP015", e.Tok, r.Name + ": the published trace mentions the non-public variable " + v.Name);
      return;
    }
    if (e is FunctionCallExpr other && other.Function != null && other.Function.FullName.StartsWith("NativeTypes._default.")) {
      Err("SMP015", e.Tok, r.Name + ": the published trace reads array contents outside an approved released form");
      return;
    }
    foreach (var sub in e.SubExpressions) CheckPublicArg(r, sub, formals);
  }

  int Site(object node) => nextSite++;

  // ----------------------------------------------------------- method roots

  void CheckMethod(Root r) {
    current = r; nextSite = 1; loopDepth = 0; traceVar = null; allocations.Clear();
    var m = r.M;
    if (m.Body is not BlockStmt) { Err("SMP002", m.Tok, r.Label + ": method body is not a block"); return; }
    var traces = m.Outs.Where(o => o.IsGhost && o.Name == "trace" && TypeSig(o.Type) == "seq<int>").ToList();
    if (traces.Count != 1) { Err("SMP002", m.Tok, r.Label + ": expected exactly one ghost seq<int> output named trace"); return; }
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
    if (left != null) { Err("SMP004", left.Stmt.Tok, r.Label + ": extra unobserved trace packet"); return; }
    foreach (var kv in packetsByBlock) {
      if (kv.Key == m.Body) continue;
      if (kv.Value.Any(p => !p.Consumed))
        Err("SMP004", kv.Value.First(p => !p.Consumed).Stmt.Tok, r.Label + ": extra unobserved trace packet in nested block");
    }
    if (reporter.HasErrors) return;
    var want = AllocTable.TryGetValue(r.Name, out var list) ? list : new (string, string)[0];
    foreach (var (name, _) in want)
      if (!allocations.TryGetValue(name, out var n) || n != 1)
        Err("SMP010", m.Tok, r.Label + ": expected exactly one allocation of " + name);
    if (allocations.Values.Sum() != want.Length)
      Err("SMP010", m.Tok, r.Label + ": expected exactly " + want.Length + " array allocation(s), found " + allocations.Values.Sum());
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
          Err("SMP003", s.Tok, "trace packet must have exactly one expression RHS");
          continue;
        }
        rhsExpr = er.Expr;
      } else {
        var sa = (SingleAssignStmt)s;
        if (sa.Rhs is not ExprRhs er) {
          Err("SMP003", s.Tok, "trace packet must have exactly one expression RHS");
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
      Err("SMP003", current.M.Tok, current.Label + ": no trace assignment");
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
      if (!p.Stmt.IsGhost) Err("SMP003", p.Stmt.Tok, "trace packet must be a ghost assignment");
      if (p.Initial) {
        initialPacketPos = Pos(p.Stmt.Tok);
        if (p.Block != current.M.Body)
          Err("SMP003", p.Stmt.Tok, "initial trace packet must be a direct top-level method statement");
        if (p.Leaves.Count == 0) {
          Expression resetExpr = null;
          var ra = p.Stmt as AssignStatement ?? (p.Stmt as VarDeclStmt)?.Assign as AssignStatement;
          if (ra != null && ra.Rhss.Count == 1 && ra.Rhss[0] is ExprRhs aer) resetExpr = aer.Expr;
          if (p.Stmt is SingleAssignStmt saReset && saReset.Rhs is ExprRhs ser) resetExpr = ser.Expr;
          if (!IsEmptySeq(resetExpr)) Err("SMP003", p.Stmt.Tok, "initial trace reset must be the actual empty sequence");
        } else {
          foreach (var leaf in p.Leaves)
            if (Mentions(leaf.E, traceVar)) Err("SMP003", leaf.E.Tok, "initial event packet may not read the trace");
        }
      } else {
        if (p.Leaves.Count == 0 || !ReferenceEquals(AsVar(p.Leaves[0].E), traceVar)) {
          Err("SMP003", p.Stmt.Tok, "later trace update must append to the same trace as its first leaf");
          continue;
        }
        for (int j = 1; j < p.Leaves.Count; j++)
          if (Mentions(p.Leaves[j].E, traceVar))
            Err("SMP003", p.Leaves[j].E.Tok, "trace may appear only once, as the first leaf");
        if (p.Leaves.Count == 1)
          Err("SMP003", p.Stmt.Tok, "later trace packet must contain observations, not an empty reset");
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
        Err("SMP003", cs.Tok, "call output cannot clobber the trace");
      if (s is AssignStatement a && a.Lhss.Count > 1 && a.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
        Err("SMP003", a.Tok, "trace may not be assigned in a parallel statement");
      if (s is AssignSuchThatStmt ast && ast.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
        Err("SMP003", ast.Tok, "trace may not be assigned by a such-that statement");
      if (s is IfStmt || s is WhileStmt || s is ForLoopStmt || s is ForallStmt ||
          s is AlternativeLoopStmt || s is MatchStmt || s is NestedMatchStmt) {
        if (s.IsGhost) {
          foreach (var hidden in s.DescendantsAndSelf.OfType<AssignStatement>())
            if (hidden.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
              Err("SMP003", hidden.Tok, "hidden ghost-branch trace assignment is not supported");
          foreach (var x in s.DescendantsAndSelf.OfType<SingleAssignStmt>())
            if (ReferenceEquals(AsVar(x.Lhs), traceVar))
              Err("SMP003", x.Tok, "hidden ghost-branch trace assignment is not supported");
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
    bool compound = body[s] is IfStmt || body[s] is ForLoopStmt || body[s] is WhileStmt;
    var mentions = ev.Kind == "Call" || ev.Kind == "Child" || ev.Kind == "PureTrace" || ev.Kind == "Ops"
      ? new HashSet<object>(ReferenceEqualityComparer.Instance) : MentionKeys(lastArgs);
    if (p.Index < s) {
      for (int i = p.Index + 1; i < s; i++) {
        var x = body[i];
        if (x.IsGhost) continue;
        if (HasReturn(x)) { Err("SMP013", x.Tok, "early return between a trace packet and the operation it records"); return; }
        if (WritesOf(x).Overlaps(mentions)) { Err("SMP013", x.Tok, "executable statement rewrites an operand of a marker recorded before the operation"); return; }
      }
    } else {
      if (compound) { Err("SMP013", p.Stmt.Tok, "observations of a compound statement must precede it"); return; }
      for (int i = s; i < p.Index; i++) {
        var x = body[i];
        if (x.IsGhost) continue;
        if (HasReturn(x)) { Err("SMP013", x.Tok, "early return between an operation and the trace packet that records it"); return; }
        if (WritesOf(x).Overlaps(mentions)) { Err("SMP013", x.Tok, "executable statement rewrites an operand of a marker recorded after the operation"); return; }
      }
    }
  }

  TracePacket ConsumeLeaf(BlockState st, int s, Expected ev, string what) {
    var p = NextPacket(st);
    if (p == null) {
      Err(ev.Kind == "Child" || ev.Kind == "PureTrace" ? "SMP005" : "SMP004", st.Block.Body[s].Tok, "missing " + ev.Kind + " observation in " + what);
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
    if (last != null && !last.Consumed) { Err("SMP004", last.Stmt.Tok, what + " packet has extra observations"); return; }
    var next = NextPacket(st);
    if (next != null && next.Index < s)
      Err("SMP004", next.Stmt.Tok, what + ": trailing observations are recorded before the statement but belong after it");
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
      if (cs.Method == null) { Err("SMP008", cs.Tok, "unresolved ghost call target"); continue; }
      if (byMethod.ContainsKey(cs.Method))
        Err("SMP003", cs.Tok, "ghost statement cannot invoke the executable method " + cs.Method.FullName);
      else if (!cs.Method.IsGhost && !cs.Method.IsLemmaLike)
        Err("SMP004", cs.Tok, "unobserved executable call in a ghost statement: " + cs.Method.FullName);
    }
  }

  void ProcessExecutable(Statement s, BlockState state, int index) {
    if (s is ForLoopStmt fl) { ProcessLoop(fl, state, index); return; }
    if (s is WhileStmt ws) { ProcessWhile(ws, state, index); return; }
    if (s is IfStmt iff) { ProcessIf(iff, state, index); return; }
    if (s is ReturnStmt rs) { ProcessReturn(rs, state, index); return; }
    if (s is VarDeclStmt vd) {
      if (vd.Assign == null) return;
      if (vd.Assign is not AssignStatement asg) { Err("SMP008", vd.Tok, "unsupported variable declaration assignment form"); return; }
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
      if (NextPacket(child) != null) Err("SMP004", NextPacket(child).Stmt.Tok, "extra unobserved trace packet in nested block");
      return;
    }
    Err("SMP008", s.Tok, "unsupported executable statement " + s.GetType().Name);
  }

  // `return;` is the only admitted exit.  It must end its block and follow the
  // initial packet; it may sit inside a loop (IsCanonical's declassified exit).
  void ProcessReturn(ReturnStmt rs, BlockState state, int index) {
    if ((rs.Rhss != null && rs.Rhss.Count != 0) || rs.HiddenUpdate != null) {
      Err("SMP013", rs.Tok, "only a bare `return;` is admitted");
      return;
    }
    if (index != state.Block.Body.Count - 1) {
      Err("SMP013", rs.Tok, "return must be the last statement of its block");
      return;
    }
    if (initialPacketPos < 0 || Pos(rs.Tok) < initialPacketPos)
      Err("SMP013", rs.Tok, "return precedes the initial trace packet");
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
      if (calls.Count != 1) { Err("SMP005", top.Tok, "exactly one effectful call per executable statement is supported"); return; }
      ProcessEffectCall(top, calls[0], state, index);
      return;
    }
    if (lhss.Count != 1 || rhss.Count != 1) { Err("SMP004", top.Tok, "ordinary assignment must have exactly one LHS and one RHS"); return; }
    if (rhss[0] is TypeRhs tr) {
      if (tr.ArrayDimensions == null) { Err("SMP008", tr.Tok, "object construction is not admitted in NativeSampling"); return; }
      ProcessAlloc(top, lhss[0], tr, state, index);
      return;
    }
    if (rhss[0] is not ExprRhs er) { Err("SMP008", top.Tok, "unsupported assignment RHS " + rhss[0].GetType().Name); return; }
    if (lhss.Any(l => ReferenceEquals(AsVar(l), traceVar))) { Err("SMP003", top.Tok, "trace assignment is not a well-formed packet"); return; }
    var events = new List<Expected>();
    var lhs = Strip(lhss[0]);
    if (lhs is IdentifierExpr || lhs is AutoGhostIdentifierExpr) {
      var v = AsVar(lhs);
      if (v == null || v.IsGhost) { Err("SMP004", lhs.Tok, "scalar assignment target must be a non-ghost local/formal/output"); return; }
      if (v.Type.NormalizeExpand() is UserDefinedType ut && ut.IsArrayType) {
        Err("SMP010", lhs.Tok, "array alias assignment is unsupported; only fresh allocation or call results are registered");
        return;
      }
      EvalExpr(er.Expr, events);
      if (reporter.HasErrors) return;
    } else if (lhs is SeqSelectExpr sel && sel.SelectOne && sel.E1 == null) {
      var role = RoleOf(sel.Seq);
      if (role < 0) { Err("SMP010", sel.Seq.Tok, "array write target has no registered role identity"); return; }
      if (!IsSimpleIndex(sel.E0)) { Err("SMP004", sel.E0.Tok, "array write index must be a literal or simple non-ghost variable"); return; }
      EvalExpr(er.Expr, events);
      if (reporter.HasErrors) return;
      events = Coalesce(events);
      events.Add(new Expected { Kind = "Write", Site = Site(sel), Role = role, Address = sel.E0 });
      ConsumeAll(state, index, events, "ordinary assignment");
      return;
    } else { Err("SMP008", lhs.Tok, "unsupported assignment LHS " + lhs.GetType().Name); return; }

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
    }
    return key != null && RoleTable.TryGetValue(key, out var role) ? role : -1;
  }

  bool OwnsVariable(IVariable v) {
    if (current.IsMethod)
      return current.M.Ins.Any(x => ReferenceEquals(x, v)) || current.M.Outs.Any(x => ReferenceEquals(x, v)) || v is LocalVariable;
    return current.Fn.Ins.Any(x => ReferenceEquals(x, v));
  }

  void ProcessAlloc(Statement top, Expression lhsExpr, TypeRhs tr, BlockState state, int index) {
    if (tr.ArrayDimensions == null || tr.ArrayDimensions.Count != 1) { Err("SMP010", tr.Tok, "allocation must have exactly one array dimension"); return; }
    if (tr.InitCall != null || tr.InitDisplay != null || tr.ElementInit != null || tr.Bindings != null || tr.Path != null) {
      Err("SMP010", tr.Tok, "allocation may not carry initializers, init calls or nondefault bindings/path");
      return;
    }
    var dim = tr.ArrayDimensions[0];
    var lhs = Strip(lhsExpr);
    var v = AsVar(lhs);
    string elem = TypeSig(tr.EType);
    if (v == null || v.IsGhost || !AllocTable.TryGetValue(current.Name, out var wants) || !wants.Any(w => w.name == v.Name && w.elem == elem) ||
        !(v is LocalVariable || current.M.Outs.Any(x => ReferenceEquals(x, v)))) {
      Err("SMP010", lhsExpr.Tok, current.Name + ": allocation target/element type is not admitted");
      return;
    }
    if (loopDepth != 0) { Err("SMP010", lhsExpr.Tok, current.Name + ": allocation inside a loop is not admitted"); return; }
    allocations[v.Name] = allocations.TryGetValue(v.Name, out var seen) ? seen + 1 : 1;
    var events = new List<Expected>();
    EvalExpr(dim, events);
    if (reporter.HasErrors) return;
    events = Coalesce(events);
    events.Add(new Expected { Kind = "Alloc", Site = Site(tr), Address = dim });
    ConsumeAll(state, index, events, "allocation");
  }

  // ------------------------------------------------------------- calls

  void ProcessEffectCall(Statement top, CallStmt cs, BlockState state, int index) {
    if (cs.Method == null) { Err("SMP005", cs.Tok, "effectful call has no resolved method target"); return; }
    var m = cs.Method;
    if (!byMethod.TryGetValue(m, out var callee)) { Err("SMP005", cs.Tok, "unregistered effectful callee " + m.FullName); return; }
    if (cs.Receiver != null && cs.Receiver is not StaticReceiverExpr && Strip(cs.Receiver) is not ThisExpr) {
      Err("SMP005", cs.Tok, "calls must be static");
      return;
    }
    if (callee.Untraced) {
      if (cs.Lhs.Count != 0 || m.Outs.Count != 0) { Err("SMP005", cs.Tok, "untraced method " + callee.Name + " has no outputs"); return; }
      var uargs = new List<Expected>();
      foreach (var arg in cs.Args) EvalExpr(arg, uargs);
      if (reporter.HasErrors) return;
      var uev = Coalesce(uargs);
      uev.Add(new Expected { Kind = "Call", Site = Site(cs), Target = callee.Id, Arity = cs.Args.Count });
      uev.Add(new Expected { Kind = "PureTrace", CallArgs = cs.Args, Callee = callee });
      ConsumeAll(state, index, uev, "untraced effectful call");
      return;
    }
    if (cs.Lhs.Count != m.Outs.Count) { Err("SMP005", cs.Tok, "call output count does not match the exact callee signature"); return; }
    IVariable child = null;
    var writes = new List<(Expression sel, int role)>();
    for (int i = 0; i < cs.Lhs.Count; i++) {
      var formal = m.Outs[i];
      var l = Strip(cs.Lhs[i]);
      if (!formal.IsGhost && l is SeqSelectExpr sel && sel.E1 == null) {
        var role = RoleOf(sel.Seq);
        if (role < 0) { Err("SMP010", sel.Seq.Tok, "call output array element target has no registered role identity"); return; }
        if (!IsSimpleIndex(sel.E0)) { Err("SMP004", sel.E0.Tok, "array write index must be a literal or simple non-ghost variable"); return; }
        if (!TypeEq(sel.Type, formal.Type)) { Err("SMP005", l.Tok, "call output type does not match the exact callee output " + i); return; }
        writes.Add((sel, role));
        continue;
      }
      var v = AsVar(l);
      if (v == null) { Err("SMP005", cs.Lhs[i].Tok, "call output binding is not a resolved variable"); return; }
      if (v.IsGhost != formal.IsGhost) { Err("SMP005", cs.Lhs[i].Tok, "call output ghostness does not match the exact callee output " + i); return; }
      if (!TypeEq(v.Type, formal.Type)) { Err("SMP005", cs.Lhs[i].Tok, "call output type does not match the exact callee output " + i); return; }
      if (ReferenceEquals(v, traceVar)) { Err("SMP003", cs.Lhs[i].Tok, "call output cannot clobber the trace"); return; }
      if (formal.IsGhost) {
        if (child != null) { Err("SMP005", cs.Tok, "exactly one ghost trace output is supported"); return; }
        child = v;
      }
    }
    if (child == null) { Err("SMP005", cs.Tok, "effectful call has no ghost child trace output"); return; }
    if (!definitions.TryGetValue(child, out var childDefs) || childDefs.Count != 1 || !IsWithin(childDefs[0].Stmt, top)) {
      Err("SMP005", cs.Tok, "effectful child trace local must have exactly one defining output in this call");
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
    if (!fl.GoingUp) { Err("SMP011", fl.Tok, "only finite ascending for loops are supported"); return; }
    if (fl.LoopIndex == null || fl.LoopIndex.IsGhost || TypeSig(fl.LoopIndex.Type) != "NativeTypes.I") {
      Err("SMP011", fl.Tok, "loop iterator must be a non-ghost NativeTypes.I bound variable");
      return;
    }
    var start = fl.Start;
    var end = fl.End;
    if (end == null || fl.Body == null) { Err("SMP011", fl.Tok, "unbounded/bodyless for loop is unsupported"); return; }
    var endVariables = new HashSet<IVariable>(ReferenceEqualityComparer.Instance);
    foreach (var expression in end.DescendantsAndSelf.OfType<Expression>()) {
      var variable = AsVar(expression);
      if (variable != null) endVariables.Add(variable);
    }
    foreach (var variable in endVariables)
      if (definitions.TryGetValue(variable, out var defs) && defs.Any(d => IsWithin(d.Stmt, fl.Body))) {
        Err("SMP011", fl.Tok, "loop end expression variable is assigned inside the loop body");
        return;
      }
    // Dafny evaluates start and end once, before entry; their operations are one packet.
    var boundOps = new List<Expected>();
    EvalExpr(start, boundOps);
    EvalExpr(end, boundOps);
    if (reporter.HasErrors) return;
    if (boundOps.Any(e => e.Kind != "Ops")) { Err("SMP011", fl.Tok, "loop bound expressions with calls or reads are unsupported"); return; }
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
    if (NextPacket(body) != null) { Err("SMP011", NextPacket(body).Stmt.Tok, "extra unobserved trace packet in loop body"); return; }

    var exit = NextPacket(state);
    if (exit == null || exit.Index <= index) { Err("SMP011", fl.Tok, "missing LoopCheck(false,end) after loop"); return; }
    for (int k = index + 1; k < exit.Index; k++)
      if (!state.Block.Body[k].IsGhost) { Err("SMP011", state.Block.Body[k].Tok, "executable statement between a loop and its LoopCheck(false,end) packet"); return; }
    var exitEvent = new Expected { Kind = "LoopCheck", Site = checkSite, Guard = false, Iteration = end };
    ConsumeOne(exit, exitEvent, "loop false exit");
    if (reporter.HasErrors) return;
    if (!exit.Consumed) Err("SMP011", exit.Stmt.Tok, "loop false-exit packet has extra observations");
  }

  void ConsumeLoopCheck(BlockState body, int checkSite, IVariable loopVar, bool guard) {
    var p = NextPacket(body);
    if (p == null) { Err("SMP011", body.Block.Tok, "missing LoopCheck(true,iterator) at loop body entry"); return; }
    for (int i = 0; i < p.Index; i++)
      if (!body.Block.Body[i].IsGhost) {
        Err("SMP011", body.Block.Body[i].Tok, "LoopCheck must precede every executable loop-body statement");
        return;
      }
    var leaf = p.Leaves[p.LeafIndex];
    if (!IsMarker(leaf.E, "LoopCheck")) { Err("SMP011", leaf.E.Tok, "loop body must begin with LoopCheck(true,iterator)"); return; }
    ConsumeOne(p, new Expected { Kind = "LoopCheck", Site = checkSite, Guard = guard, IterationVar = loopVar }, "loop entry check");
  }


  // A while loop evaluates its guard before every iteration and once more at
  // exit.  Each evaluation records the guard's own events (Branch of a
  // short-circuit left operand, reads, operations) followed by
  // LoopCheck(site, outcome, progress), `progress` being the method's reviewed
  // progress variable.  The entry packet opens the body before any executable
  // statement; the exit packet immediately follows the loop.  The guard sites
  // are numbered once.  The body may not return.
  void ProcessWhile(WhileStmt ws, BlockState state, int index) {
    if (ws.Guard == null || ws.Body == null) { Err("SMP011", ws.Tok, "nondeterministic or bodyless while loop is unsupported"); return; }
    if (!WhileTable.TryGetValue(current.Name, out var progressName)) { Err("SMP011", ws.Tok, current.Label + ": no while loop is admitted here"); return; }
    if (HasReturn(ws.Body)) { Err("SMP013", ws.Tok, "return inside a while loop is unsupported"); return; }
    var progress = definitions.Keys.Where(v => v.Name == progressName && v is LocalVariable && !v.IsGhost && TypeSig(v.Type) == "NativeTypes.I").ToList();
    if (progress.Count != 1 || !Mentions(ws.Guard, progress[0]) ||
        !definitions[progress[0]].Any(d => IsWithin(d.Stmt, ws.Body)) ||
        !definitions[progress[0]].Any(d => !IsWithin(d.Stmt, ws.Body))) {
      Err("SMP011", ws.Tok, "while progress variable " + progressName + " must be a unique non-ghost T.I local, initialized before the loop, read by its guard and updated in its body");
      return;
    }
    RequireClosedBefore(state, index, null, "while");
    if (reporter.HasErrors) return;
    var guardEvents = new List<Expected>();
    EvalGuard(ws.Guard, guardEvents);
    if (reporter.HasErrors) return;
    guardEvents = Coalesce(guardEvents);
    int checkSite = Site(ws);

    var body = new BlockState { Block = ws.Body, Packets = PacketsForBlock(ws.Body) };
    var entry = NextPacket(body);
    if (entry == null) { Err("SMP011", ws.Body.Tok, "missing guard observations at while-body entry"); return; }
    for (int i = 0; i < entry.Index; i++)
      if (!body.Block.Body[i].IsGhost) { Err("SMP011", body.Block.Body[i].Tok, "while guard observations must precede every executable body statement"); return; }
    foreach (var ev in guardEvents) {
      ConsumeOne(entry, ev, "while guard (entry)");
      if (reporter.HasErrors) return;
    }
    ConsumeOne(entry, new Expected { Kind = "LoopCheck", Site = checkSite, Guard = true, IterationVar = progress[0] }, "while entry check");
    if (reporter.HasErrors) return;
    loopDepth++;
    ProcessBlock(body);
    loopDepth--;
    if (reporter.HasErrors) return;
    if (NextPacket(body) != null) { Err("SMP011", NextPacket(body).Stmt.Tok, "extra unobserved trace packet in while body"); return; }

    var exit = NextPacket(state);
    if (exit == null || exit.Index <= index) { Err("SMP011", ws.Tok, "missing guard observations after the while loop"); return; }
    for (int k = index + 1; k < exit.Index; k++)
      if (!state.Block.Body[k].IsGhost) { Err("SMP011", state.Block.Body[k].Tok, "executable statement between a while loop and its exit observations"); return; }
    foreach (var ev in guardEvents) {
      ConsumeOne(exit, ev, "while guard (exit)");
      if (reporter.HasErrors) return;
    }
    ConsumeOne(exit, new Expected { Kind = "LoopCheck", Site = checkSite, Guard = false, IterationVar = progress[0] }, "while false exit");
    if (reporter.HasErrors) return;
    if (!exit.Consumed) Err("SMP011", exit.Stmt.Tok, "while exit packet has extra observations");
  }
  // ---------------------------------------------------------------- if

  void ProcessIf(IfStmt iff, BlockState state, int index) {
    if (iff.IsBindingGuard) { Err("SMP012", iff.Tok, "binding if-guards are unsupported"); return; }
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
    if (NextPacket(thn) != null) Err("SMP012", NextPacket(thn).Stmt.Tok, "extra unobserved packet in then-branch");
    if (iff.Els is BlockStmt els) {
      var eb = new BlockState { Block = els, Packets = PacketsForBlock(els) };
      ProcessBlock(eb);
      if (reporter.HasErrors) return;
      if (NextPacket(eb) != null) Err("SMP012", NextPacket(eb).Stmt.Tok, "extra unobserved packet in else-branch");
    } else if (iff.Els != null) {
      Err("SMP012", iff.Els.Tok, "else branch must be a block");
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
        events.Add(new Expected { Kind = "Cond", Test = o.E0, TailWhenTrue = isAnd, Tail = tailEvents });
      }
      return;
    }
    if (e is BinaryExpr b && IsComparison(b.ResolvedOp)) {
      bool numeric = IsNumericType(b.E0.Type) && IsNumericType(b.E1.Type);
      bool boolean = b.E0.Type.NormalizeExpand() is BoolType && b.E1.Type.NormalizeExpand() is BoolType;
      if (!numeric && !boolean) { Err("SMP012", b.Tok, "branch guard comparison must use admitted numeric (or Boolean) operands"); return; }
      EvalExpr(b.E0, events);
      EvalExpr(b.E1, events);
      return;
    }
    if (e.Type.NormalizeExpand() is BoolType) { EvalExpr(e, events); return; }
    Err("SMP012", e.Tok, "unsupported branch guard expression " + e.GetType().Name);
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
      if (v != null && v.IsGhost) { Err("SMP008", e.Tok, "executable expression reads the ghost variable " + v.Name); return; }
      if (!IsNumericType(e.Type) && e.Type.NormalizeExpand() is not BoolType && !IsArrayOfNumeric(e.Type) && TypeSig(e.Type) != FR)
        Err("SMP008", e.Tok, "unsupported executable leaf type " + TypeSig(e.Type));
      return;
    }
    if (e is ConversionExpr cv) {
      if (!(IsNumericType(cv.E.Type) && IsNumericType(cv.Type))) {
        Err("SMP008", cv.Tok, "unreviewed conversion from " + TypeSig(cv.E.Type) + " to " + TypeSig(cv.Type));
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
      Err("SMP008", u.Tok, "unsupported unary operation " + u.ResolvedOp);
      return;
    }
    if (e is BinaryExpr b) {
      if (IsComparison(b.ResolvedOp)) { Err("SMP008", b.Tok, "comparisons are only admitted in branch guards"); return; }
      if (!IsArithmetic(b.ResolvedOp)) { Err("SMP008", b.Tok, "unsupported runtime binary operation " + b.ResolvedOp); return; }
      if (!IsNumericType(b.E0.Type) || !IsNumericType(b.E1.Type) || !IsNumericType(b.Type)) {
        Err("SMP008", b.Tok, "non-numeric runtime operation operand");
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
      Err("SMP008", slice.Tok, "array/sequence slice is not admitted in executable code (it allocates and copies)");
      return;
    }
    if (e is SeqSelectExpr sel && sel.E1 == null) {
      if (sel.Seq.Type.NormalizeExpand() is not UserDefinedType ut || !ut.IsArrayType || ut.AsArrayType == null || ut.AsArrayType.Dims != 1) {
        Err("SMP008", sel.Seq.Tok, "array read must target a rank-one array");
        return;
      }
      var role = RoleOf(sel.Seq);
      if (role < 0) { Err("SMP010", sel.Seq.Tok, "array read has no registered role identity"); return; }
      EvalExpr(sel.E0, events);
      events.Add(new Expected { Kind = "Read", Site = Site(sel), Role = role, Address = sel.E0 });
      return;
    }
    if (e is MemberSelectExpr ms) {
      if (ms.MemberName == "Length" && ms.Obj.Type.NormalizeExpand() is UserDefinedType aut && aut.IsArrayType) {
        EvalExpr(ms.Obj, events);
        return;
      }
      Err("SMP008", e.Tok, "unsupported executable member/field expression " + ms.MemberName);
      return;
    }
    if (e is DatatypeValue dtv && dtv.Ctor.EnclosingDatatype == feedResult) {
      foreach (var a in dtv.Arguments) EvalExpr(a, events);
      return;
    }
    if (e is FunctionCallExpr fc) {
      if (fc.Function != null && byFunction.TryGetValue(fc.Function, out var root) && root.Untraced) {
        ProcessUntracedCall(fc, root, events);
        return;
      }
      if (markers.Values.Any(x => ReferenceEquals(x, fc.Function)))
        Err("SMP008", fc.Tok, "SourceTrace marker used in an executable expression");
      else
        Err("SMP008", fc.Tok, "unregistered executable function call " + (fc.Function?.FullName ?? "<unresolved>"));
      return;
    }
    if (e is ApplySuffix ap) {
      var call = DirectCall(ap);
      if (call != null) { EvalExpr(call, events); return; }
      Err("SMP008", e.Tok, "unsupported executable call/apply expression");
      return;
    }
    Err("SMP008", e.Tok, "unsupported executable expression " + e.GetType().Name);
  }

  // Extract/PublicDiv/PublicMod are untraced: the caller records the call marker
  // followed by the public trace function CheckUntracedTrace derived from the body.
  void ProcessUntracedCall(FunctionCallExpr call, Root callee, List<Expected> events) {
    CheckOperandPublicArgs(call);
    if (reporter.HasErrors) return;
    foreach (var arg in call.Args) EvalExpr(arg, events);
    events.Add(new Expected { Kind = "Call", Site = Site(call), Target = callee.Id, Arity = call.Args.Count });
    events.Add(new Expected { Kind = "PureTrace", CallExpr = call, CallArgs = call.Args, Callee = callee });
  }

  // ------------------------------------------------- variable-time operands

  // Shifts are admitted only on bv64 with a literal distance (the generated Java's
  // dafny.Helpers.bv64ShiftRight/Left are branch-free on the payload; the narrower
  // bv8/bv16/bv32 helpers branch on it), and / and % only on public operands.  The
  // metadata helpers NativeCodec.Extract/Shift (distance) and PublicDiv/PublicMod
  // (both operands) are checked by the NativeCodec checker with those formals
  // public; every NativeSampling call site must therefore pass public arguments.
  static readonly Dictionary<string, string[]> OperandPublic = new() {
    ["NativeCodec._default.Extract"] = new[] { "shift" }, ["NativeCodec._default.Shift"] = new[] { "shift" },
    ["NativeCodec._default.PublicDiv"] = new[] { "value", "divisor" },
    ["NativeCodec._default.PublicMod"] = new[] { "value", "divisor" },
  };

  void CheckVariableTime(BinaryExpr b) {
    switch (b.ResolvedOp) {
      case BinaryExpr.ResolvedOpcode.LeftShift:
      case BinaryExpr.ResolvedOpcode.RightShift:
        if (TypeSig(b.Type) != "bv64" || TypeSig(b.E0.Type) != "bv64")
          Err("SMP017", b.Tok, current.Label + ": shift outside bv64 (" + TypeSig(b.Type) + "); only bv64 shifts are branch-free on the payload");
        else if (!TryInt(b.E1, out _))
          Err("SMP017", b.Tok, current.Label + ": shift distance is not a literal");
        return;
      case BinaryExpr.ResolvedOpcode.Div:
      case BinaryExpr.ResolvedOpcode.Mod:
        if (!IsPublicOperand(b.E0, null) || !IsPublicOperand(b.E1, null))
          Err("SMP017", b.Tok, current.Label + ": / or % on a non-public operand");
        return;
    }
  }

  void CheckOperandPublicArgs(FunctionCallExpr call) {
    if (call.Function == null || !OperandPublic.TryGetValue(call.Function.FullName, out var names)) return;
    for (int i = 0; i < call.Function.Ins.Count && i < call.Args.Count; i++)
      if (names.Contains(call.Function.Ins[i].Name) && !IsPublicOperand(call.Args[i], null))
        Err("SMP017", call.Args[i].Tok, current.Label + ": non-public argument " + call.Function.Ins[i].Name + " of " + call.Function.Name);
  }

  // Public operands: literals, for-loop indices, array lengths, declared public
  // formals, arithmetic and pure calls of public operands, and locals with exactly
  // one definition, a public initializer, outside every if statement.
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
    var m = current.M;
    if (v is Formal f && m.Ins.Contains(f)) return current.Public.Contains(f.Name);
    if (m.Body.DescendantsAndSelf.OfType<ForLoopStmt>().Any(fl => ReferenceEquals(fl.LoopIndex, v))) return true;
    seen ??= new HashSet<IVariable>(ReferenceEqualityComparer.Instance);
    if (!seen.Add(v)) return false;
    if (!definitions.TryGetValue(v, out var defs) || defs.Count != 1) return false;
    if (defs[0].Stmt is not AssignStatement a || a.Lhss.Count != 1 || a.Rhss.Count != 1 || a.Rhss[0] is not ExprRhs er) return false;
    if (m.Body.DescendantsAndSelf.OfType<IfStmt>().Any(ifs => IsWithin(a, ifs))) return false;
    return IsPublicOperand(er.Expr, seen);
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
      Err(ev.Kind == "Child" || ev.Kind == "PureTrace" ? "SMP005" : "SMP004", where, "missing " + ev.Kind + " observation in " + what);
      return;
    }
    var lf = p.Leaves[p.LeafIndex];
    var leaf = lf.E;
    var env = lf.Env;
    if (ev.Kind == "Child") {
      if (!ReferenceEquals(AsVar(leaf), ev.ChildLocal)) Err("SMP005", leaf.Tok, "expected the exact actual child trace local");
      else p.LeafIndex++;
      return;
    }
    if (ev.Kind == "PureTrace") {
      var c = DirectCall(leaf);
      if (c == null || !PublicCallMatches(c, ev.Callee, ev.CallArgs, env))
        Err("SMP006", leaf.Tok, "expected the exact untraced-call trace function on the actual arguments immediately after the Call event");
      else p.LeafIndex++;
      return;
    }
    if (ev.Kind == "Cond") {
      if (Strip(leaf) is not ITEExpr ci || !TypedEq(ev.Test, ci.Test)) {
        Err("SMP012", leaf.Tok, "short-circuit work must be recorded as a conditional on the exact left operand");
        return;
      }
      var tailBranch = ev.TailWhenTrue ? ci.Thn : ci.Els;
      var skipBranch = ev.TailWhenTrue ? ci.Els : ci.Thn;
      if (!IsEmptySeq(skipBranch)) { Err("SMP012", leaf.Tok, "short-circuited branch of the conditional must be empty"); return; }
      var tailLeaves = ConcatLeaves(tailBranch).Select(l => new Leaf { E = l, Env = env }).ToList();
      var sub = new TracePacket { Stmt = p.Stmt, Leaves = tailLeaves, LeafIndex = 0 };
      foreach (var t in ev.Tail) {
        ConsumeOne(sub, t, what + " (short-circuit tail)");
        if (reporter.HasErrors) return;
      }
      if (!sub.Consumed) { Err("SMP012", leaf.Tok, "conditional records observations the short-circuit tail does not perform"); return; }
      p.LeafIndex++;
      return;
    }
    var call = DirectCall(leaf);
    if (call == null || call.Function == null) { Err("SMP004", leaf.Tok, "trace packet leaf is not an exact SourceTrace marker"); return; }
    if (!markers.TryGetValue(ev.Kind, out var expectedMarker) || !ReferenceEquals(call.Function, expectedMarker)) {
      Err("SMP004", leaf.Tok, "trace packet event order mismatch: expected " + ev.Kind);
      return;
    }
    Expression A(int k) => Res(call.Args[k], env);
    for (int k = 0; k < call.Args.Count; k++) lastArgs.Add(A(k));
    switch (ev.Kind) {
      case "Call":
        if (call.Args.Count != 3 || !TryInt(A(0), out var site) || site != ev.Site ||
            !TryInt(A(1), out var target) || target != ev.Target ||
            !TryInt(A(2), out var arity) || arity != ev.Arity) {
          Err("SMP005", call.Tok, "Call event does not match the exact actual callsite/target/arity");
          return;
        }
        break;
      case "Read":
      case "Write":
        if (call.Args.Count != 3 || !TryInt(A(0), out var rsite) || rsite != ev.Site || !TryInt(A(1), out var role) || role != ev.Role) {
          Err("SMP010", call.Tok, ev.Kind + " event site/role does not match the actual access");
          return;
        }
        if (!BoundEq(ev.Address, A(2))) {
          Err("SMP007", call.Args[2].Tok, ev.Kind + " address is not typed-identical to the actual index expression");
          return;
        }
        break;
      case "Alloc":
        if (call.Args.Count != 2 || !TryInt(A(0), out var asite) || asite != ev.Site || !BoundEq(ev.Address, A(1))) {
          Err("SMP010", call.Tok, "Alloc event does not match the actual allocation size/site");
          return;
        }
        break;
      case "LoopBound":
        if (call.Args.Count != 2 || !TryInt(A(0), out var bsite) || bsite != ev.Site || !BoundEq(ev.Address, A(1))) {
          Err("SMP011", call.Tok, "LoopBound event does not match the actual loop bound/site");
          return;
        }
        break;
      case "LoopCheck":
        if (call.Args.Count != 3) { Err("SMP011", call.Tok, "LoopCheck must retain its exact three fields"); return; }
        bool iterOk = ev.IterationVar != null ? BoundEqVar(ev.IterationVar, A(2)) : BoundEq(ev.Iteration, A(2));
        if (!TryInt(A(0), out var csite) || csite != ev.Site ||
            Strip(A(1)) is not LiteralExpr g || g.Value is not bool gv || gv != ev.Guard || !iterOk) {
          Err("SMP011", call.Tok, "LoopCheck event does not match the actual guard/iteration/site");
          return;
        }
        break;
      case "Ops":
        if (call.Args.Count != 7) { Err("SMP004", call.Tok, "Ops event must have exactly seven counts"); return; }
        for (int i = 0; i < 7; i++)
          if (!TryInt(A(i), out var count) || count != ev.Ops[i]) {
            Err("SMP004", call.Args[i].Tok, "Ops count does not match the actual executable operations at family " + i);
            return;
          }
        break;
      case "Branch": {
        if (call.Args.Count != 2 || !TryInt(A(0), out var brsite) || brsite != ev.Site) {
          Err("SMP012", call.Tok, "Branch event does not match the actual guard/site");
          return;
        }
        var arg = Strip(A(1));
        bool ok;
        if (ev.Outcome.HasValue && arg is LiteralExpr bl && bl.Value is bool bv) ok = bv == ev.Outcome.Value;
        else ok = TypedEq(ev.Address, arg);
        if (!ok) { Err("SMP012", call.Tok, "Branch event does not match the actual guard/site"); return; }
        break;
      }
      default:
        Err("SMP004", leaf.Tok, "unsupported trace event kind " + ev.Kind);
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
        var name = fc.Function.FullName.StartsWith(SamplingModule + "._default.") ? fc.Function.Name : fc.Function.FullName.Replace("._default", "");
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