using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Text;
using Microsoft.Dafny;
using Microsoft.Dafny.Plugins;

// Defensive resolved-AST coverage checker for the complete NativeMlKem
// executable inventory: the 43 default-class methods, the two key classes'
// constructors and Destroy methods.  It follows the NativeCodec checker's
// fail-closed posture (exact declaration inventory, ordered event packets,
// child traces bound to the call whose Call marker was consumed, loop
// bound/check pattern, no hidden ghost writes, rejection of every statement or
// expression form it does not model) and adds the forms NativeMlKem uses:
// calls into the traced callee modules (Codec, Polynomial, Shake) by namespace
// id (Shake, Sampling, Codec, Polynomial, JdkHash),
// constructor calls (Call + the constructor's derived init trace), instance
// Destroy calls, ghost arguments (not counted in the arity), datatype values,
// discriminators and destructors, const field reads, array-of-array element
// reads/writes with roles, allocations with a constant initializer, computed
// write indices (index before right-hand side), if-expressions (Branch + the
// chosen arm's events), a while loop (Branch per guard evaluation) and the
// result assignment `r := v; return;`.  Each root's published trace must be its
// exact trace function applied to public formals, formal lengths and the
// approved release forms.  This is a trusted structural observer, not a formal
// semantics of Dafny and not a noninterference, delivery or timing proof.
public sealed class MlKemMethodCoverageConfiguration : PluginConfiguration {
  public override Rewriter[] GetRewriters(ErrorReporter reporter) =>
    new Rewriter[] { new MlKemMethodCoverageRewriter(reporter) };
}

public sealed class MlKemMethodCoverageRewriter : Rewriter {
  const string KemModule = "NativeMlKem";
  const string TraceModule = "SourceTrace";
  const string VocabularyModule = "SourceObservationVocabulary";

  static readonly string[] MarkerNames = { "Call", "Branch", "Read", "Write", "LoopBound", "LoopCheck", "Ops", "Alloc" };

  sealed class Root {
    public string Name;         // "Slice", "PublicKey.Destroy", "PublicKey.ctor"
    public string Class;        // null for the default class
    public int Id;
    public bool IsCtor;
    public string[] Ins;        // "name:type" or "ghost name:type"
    public string[] Outs;       // "name:type" or "ghost name:type"
    public string TraceFn;
    public string[] Public;     // public formal names the published trace may mention
    public (string fn, string arrayFormal)[] Released = new (string, string)[0];
    public Method M;
    public Function Trace;
  }

  const string I = "NativeTypes.I";
  const string AI = "array<NativeTypes.I>", AB = "array<bv8>", AAI = "array<array<NativeTypes.I>>", TR = "ghost trace:seq<int>";
  const string SK = "NativeMlKem.SecretKey", PK = "NativeMlKem.PublicKey";
  static readonly string[] None = new string[0];

  static Root M(string name, int id, string[] ins, string[] outs, string trace, string[] pub, params (string, string)[] released) =>
    new Root { Name = name, Id = id, Ins = ins, Outs = outs, TraceFn = trace, Public = pub, Released = released };
  static string[] A(params string[] x) => x;

  static readonly Root[] Roots = {
    M("WipeBytes", 1, A("a:" + AB), A(TR), "WipeBytesTrace", None),
    M("WipeInts", 2, A("a:" + AI), A(TR), "WipeIntsTrace", None),
    M("WipePolys", 3, A("a:" + AAI), A(TR), "WipePolysTrace", None, ("Lengths", "a")),
    M("Slice", 4, A("a:" + AB, "start:" + I, "length:" + I), A("b:" + AB, TR), "SliceTrace", A("start", "length")),
    M("Join", 5, A("a:" + AB, "b:" + AB), A("c:" + AB, TR), "JoinTrace", None),
    M("Tag", 6, A("a:" + AB, "tag:bv8"), A("b:" + AB, TR), "TagTrace", None),
    M("Select", 7, A("c:" + AB, "expected:" + AB, "candidate:" + AB, "fallback:" + AB), A("r:" + AB, TR), "SelectTrace", None),
    M("CopyInto", 8, A("a:" + AB, "b:" + AB, "start:" + I), A(TR), "CopyIntoTrace", A("start")),
    M("Noise", 9, A("seed:" + AB, "nonce:" + I), A("r:" + AI, TR), "NoiseTrace", None),
    M("SamplePrefix", 10, A("bytes:" + AB), A("r:KemSpec.Result<" + AI + ">", TR), "SamplePrefixTrace", None, ("SampleKept", "bytes"), ("SamplePattern", "bytes")),
    M("Sample", 11, A("rho:" + AB, "i:" + I, "j:" + I), A("r:KemSpec.Result<" + AI + ">", TR), "SampleTrace", A("i", "j"), ("SampleRelease", "rho"), ("SamplePatternRelease", "rho")),
    M("ExpandMatrix", 12, A("rho:" + AB), A("r:KemSpec.Result<" + AAI + ">", TR), "ExpandMatrixTrace", None, ("MatrixRelease", "rho"), ("MatrixPatterns", "rho")),
    M("Expand", 13, A("bytes:" + AB, "d:" + I), A("f:" + AI, TR), "ExpandTrace", A("d")),
    M("EncodeVector", 14, A("a:" + AAI, "d:" + I), A("r:" + AB, TR), "EncodeVectorTrace", A("d")),
    M("NoiseVector", 15, A("seed:" + AB, "start:" + I, "ntt:bool"), A("a:" + AAI, TR), "NoiseVectorTrace", A("ntt")),
    M("Row", 16, A("a:" + AAI, "i:" + I, "transposed:bool"), A("r:" + AAI, TR), "RowTrace", A("i", "transposed")),
    M("CopyInts", 17, A("a:" + AI, "b:" + AI), A(TR), "CopyIntsTrace", None),
    M("DotStep", 18, A("accumulator:" + AI, "a:" + AI, "b:" + AI), A("r:" + AI, TR), "DotStepTrace", None),
    M("Dot", 19, A("a:" + AAI, "b:" + AAI), A("r:" + AI, TR), "DotTrace", None),
    M("RowProduct", 20, A("a:" + AAI, "b:" + AAI, "e:" + AI, "i:" + I, "transposed:bool", "inverse:bool"), A("r:" + AI, TR), "RowProductTrace", A("i", "transposed", "inverse")),
    M("MatrixProduct", 21, A("a:" + AAI, "b:" + AAI, "e:" + AAI, "transposed:bool", "inverse:bool"), A("r:" + AAI, TR), "MatrixProductTrace", A("transposed", "inverse")),
    M("KeyMaterial", 22, A("a:" + AAI, "sigma:" + AB), A("secret:" + AAI, "t:" + AAI, TR), "KeyMaterialTrace", None),
    M("EncodePublic", 23, A("t:" + AAI, "rho:" + AB), A("encoded:" + AB, "hash:" + AB, TR), "EncodePublicTrace", None),
    M("AssembleKey", 24, A("retained:" + AB, "secret:" + AAI, "a:" + AAI, "t:" + AAI, "rho:" + AB, "encoded:" + AB, "hash:" + AB), A("dk:" + SK, TR), "AssembleKeyTrace", None),
    M("BuildKey", 25, A("seed:" + AB, "a:" + AAI, "rho:" + AB, "sigma:" + AB), A("dk:" + SK, "ghost allocatedObjects:set<object>", TR), "BuildKeyTrace", None),
    M("KeyGen", 26, A("seed:" + AB), A("r:KemSpec.Result<" + SK + ">", TR), "KeyGenTrace", None, ("KeyGenRelease", "seed"), ("KeyGenPatterns", "seed")),
    M("DecodeKeyPart", 27, A("bytes:" + AB, "i:" + I), A("f:NativeCodec.DecodeResult", TR), "DecodeKeyPartTrace", A("i"), ("KeyPartRelease", "bytes")),
    M("ParseWords", 28, A("bytes:" + AB), A("r:KemSpec.Result<" + AAI + ">", TR), "ParseWordsTrace", None, ("KeyRelease", "bytes")),
    M("Parse", 29, A("bytes:" + AB), A("r:KemSpec.Result<" + PK + ">", TR), "ParseTrace", None, ("KeyRelease", "bytes"), ("ParseMatrixRelease", "bytes"), ("ParseMatrixPatterns", "bytes")),
    M("EncryptU", 30, A("a:" + AAI, "y:" + AAI, "coins:" + AB), A("c1:" + AB, TR), "EncryptUTrace", None),
    M("EncryptV", 31, A("t:" + AAI, "y:" + AAI, "m:" + AB, "coins:" + AB), A("c2:" + AB, TR), "EncryptVTrace", None),
    M("Encrypt", 32, A("ek:" + PK, "m:" + AB, "coins:" + AB), A("ciphertext:" + AB, TR), "EncryptTrace", None),
    M("CipherPart", 33, A("c:" + AB, "i:" + I), A("r:" + AI, TR), "CipherPartTrace", A("i")),
    M("DecodeCipherU", 34, A("c:" + AB), A("u:" + AAI, TR), "DecodeCipherUTrace", None),
    M("DecryptMask", 35, A("secret:" + AAI, "ciphertext:" + AB), A("mask:" + AI, TR), "DecryptMaskTrace", None),
    M("Decrypt", 36, A("secret:" + AAI, "ciphertext:" + AB), A("m:" + AB, TR), "DecryptTrace", None),
    M("Encaps", 37, A("bytes:" + AB, "m:" + AB), A("r:KemSpec.Result<NativeMlKem.Encapsulation>", TR), "EncapsTrace", None, ("KeyRelease", "bytes"), ("ParseMatrixRelease", "bytes"), ("ParseMatrixPatterns", "bytes")),
    M("WipeBytePreservingKey", 38, A("a:" + AB, "ghost dk:" + SK), A(TR), "WipeBytePreservingKeyTrace", None),
    M("WipeDecapsBuffers", 39, A("m:" + AB, "input:" + AB, "g:" + AB, "z:" + AB, "rejectionInput:" + AB, "fallback:" + AB, "coins:" + AB, "expected:" + AB, "candidate:" + AB, "ghost dk:" + SK), A(TR), "WipeDecapsBuffersTrace", None),
    M("Decaps", 40, A("dk:" + SK, "ciphertext:" + AB), A("r:KemSpec.Result<" + AB + ">", TR), "DecapsTrace", None),
    M("DecapsAndDestroy", 41, A("dk:" + SK, "ciphertext:" + AB), A("r:KemSpec.Result<" + AB + ">", TR), "DecapsAndDestroyTrace", None),
    M("DecapsFromSeed", 42, A("seed:" + AB, "ciphertext:" + AB), A("r:KemSpec.Result<" + AB + ">", TR), "DecapsFromSeedTrace", None, ("KeyGenRelease", "seed"), ("KeyGenPatterns", "seed")),
    M("SerializeSecret", 43, A("dk:" + SK), A("r:" + AB, TR), "SerializeSecretTrace", None),
    new Root { Name = "PublicKey.ctor", Class = "PublicKey", Id = 44, IsCtor = true, Ins = A("a:" + AAI, "words:" + AAI, "seed:" + AB, "bytes:" + AB, "digest:" + AB), Outs = None, TraceFn = "PublicKeyInitTrace", Public = None },
    new Root { Name = "PublicKey.Destroy", Class = "PublicKey", Id = 45, Ins = None, Outs = A(TR), TraceFn = "PublicKeyDestroyTrace", Public = None },
    new Root { Name = "SecretKey.ctor", Class = "SecretKey", Id = 46, IsCtor = true, Ins = A("bytes:" + AB, "words:" + AAI, "publicKey:" + PK), Outs = None, TraceFn = "SecretKeyInitTrace", Public = None },
    new Root { Name = "SecretKey.Destroy", Class = "SecretKey", Id = 47, Ins = None, Outs = A(TR), TraceFn = "SecretKeyDestroyTrace", Public = None },
  };

  // Traced callees in other modules (namespace id), each with one ghost `trace` output.
  static readonly Dictionary<string, int> TracedExternal = new() {
    ["NativeCodec._default.Decode"] = 1325, ["NativeCodec._default.CompressAndEncode"] = 1326,
    ["NativeCodec._default.DecodeAndDecompress"] = 1327,
    ["NativePolynomial._default.Ntt"] = 1617, ["NativePolynomial._default.InverseNtt"] = 1618,
    ["NativePolynomial._default.NttMul"] = 1620, ["NativePolynomial._default.Add"] = 1622,
    ["NativePolynomial._default.Sub"] = 1623,
    ["NativeShake._default.Xof"] = 1112,
    ["NativeSampling._default.Cbd2"] = 1202, ["NativeSampling._default.Feed"] = 1203,
    ["NativeJdkHash._default.Hash"] = 1701, ["NativeJdkHash._default.Expand"] = 1702,
  };

  // Array roles (indexed reads/writes only), keyed "Root:variable".
  static readonly Dictionary<string, int> RoleTable = new() {
    ["WipeBytes:a"] = 0, ["WipeInts:a"] = 0, ["WipePolys:a"] = 0,
    ["Slice:a"] = 0, ["Slice:b"] = 1, ["Join:a"] = 0, ["Join:b"] = 1, ["Join:c"] = 2,
    ["Tag:a"] = 0, ["Tag:b"] = 1,
    ["Select:c"] = 0, ["Select:expected"] = 1, ["Select:candidate"] = 2, ["Select:fallback"] = 3, ["Select:r"] = 4,
    ["CopyInto:a"] = 0, ["CopyInto:b"] = 1, ["ExpandMatrix:a"] = 1, ["EncodeVector:a"] = 0,
    ["NoiseVector:a"] = 0, ["Row:a"] = 0, ["Row:r"] = 1, ["CopyInts:a"] = 0, ["CopyInts:b"] = 1,
    ["Dot:a"] = 0, ["Dot:b"] = 1, ["Dot:r"] = 2,
    ["MatrixProduct:a"] = 0, ["MatrixProduct:b"] = 1, ["MatrixProduct:e"] = 2, ["MatrixProduct:r"] = 3,
    ["ParseWords:bytes"] = 0, ["ParseWords:t"] = 1, ["DecodeCipherU:u"] = 0,
  };
  // Admitted array allocations per root: target variable and element type.
  static readonly Dictionary<string, (string name, string elem)[]> AllocTable = new() {
    ["Slice"] = new[] { ("b", "bv8") }, ["Join"] = new[] { ("c", "bv8") }, ["Tag"] = new[] { ("b", "bv8") },
    ["Select"] = new[] { ("r", "bv8") }, ["SamplePrefix"] = new[] { ("empty", I) },
    ["ExpandMatrix"] = new[] { ("empty", I), ("a", AI) }, ["EncodeVector"] = new[] { ("r", "bv8") },
    ["NoiseVector"] = new[] { ("empty", I), ("a", AI) }, ["Row"] = new[] { ("r", AI) }, ["Dot"] = new[] { ("r", I) },
    ["MatrixProduct"] = new[] { ("empty", I), ("r", AI) }, ["ParseWords"] = new[] { ("empty", I), ("t", AI) },
    ["DecodeCipherU"] = new[] { ("empty", I), ("u", AI) }, ["SerializeSecret"] = new[] { ("r", "bv8") },
  };
  // Admitted constructor calls per root.
  static readonly Dictionary<string, string[]> NewTable = new() {
    ["AssembleKey"] = new[] { "PublicKey", "SecretKey" }, ["Parse"] = new[] { "PublicKey" },
  };
  static readonly Dictionary<string, string[]> ClassFields = new() {
    ["PublicKey"] = new[] { "matrix", "t", "rho", "encoded", "hash", "destroyed" },
    ["SecretKey"] = new[] { "seed", "s", "ek", "destroyed" },
  };

  readonly ErrorReporter reporter;
  readonly Dictionary<string, Function> markers = new();
  readonly Dictionary<string, DatatypeCtor> eventCtors = new();
  Function canonicalEncode;
  DefaultClassDecl kemDefault;
  readonly Dictionary<string, Root> byName = new();
  readonly Dictionary<Method, Root> byMethod = new(ReferenceEqualityComparer.Instance);

  // Per-root state.
  Root current;
  IVariable traceVar;
  int nextSite;
  int initialPacketPos;
  List<Expression> lastArgs = new();
  readonly Dictionary<BlockStmt, List<TracePacket>> packetsByBlock = new(ReferenceEqualityComparer.Instance);
  readonly List<TracePacket> allPackets = new();
  readonly Dictionary<IVariable, List<Definition>> definitions = new(ReferenceEqualityComparer.Instance);
  readonly List<(string name, string elem)> allocations = new();
  readonly List<string> constructed = new();
  readonly HashSet<IVariable> loopIndices = new(ReferenceEqualityComparer.Instance);

  sealed class Definition { public IVariable Var; public Statement Stmt; }
  sealed class TracePacket {
    public Statement Stmt;
    public BlockStmt Block;
    public int Index;
    public List<Expression> Leaves;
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
    public string Kind;            // Read Write Call Alloc Branch LoopBound LoopCheck Ops Child Exact Cond Ite
    public int Site = -1;
    public int Role = -1;
    public Expression Address;     // Read/Write address, Alloc size, LoopBound bound, Branch guard
    public int Target = -1;
    public int Arity = -1;
    public int[] Ops;
    public bool Guard;
    public Expression Iteration;
    public IVariable IterationVar;
    public IVariable ChildLocal;
    public Function ExactFn;       // Exact: the leaf must be a zero-argument call of this function
    public Expression Test;        // Cond/Ite: test expression
    public bool TailWhenTrue;      // Cond
    public List<Expected> Tail;    // Cond
    public List<Expected> Thn, Els; // Ite
  }

  public MlKemMethodCoverageRewriter(ErrorReporter reporter) : base(reporter) {
    this.reporter = reporter;
    foreach (var r in Roots) byName[r.Name] = r;
  }

  void Err(string code, IOrigin tok, string message) =>
    reporter.Error(MessageSource.Rewriter, tok, code + ": " + message);

  static int Pos(IOrigin tok) => tok?.StartToken?.pos ?? -1;
  string Label => "NativeMlKem." + current.Name;

  // ---------------------------------------------------------------- types

  static string TypeSig(Microsoft.Dafny.Type t) {
    if (t == null) return "unsupported-null-type";
    t = t.NormalizeExpand();
    if (t is BitvectorType bv) return "bv" + bv.Width;
    if (t is IntType) return "int";
    if (t is BoolType) return "bool";
    if (t is SeqType st) return "seq<" + TypeSig(st.Arg) + ">";
    if (t is SetType set) return (set.Finite ? "set<" : "iset<") + TypeSig(set.Arg) + ">";
    if (t is UserDefinedType u) {
      if (u.IsArrayType) {
        if (u.AsArrayType == null || u.AsArrayType.Dims != 1) return "array-rank-" + (u.AsArrayType?.Dims ?? -1);
        if (u.TypeArgs == null || u.TypeArgs.Count != 1) return "array-arity-" + (u.TypeArgs?.Count ?? -1);
        return "array<" + TypeSig(u.TypeArgs[0]) + ">";
      }
      if (u.IsObjectQ || u.IsObject) return "object";
      if (u.ResolvedClass != null) {
        var name = u.ResolvedClass is NonNullTypeDecl nn ? nn.Class.FullName : u.ResolvedClass.FullName;
        if (u.TypeArgs != null && u.TypeArgs.Count > 0) name += "<" + string.Join(",", u.TypeArgs.Select(TypeSig)) + ">";
        return name;
      }
      return "unsupported-unresolved-user-type";
    }
    return "unsupported-type";
  }

  static bool TypeEq(Microsoft.Dafny.Type a, Microsoft.Dafny.Type b) =>
    a != null && b != null && TypeSig(a) == TypeSig(b) && !TypeSig(a).StartsWith("unsupported");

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

  static bool IsArrayType(Microsoft.Dafny.Type t) => t.NormalizeExpand() is UserDefinedType u && u.IsArrayType;

  static bool TryInt(Expression e, out BigInteger value) {
    e = Strip(e);
    if (e is ConversionExpr cv && IsNumericType(cv.Type) && IsNumericType(cv.E.Type)) return TryInt(cv.E, out value);
    if (e is LiteralExpr lit && lit.Value is BigInteger big) { value = big; return true; }
    if (e is LiteralExpr lit2 && lit2.Value is int small) { value = small; return true; }
    value = 0;
    return false;
  }

  static bool IsEmptySeq(Expression e) => Strip(e) is SeqDisplayExpr display && display.Elements.Count == 0;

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

  static bool IsComparison(BinaryExpr.ResolvedOpcode op) => op switch {
    BinaryExpr.ResolvedOpcode.EqCommon or BinaryExpr.ResolvedOpcode.NeqCommon or BinaryExpr.ResolvedOpcode.Lt or
    BinaryExpr.ResolvedOpcode.Le or BinaryExpr.ResolvedOpcode.Gt or BinaryExpr.ResolvedOpcode.Ge => true,
    _ => false
  };

  static bool IsArithmetic(BinaryExpr.ResolvedOpcode op) => op switch {
    BinaryExpr.ResolvedOpcode.Add or BinaryExpr.ResolvedOpcode.Sub or BinaryExpr.ResolvedOpcode.Mul or
    BinaryExpr.ResolvedOpcode.Div or BinaryExpr.ResolvedOpcode.Mod or BinaryExpr.ResolvedOpcode.LeftShift or
    BinaryExpr.ResolvedOpcode.RightShift or BinaryExpr.ResolvedOpcode.BitwiseAnd or BinaryExpr.ResolvedOpcode.BitwiseOr or
    BinaryExpr.ResolvedOpcode.BitwiseXor => true,
    _ => false
  };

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
      return qa.SelectOne && qb.SelectOne && TypedEq(qa.Seq, qb.Seq) && TypedEq(qa.E0, qb.E0);
    if (a is ITEExpr ta && b is ITEExpr tb)
      return TypedEq(ta.Test, tb.Test) && TypedEq(ta.Thn, tb.Thn) && TypedEq(ta.Els, tb.Els);
    return false;
  }

  static bool IsIntWidening(Expression e, out Expression inner) {
    inner = null;
    e = Strip(e);
    if (e is ConversionExpr c && TypeSig(c.Type) == "int" && (TypeSig(c.E.Type) == "NativeTypes.I" || TypeSig(c.E.Type) == "NativeTypes.L")) {
      inner = c.E;
      return true;
    }
    return false;
  }

  // Address/bound equality: typed equality, or equality up to the single
  // reviewed outer NativeTypes.I/L -> int widening, or equal integer literals.
  static bool BoundEq(Expression actual, Expression marker) {
    if (TypedEq(actual, marker)) return true;
    if (IsIntWidening(marker, out var mi) && TypedEq(actual, mi)) return true;
    if (IsIntWidening(actual, out var ai) && TypedEq(ai, marker)) return true;
    if (TryInt(actual, out var av) && TryInt(marker, out var mv)) return av == mv;
    return false;
  }

  static bool BoundEqVar(IVariable actual, Expression marker) {
    if (IsIntWidening(marker, out var inner)) return ReferenceEquals(AsVar(inner), actual);
    return ReferenceEquals(AsVar(marker), actual);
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
    if (defaults.Count != 1) { Err("CMC001", module.Tok, "missing exact default class in " + module.FullName); return null; }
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
    var kem = ExactModule(program, KemModule);
    var trace = ExactModule(program, TraceModule);
    var vocabulary = ExactModule(program, VocabularyModule);
    if (kem == null || trace == null || vocabulary == null) return;
    var kemDef = ExactDefault(kem);
    var traceDefault = ExactDefault(trace);
    var vocabularyDefault = ExactDefault(vocabulary);
    if (kemDef == null || traceDefault == null || vocabularyDefault == null) return;
    kemDefault = kemDef;

    CheckVocabulary(vocabulary, vocabularyDefault);
    CheckMarkers(trace, traceDefault);
    CheckInventory(program, kem, kemDef);
    if (reporter.HasErrors) return;

    foreach (var r in Roots) {
      if (r.IsCtor) CheckConstructor(r); else CheckMethod(r);
      if (reporter.HasErrors) return;
    }
    foreach (var r in Roots) if (!r.IsCtor) CheckPublicEnsures(r);
    if (reporter.HasErrors) return;

    foreach (var r in Roots) Console.WriteLine("MLKEM-METHOD-COVERAGE ROOT OK: NativeMlKem." + r.Name);
    var released = Roots.Where(r => r.Released.Length > 0).Select(r => r.Name + "->" + string.Join("+", r.Released.Select(x => x.fn)));
    Console.WriteLine("MLKEM-METHOD-COVERAGE OK: exact roots [" + string.Join(",", Roots.Select(r => "NativeMlKem." + r.Name)) +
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
    if (events.Count != 1) { Err("CMC009", module.Tok, "missing exact canonical Event datatype"); return; }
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
          fn.ByMethodTok != null || fn.TypeArgs.Count != 0 || fn.Body == null || fn.ReadsHeap ||
          (fn.Reads != null && fn.Reads.Children.Any()) || TypeSig(fn.ResultType) != "seq<int>") {
        Err("CMC009", fn.Tok, "SourceTrace." + name + " is not the exact ghost, read-free, concrete marker declaration");
        continue;
      }
      markers[name] = fn;
      var body = Unwrap(fn.Body);
      if (body is not FunctionCallExpr call || !ReferenceEquals(call.Function, canonicalEncode) || call.Args.Count != 1 ||
          Unwrap(call.Args[0]) is not DatatypeValue value || !eventCtors.TryGetValue(name, out var ctor) ||
          !ReferenceEquals(value.Ctor, ctor) || value.Arguments.Count != fn.Ins.Count || value.Arguments.Count != ctor.Formals.Count) {
        Err("CMC009", fn.Tok, "marker body is not exact canonical Encode(constructor(positional formals)): " + fn.FullName);
        continue;
      }
      for (int i = 0; i < fn.Ins.Count; i++) {
        if (!TypeEq(fn.Ins[i].Type, ctor.Formals[i].Type))
          Err("CMC009", fn.Tok, "marker formal type differs from its canonical constructor: " + name + "/" + i);
        if (!ReferenceEquals(AsVar(value.Arguments[i]), fn.Ins[i]))
          Err("CMC009", value.Arguments[i].Tok, "marker helper changes or reorders positional formal " + i + ": " + fn.FullName);
      }
    }
  }

  static string Formal(IVariable v) => (v.IsGhost ? "ghost " : "") + v.Name + ":" + TypeSig(v.Type);

  // The release (declassification) functions the approved forms name. ApprovedReleased checks only
  // the name and argument shape of a release call, so what each release computes is pinned here: the
  // exact resolved body as Dafny prints it. A NativeMlKem function a pinned body calls must itself be
  // pinned. Functions of other modules they call (KemSpec, SpongeSpec, JdkHash, NativeSampling,
  // NativeCodec specifications) are trusted inputs.
  static readonly Dictionary<string, string> ReleaseBodies = new() {
    ["Lengths"] = "seq(a.Length, (i: int) requires 0 <= i < a.Length reads a => a[i].Length)",
    ["Shape"] = "seq(n, (i: int) => 256)",
    ["ShapePatterns"] = "seq(9, (k: int) => seq(560, (h: int) => false))",
    ["SampleKept"] = "ghost var r: FeedResult := S.S.Feed([], bytes); if r.Full? then 256 else if r.NeedMore? && |r.coeffs| < 256 then |r.coeffs| else 0",
    ["SamplePattern"] = "NS.AcceptPattern(bytes)",
    ["SampleRelease"] = "SampleKept(SX.Xof(168, rho + [j as bv8, i as bv8], 840))",
    ["SamplePatternRelease"] = "SamplePattern(SX.Xof(168, rho + [j as bv8, i as bv8], 840))",
    ["MatrixRelease"] = "seq(9, (k: int) requires 0 <= k < 9 => SampleRelease(rho, k / 3, k % 3))",
    ["MatrixPatterns"] = "seq(9, (k: int) requires 0 <= k < 9 => SamplePatternRelease(rho, k / 3, k % 3))",
    ["KeyGenRelease"] = "if |seed| == 64 then MatrixRelease(J.G(seed[..32] + [3 as bv8])[..32]) else Shape(9)",
    ["KeyGenPatterns"] = "if |seed| == 64 then MatrixPatterns(J.G(seed[..32] + [3 as bv8])[..32]) else ShapePatterns()",
    ["KeyPartRelease"] = "NC.DecodeFirstInvalid(bytes[384 * i .. 384 * (i + 1)], 12)",
    ["KeyRelease"] = "if |bytes| == 1184 then [KeyPartRelease(bytes, 0), KeyPartRelease(bytes, 1), KeyPartRelease(bytes, 2)] else [256, 256, 256]",
    ["ParseMatrixRelease"] = "if |bytes| == 1184 then MatrixRelease(bytes[1152..]) else Shape(9)",
    ["ParseMatrixPatterns"] = "if |bytes| == 1184 then MatrixPatterns(bytes[1152..]) else ShapePatterns()",
  };

  void CheckReleaseBodies(DefaultClassDecl def) {
    foreach (var kv in ReleaseBodies) {
      var fn = GhostFn(def, kv.Key);
      if (fn == null || fn.Body == null || !fn.IsGhost) { Err("CMC017", def.Tok, "missing pinned ghost release function NativeMlKem." + kv.Key); continue; }
      var text = Printer.ExprToString(reporter.Options, fn.Body);
      if (text != kv.Value) Err("CMC017", fn.Tok, "release function body differs from its pinned form: " + kv.Key + " := " + text);
      foreach (var callee in CalledFunctions(fn.Body))
        if (callee.EnclosingClass is DefaultClassDecl dc && dc.EnclosingModuleDefinition.FullName == KemModule && !ReleaseBodies.ContainsKey(callee.Name))
          Err("CMC017", fn.Tok, "pinned release function " + kv.Key + " calls the unpinned NativeMlKem function " + callee.Name);
    }
  }

  static IEnumerable<Function> CalledFunctions(Expression e) {
    if (e == null) yield break;
    if (e is FunctionCallExpr fc && fc.Function != null) yield return fc.Function;
    foreach (var sub in e.SubExpressions)
      foreach (var f in CalledFunctions(sub)) yield return f;
  }

  Function GhostFn(TopLevelDeclWithMembers decl, string name) {
    var matches = decl.Members.OfType<Function>().Where(f => f.Name == name).ToList();
    return matches.Count == 1 && matches[0].IsGhost ? matches[0] : null;
  }

  void CheckInventory(Program program, ModuleDefinition module, DefaultClassDecl def) {
    var importNames = new Dictionary<string, string> {
      ["T"] = "NativeTypes", ["S"] = "KemSpec", ["P"] = "PolySpec", ["C"] = "CodecSpec", ["NC"] = "NativeCodec",
      ["NS"] = "NativeSampling", ["SX"] = "SpongeSpec", ["X"] = "NativeShake", ["H"] = "NativeJdkHash",
      ["J"] = "JdkHash", ["ST"] = "SourceTrace", ["NP"] = "NativePolynomial"
    };
    var seenImports = new HashSet<string>();
    var classes = new Dictionary<string, ClassDecl>();
    var datatypes = 0;
    foreach (var declaration in module.TopLevelDecls) {
      if (ReferenceEquals(declaration, def)) continue;
      if (declaration is ClassDecl cd && !(cd is DefaultClassDecl) && (cd.Name == "PublicKey" || cd.Name == "SecretKey") &&
          cd.FullName == KemModule + "." + cd.Name && !classes.ContainsKey(cd.Name)) {
        classes[cd.Name] = cd;
        continue;
      }
      if (declaration is NonNullTypeDecl) continue; // the non-null companions of the two classes
      if (declaration is IndDatatypeDecl dd && dd.Name == "Encapsulation" && dd.FullName == KemModule + ".Encapsulation") {
        datatypes++;
        if (dd.TypeArgs.Count != 0 || dd.Ctors.Count != 1 || dd.Ctors[0].Name != "Encapsulation" || dd.Ctors[0].Formals.Count != 2 ||
            dd.Ctors[0].Formals.Any(f => TypeSig(f.Type) != AB) || dd.Members.Any())
          Err("CMC001", dd.Tok, "Encapsulation is not the exact two-array datatype");
        continue;
      }
      if (declaration is not AliasModuleDecl alias || !importNames.TryGetValue(alias.Name, out var targetName)) {
        Err("CMC001", declaration.Tok, "unsupported NativeMlKem top-level declaration: " + declaration.GetType().Name + " " + declaration.Name);
        continue;
      }
      var targets = program.Modules().Where(m => m.FullName == targetName).ToList();
      if (!seenImports.Add(alias.Name) || targets.Count != 1 || alias.Opened || alias.ShadowsLiteralModule ||
          alias.Exports != null && alias.Exports.Count != 0 ||
          alias.TargetQId?.Decl is not LiteralModuleDecl importedModule ||
          !ReferenceEquals(importedModule.ModuleDef, targets.FirstOrDefault()) ||
          !ReferenceEquals(alias.Signature?.ModuleDef, targets.FirstOrDefault()))
        Err("CMC001", alias.Tok, "NativeMlKem import is not the exact resolved admitted module: " + alias.Name);
    }
    if (seenImports.Count != importNames.Count) Err("CMC001", module.Tok, "NativeMlKem must retain the exact twelve resolved admitted imports");
    if (classes.Count != 2 || datatypes != 1) { Err("CMC001", module.Tok, "expected exactly the classes PublicKey, SecretKey and the datatype Encapsulation"); return; }

    foreach (var member in def.Members) {
      if (member is not (Function or Method))
        Err("CMC001", member.Tok, "unsupported member declaration kind in NativeMlKem: " + member.GetType().Name);
      if (member is Function f && !f.IsGhost)
        Err("CMC001", f.Tok, "executable function outside the reviewed NativeMlKem inventory: " + f.FullName);
      if (MarkerNames.Contains(member.Name))
        Err("CMC001", member.Tok, "reserved name shadowed in NativeMlKem: " + member.FullName);
    }
    var defMethods = def.Members.OfType<Method>().Where(m => !m.IsGhost && !m.IsLemmaLike).ToList();
    var want = Roots.Where(r => r.Class == null).Select(r => r.Name).ToHashSet();
    if (defMethods.Count != want.Count || defMethods.Any(m => !want.Contains(m.Name)) ||
        defMethods.Select(m => m.Name).Distinct().Count() != defMethods.Count)
      Err("CMC001", def.Tok, "non-ghost method inventory of NativeMlKem differs from exactly the 43 reviewed methods");
    foreach (var m in defMethods) {
      if (!byName.TryGetValue(m.Name, out var r)) continue;
      if (m.HasExternAttribute || m.Body == null || !m.IsStatic || m is Constructor) {
        Err("CMC002", m.Tok, "NativeMlKem." + m.Name + " must be a concrete static non-extern method");
        continue;
      }
      Bind(r, m);
    }
    foreach (var (cname, cls) in classes) {
      foreach (var member in cls.Members) {
        if (member is Field fd) {
          if (!ClassFields[cname].Contains(fd.Name) || fd.IsGhost || fd.IsStatic)
            Err("CMC001", fd.Tok, "unexpected field in NativeMlKem." + cname + ": " + fd.Name);
          bool isConst = fd is ConstantField;
          if (isConst != (fd.Name != "destroyed") || (fd is ConstantField cf && cf.Rhs != null))
            Err("CMC001", fd.Tok, "NativeMlKem." + cname + "." + fd.Name + ": only `destroyed` is mutable and consts carry no initializer");
          continue;
        }
        if (member is Function fn) {
          if (!fn.IsGhost) Err("CMC001", fn.Tok, "executable function in NativeMlKem." + cname);
          continue;
        }
        if (member is Constructor ctor) {
          var r = byName[cname + ".ctor"];
          if (r.M != null) { Err("CMC001", ctor.Tok, "duplicate constructor in NativeMlKem." + cname); continue; }
          Bind(r, ctor);
          continue;
        }
        if (member is Method mm && !mm.IsGhost && !mm.IsLemmaLike) {
          if (mm.Name != "Destroy" || mm.IsStatic || mm.Body == null || mm.HasExternAttribute) {
            Err("CMC001", mm.Tok, "unexpected executable method in NativeMlKem." + cname + ": " + mm.Name);
            continue;
          }
          var r = byName[cname + ".Destroy"];
          if (r.M != null) { Err("CMC001", mm.Tok, "duplicate Destroy in NativeMlKem." + cname); continue; }
          Bind(r, mm);
          continue;
        }
        if (member is Method gm && (gm.IsGhost || gm.IsLemmaLike)) continue;
        Err("CMC001", member.Tok, "unsupported member declaration kind in NativeMlKem." + cname + ": " + member.GetType().Name);
      }
    }
    foreach (var r in Roots) if (r.M == null) Err("CMC001", def.Tok, "missing reviewed root NativeMlKem." + r.Name);
    if (reporter.HasErrors) return;
    CheckReleaseBodies(def);
    if (reporter.HasErrors) return;


    foreach (var r in Roots) {
      var tf = GhostFn(def, r.TraceFn);
      if (tf == null || tf.FullName != KemModule + "._default." + r.TraceFn) {
        Err("CMC001", def.Tok, "expected exactly one exact ghost trace function NativeMlKem." + r.TraceFn);
        continue;
      }
      if (tf.Body == null || tf.HasExternAttribute || tf.ByMethodDecl != null || tf.ReadsHeap ||
          (tf.Reads != null && tf.Reads.Children.Any()) || TypeSig(tf.ResultType) != "seq<int>" || tf.TypeArgs.Count != 0) {
        Err("CMC002", tf.Tok, "trace function " + r.TraceFn + " must be a concrete, read-free, non-generic ghost function returning seq<int>");
        continue;
      }
      foreach (var p in tf.Ins) {
        var sig = TypeSig(p.Type);
        if (p.IsGhost || (sig != "int" && sig != "nat" && sig != "bool" && sig != "seq<int>" && sig != "NativeTypes.I" &&
            sig != "seq<bool>" && sig != "seq<seq<bool>>"))
          Err("CMC002", p.Tok, "trace function " + r.TraceFn + " takes a non-scalar parameter " + Formal(p));
      }
      if (r.IsCtor) {
        if (tf.Ins.Count != 0 || !IsEmptySeq(tf.Body))
          Err("CMC006", tf.Tok, r.TraceFn + " must be the parameterless empty trace derived from the field-only constructor body");
      }
      r.Trace = tf;
    }
  }

  void Bind(Root r, Method m) {
    r.M = m;
    byMethod[m] = r;
    string label = "NativeMlKem." + r.Name;
    if (m.TypeArgs.Count != 0 || Attributes.Contains(m.Attributes, "opaque"))
      Err("CMC002", m.Tok, label + ": generic/opaque method is outside the exact declaration contract");
    if (m.Ins.Count != r.Ins.Length) { Err("CMC002", m.Tok, label + ": input signature mismatch"); return; }
    for (int i = 0; i < r.Ins.Length; i++)
      if (Formal(m.Ins[i]) != r.Ins[i])
        Err("CMC002", m.Ins[i].Tok, label + ": input " + i + " expected " + r.Ins[i] + ", found " + Formal(m.Ins[i]));
    if (m.Outs.Count != r.Outs.Length) { Err("CMC002", m.Tok, label + ": expected " + r.Outs.Length + " outputs, found " + m.Outs.Count); return; }
    for (int i = 0; i < r.Outs.Length; i++)
      if (Formal(m.Outs[i]) != r.Outs[i])
        Err("CMC002", m.Outs[i].Tok, label + ": output " + i + " expected " + r.Outs[i] + ", found " + Formal(m.Outs[i]));
  }

  // ------------------------------------------------------- constructors

  // A key constructor only stores its formals into the const fields and clears
  // `destroyed`; it performs no observable work, so its init trace is [].
  void CheckConstructor(Root r) {
    current = r;
    var m = r.M;
    var fieldsSet = new HashSet<string>();
    foreach (var s in m.Body.Body) {
      if (s.IsGhost) {
        foreach (var cs in s.DescendantsAndSelf.OfType<CallStmt>())
          if (cs.Method == null || !(cs.Method.IsGhost || cs.Method.IsLemmaLike))
            Err("CMC003", cs.Tok, Label + ": constructor ghost statement invokes executable code");
        continue;
      }
      var pairs = new List<(Expression lhs, AssignmentRhs rhs)>();
      if (s is AssignStatement a && a.Lhss.Count == a.Rhss.Count) for (int i = 0; i < a.Lhss.Count; i++) pairs.Add((a.Lhss[i], a.Rhss[i]));
      else if (s is SingleAssignStmt sa) pairs.Add((sa.Lhs, sa.Rhs));
      else if (s is DividedBlockStmt) { }
      else { Err("CMC006", s.Tok, Label + ": constructor statement is not a field initialization: " + s.GetType().Name); return; }
      foreach (var (lhs, rhs) in pairs) {
        if (Strip(lhs) is not MemberSelectExpr ms || ms.Member is not Field f || Strip(ms.Obj) is not ThisExpr ||
            rhs is not ExprRhs er || !ClassFields[r.Class].Contains(f.Name) || !fieldsSet.Add(f.Name)) {
          Err("CMC006", s.Tok, Label + ": constructor may only initialize each reviewed field once");
          return;
        }
        var value = Strip(er.Expr);
        bool ok = f.Name == "destroyed"
          ? value is LiteralExpr lit && lit.Value is bool b && !b
          : AsVar(value) is Formal fm && m.Ins.Contains(fm) && !fm.IsGhost;
        if (!ok) { Err("CMC006", s.Tok, Label + ": field " + f.Name + " must be initialized from a formal (destroyed from false)"); return; }
      }
    }
    if (!fieldsSet.SetEquals(ClassFields[r.Class]))
      Err("CMC006", m.Tok, Label + ": constructor must initialize exactly the reviewed fields");
  }

  // ------------------------------------------------- public-only ensures

  void CheckPublicEnsures(Root r) {
    var formals = r.M.Ins;
    int found = 0;
    foreach (var raw in r.M.Ens.Select(e => e.E)) {
      var e = Strip(raw);
      if (e is not BinaryExpr eq || (eq.ResolvedOp != BinaryExpr.ResolvedOpcode.SeqEq && eq.ResolvedOp != BinaryExpr.ResolvedOpcode.EqCommon)) {
        if (e.DescendantsAndSelf.Any(x => x is IdentifierExpr id && ReferenceEquals(id.Var, traceVarOf(r))))
          Err("CMC015", raw.Tok, r.Name + ": the trace may appear only in the single publishing ensures clause");
        continue;
      }
      var lhs = Strip(eq.E0);
      bool isTrace = lhs is IdentifierExpr id2 && ReferenceEquals(id2.Var, traceVarOf(r));
      if (!isTrace) {
        if (e.DescendantsAndSelf.Any(x => x is IdentifierExpr id3 && ReferenceEquals(id3.Var, traceVarOf(r))))
          Err("CMC015", raw.Tok, r.Name + ": the trace may appear only in the single publishing ensures clause");
        continue;
      }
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

  static IVariable traceVarOf(Root r) => r.M.Outs.FirstOrDefault(o => o.IsGhost && o.Name == "trace");

  static Formal NamedFormal(Expression e, IList<Formal> formals) => AsVar(e) is Formal f && formals.Contains(f) ? f : null;

  // The only admitted declassification forms, compared structurally:
  //   F(x[..], p as int, ...)   with x the reviewed array formal and p public formals
  //   Lengths(a)                (WipePolys: the coefficient-array lengths, public shape)
  bool ApprovedReleased(Root r, FunctionCallExpr fc, IList<Formal> formals) {
    if (fc.Function == null || fc.Function.FullName != KemModule + "._default." + fc.Function.Name) return false;
    var form = r.Released.Where(x => x.fn == fc.Function.Name).ToList();
    if (form.Count != 1 || fc.Args.Count < 1) return false;
    var first = Strip(fc.Args[0]);
    if (fc.Function.Name == "Lengths") {
      if (fc.Args.Count != 1 || NamedFormal(first, formals)?.Name != form[0].arrayFormal) return false;
    } else {
      if (first is not SeqSelectExpr whole || whole.SelectOne || whole.E0 != null || whole.E1 != null ||
          NamedFormal(whole.Seq, formals)?.Name != form[0].arrayFormal) return false;
    }
    for (int i = 1; i < fc.Args.Count; i++) {
      var a = Strip(fc.Args[i]);
      if (IsIntWidening(a, out var inner)) a = Strip(inner);
      if (NamedFormal(a, formals) is not Formal p || !r.Public.Contains(p.Name)) return false;
    }
    return true;
  }

  void CheckPublicArg(Root r, Expression e, IList<Formal> formals) {
    e = Strip(e);
    if (e is FunctionCallExpr fc) {
      if (!ApprovedReleased(r, fc, formals))
        Err("CMC015", e.Tok, r.Name + ": the published trace applies " + (fc.Function?.Name ?? "?") + ", which is not an exact approved release form");
      return;
    }
    if (e is MemberSelectExpr ms && ms.MemberName == "Length" && IsArrayType(ms.Obj.Type)) {
      if (NamedFormal(ms.Obj, formals) == null)
        Err("CMC015", e.Tok, r.Name + ": the published trace mentions the length of the non-input variable " + (AsVar(ms.Obj)?.Name ?? "?"));
      return;
    }
    if (e is IdentifierExpr id) {
      if (!(id.Var is Formal f && formals.Contains(f) && !f.IsGhost && r.Public.Contains(f.Name)))
        Err("CMC015", e.Tok, r.Name + ": the published trace mentions the non-public variable " + id.Var.Name);
      return;
    }
    if (e is LiteralExpr) return;
    if (e is ConversionExpr || e is BinaryExpr || e is UnaryOpExpr) {
      foreach (var sub in e.SubExpressions) CheckPublicArg(r, sub, formals);
      return;
    }
    Err("CMC015", e.Tok, r.Name + ": unsupported published trace argument form " + e.GetType().Name);
  }

  // ----------------------------------------------------------- method roots

  int Site() => nextSite++;

  void CheckMethod(Root r) {
    current = r; nextSite = 1; traceVar = null;
    allocations.Clear(); constructed.Clear();
    var m = r.M;
    if (m.Body is not BlockStmt) { Err("CMC002", m.Tok, Label + ": method body is not a block"); return; }
    var traces = m.Outs.Where(o => o.IsGhost && o.Name == "trace" && TypeSig(o.Type) == "seq<int>").ToList();
    if (traces.Count != 1) { Err("CMC002", m.Tok, Label + ": expected exactly one ghost seq<int> output named trace"); return; }
    traceVar = traces[0];
    CollectPackets(m);
    ValidatePacketStructure();
    CollectDefinitions(m);
    CheckHiddenGhostWrites(m);
    if (reporter.HasErrors) return;

    var state = new BlockState { Block = m.Body, Packets = PacketsForBlock(m.Body) };
    ProcessBlock(state);
    if (reporter.HasErrors) return;
    var left = NextPacket(state);
    if (left != null) { Err("CMC004", left.Stmt.Tok, Label + ": extra unobserved trace packet"); return; }
    foreach (var kv in packetsByBlock) {
      if (kv.Key == m.Body) continue;
      if (kv.Value.Any(p => !p.Consumed))
        Err("CMC004", kv.Value.First(p => !p.Consumed).Stmt.Tok, Label + ": extra unobserved trace packet in nested block");
    }
    if (reporter.HasErrors) return;
    var wantAlloc = AllocTable.TryGetValue(r.Name, out var wa) ? wa : new (string, string)[0];
    if (!allocations.SequenceEqual(wantAlloc))
      Err("CMC010", m.Tok, Label + ": allocations [" + string.Join(",", allocations) + "] differ from the reviewed [" + string.Join(",", wantAlloc) + "]");
    var wantNew = NewTable.TryGetValue(r.Name, out var wn) ? wn : None;
    if (!constructed.SequenceEqual(wantNew))
      Err("CMC010", m.Tok, Label + ": constructor calls [" + string.Join(",", constructed) + "] differ from the reviewed [" + string.Join(",", wantNew) + "]");
  }

  // ------------------------------------------------------ packet structure

  bool IsTraceAssignment(Statement s, out Expression rhs) {
    rhs = null;
    AssignStatement assign = null;
    if (s is AssignStatement a && a.Lhss.Count == 1 && ReferenceEquals(AsVar(a.Lhss[0]), traceVar)) assign = a;
    else if (s is SingleAssignStmt sa && ReferenceEquals(AsVar(sa.Lhs), traceVar)) {
      if (sa.Rhs is ExprRhs ser) rhs = ser.Expr;
      return true;
    } else return false;
    if (assign.Rhss.Count == 1 && assign.Rhss[0] is ExprRhs er) rhs = er.Expr;
    return true;
  }

  List<TracePacket> PacketsForBlock(BlockStmt block) {
    if (packetsByBlock.TryGetValue(block, out var cached)) return cached;
    var list = new List<TracePacket>();
    for (int i = 0; i < block.Body.Count; i++) {
      var s = block.Body[i];
      if (!IsTraceAssignment(s, out var rhs)) continue;
      if (rhs == null) { Err("CMC003", s.Tok, "trace packet must have exactly one expression RHS"); continue; }
      var packet = new TracePacket { Stmt = s, Block = block, Index = i, Leaves = IsEmptySeq(rhs) ? new List<Expression>() : ConcatLeaves(rhs).ToList() };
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
    if (allPackets.Count == 0) { Err("CMC003", current.M.Tok, Label + ": no trace assignment"); return; }
    allPackets.Sort((a, b) => Pos(a.Stmt.Tok).CompareTo(Pos(b.Stmt.Tok)));
    for (int i = 0; i < allPackets.Count; i++) {
      var p = allPackets[i];
      p.Initial = i == 0;
      if (!p.Stmt.IsGhost) Err("CMC003", p.Stmt.Tok, "trace packet must be a ghost assignment");
      if (p.Initial) {
        initialPacketPos = Pos(p.Stmt.Tok);
        if (p.Block != current.M.Body) Err("CMC003", p.Stmt.Tok, "initial trace packet must be a direct top-level method statement");
        if (p.Leaves.Count == 0) Err("CMC003", p.Stmt.Tok, "initial trace packet must record observations");
        foreach (var leaf in p.Leaves)
          if (Mentions(leaf, traceVar)) Err("CMC003", leaf.Tok, "initial event packet may not read the trace");
      } else {
        if (p.Leaves.Count < 2 || !ReferenceEquals(AsVar(p.Leaves[0]), traceVar)) {
          Err("CMC003", p.Stmt.Tok, "later trace update must append observations to the same trace as its first leaf");
          continue;
        }
        for (int j = 1; j < p.Leaves.Count; j++)
          if (Mentions(p.Leaves[j], traceVar)) Err("CMC003", p.Leaves[j].Tok, "trace may appear only once, as the first leaf");
        p.LeafIndex = 1;
      }
    }
  }

  void CollectDefinitions(Method m) {
    definitions.Clear();
    var assigns = m.Body.DescendantsAndSelf.OfType<AssignStatement>().ToList();
    var wrapped = new HashSet<Statement>(ReferenceEqualityComparer.Instance);
    foreach (var a in assigns)
      foreach (var x in a.DescendantsAndSelf.OfType<Statement>()) if (!ReferenceEquals(x, a)) wrapped.Add(x);
    foreach (var a in assigns)
      foreach (var l in a.Lhss) { var v = AsVar(l); if (v != null) AddDefinition(v, a); }
    foreach (var sa in m.Body.DescendantsAndSelf.OfType<SingleAssignStmt>()) {
      if (wrapped.Contains(sa)) continue;
      var v = AsVar(sa.Lhs);
      if (v != null) AddDefinition(v, sa);
    }
    foreach (var ast in m.Body.DescendantsAndSelf.OfType<AssignSuchThatStmt>())
      foreach (var lhs in ast.Lhss) { var v = AsVar(lhs); if (v != null) AddDefinition(v, ast); }
    foreach (var cs in m.Body.DescendantsAndSelf.OfType<CallStmt>()) {
      if (wrapped.Contains(cs)) continue;
      foreach (var l in cs.Lhs) { var v = AsVar(l); if (v != null) AddDefinition(v, cs); }
    }
  }

  void AddDefinition(IVariable v, Statement stmt) {
    if (!definitions.TryGetValue(v, out var list)) definitions[v] = list = new List<Definition>();
    list.Add(new Definition { Var = v, Stmt = stmt });
  }

  static bool IsWithin(Statement inner, Statement outer) =>
    ReferenceEquals(inner, outer) || outer.DescendantsAndSelf.OfType<Statement>().Any(s => ReferenceEquals(s, inner));

  void CheckHiddenGhostWrites(Method m) {
    foreach (var s in m.Body.DescendantsAndSelf.OfType<Statement>()) {
      if (s is CallStmt cs && cs.Lhs.Any(l => ReferenceEquals(AsVar(l), traceVar)))
        Err("CMC003", cs.Tok, "call output cannot clobber the trace");
      if (s is AssignStatement a && a.Lhss.Count > 1 && a.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
        Err("CMC003", a.Tok, "trace may not be assigned in a parallel statement");
      if (s is AssignSuchThatStmt ast && ast.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
        Err("CMC003", ast.Tok, "trace may not be assigned by a such-that statement");
      if ((s is IfStmt || s is WhileStmt || s is ForLoopStmt || s is ForallStmt || s is AlternativeLoopStmt ||
           s is AlternativeStmt || s is MatchStmt || s is NestedMatchStmt) && s.IsGhost) {
        foreach (var hidden in s.DescendantsAndSelf.OfType<AssignStatement>())
          if (hidden.Lhss.Any(l => ReferenceEquals(AsVar(l), traceVar)))
            Err("CMC003", hidden.Tok, "hidden ghost-branch trace assignment is not supported");
        foreach (var x in s.DescendantsAndSelf.OfType<SingleAssignStmt>())
          if (ReferenceEquals(AsVar(x.Lhs), traceVar))
            Err("CMC003", x.Tok, "hidden ghost-branch trace assignment is not supported");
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
    if (lhs is MemberSelectExpr ms) { if (ms.Member is Field f) keys.Add(f); AddWrite(keys, ms.Obj); }
  }

  static HashSet<object> WritesOf(Statement x) {
    var keys = new HashSet<object>(ReferenceEqualityComparer.Instance);
    foreach (var d in x.DescendantsAndSelf.OfType<Statement>()) {
      if (d.IsGhost) continue;
      if (d is SingleAssignStmt sa) AddWrite(keys, sa.Lhs);
      else if (d is CallStmt cs) foreach (var l in cs.Lhs) AddWrite(keys, l);
      else if (d is AssignStatement asg) foreach (var l in asg.Lhss) AddWrite(keys, l);
      else if (d is AssignSuchThatStmt ast) foreach (var l in ast.Lhss) AddWrite(keys, l);
      else if (d is VarDeclStmt vd) foreach (var l in vd.Locals) keys.Add(l);
    }
    return keys;
  }

  static bool HasReturn(Statement x) => x.DescendantsAndSelf.OfType<ReturnStmt>().Any();

  // A marker argument is evaluated at its packet; the operation at its
  // statement.  They agree only if nothing in between exits early or rewrites
  // an operand the marker mentions.
  void CheckPlacement(BlockState st, TracePacket p, int s, Expected ev) {
    var body = st.Block.Body;
    bool compound = body[s] is IfStmt || body[s] is ForLoopStmt || body[s] is WhileStmt;
    var mentions = ev.Kind is "Call" or "Child" or "Exact" or "Ops" ? new HashSet<object>(ReferenceEqualityComparer.Instance) : MentionKeys(lastArgs);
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
        if (i > s && HasReturn(x)) { Err("CMC013", x.Tok, "early return between an operation and the trace packet that records it"); return; }
        if (WritesOf(x).Overlaps(mentions)) { Err("CMC013", x.Tok, "executable statement rewrites an operand of a marker recorded after the operation"); return; }
      }
    }
  }

  TracePacket ConsumeLeaf(BlockState st, int s, Expected ev, string what) {
    var p = NextPacket(st);
    if (p == null) {
      Err(ev.Kind is "Child" or "Exact" ? "CMC005" : "CMC004", st.Block.Body[s].Tok, "missing " + ev.Kind + " observation in " + what);
      return null;
    }
    ConsumeOne(p, ev, what);
    if (reporter.HasErrors) return null;
    CheckPlacement(st, p, s, ev);
    return reporter.HasErrors ? null : p;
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

  void CheckGhostStatement(Statement s, BlockState state) {
    if (state.Packets.Any(p => ReferenceEquals(p.Stmt, s))) return;
    foreach (var cs in s.DescendantsAndSelf.OfType<CallStmt>()) {
      if (cs.Method == null) { Err("CMC008", cs.Tok, "unresolved ghost call target"); continue; }
      if (byMethod.ContainsKey(cs.Method)) Err("CMC003", cs.Tok, "ghost statement cannot invoke the executable method " + cs.Method.FullName);
      else if (!cs.Method.IsGhost && !cs.Method.IsLemmaLike) Err("CMC004", cs.Tok, "unobserved executable call in a ghost statement: " + cs.Method.FullName);
    }
  }

  void ProcessExecutable(Statement s, BlockState state, int index) {
    if (s is ForLoopStmt fl) { ProcessLoop(fl, state, index); return; }
    if (s is WhileStmt ws) { ProcessWhile(ws, state, index); return; }
    if (s is IfStmt iff) { ProcessIf(iff, state, index); return; }
    if (s is ReturnStmt rs) { ProcessReturn(rs, state, index); return; }
    if (s is VarDeclStmt vd) {
      if (vd.Assign == null) return;
      if (vd.Assign is not AssignStatement asg) { Err("CMC008", vd.Tok, "unsupported variable declaration assignment form"); return; }
      ProcessAssignLike(vd, asg.Lhss, asg.Rhss, state, index);
      return;
    }
    if (s is AssignStatement a) { ProcessAssignLike(s, a.Lhss, a.Rhss, state, index); return; }
    if (s is SingleAssignStmt sa) { ProcessAssignLike(s, new List<Expression> { sa.Lhs }, new List<AssignmentRhs> { sa.Rhs }, state, index); return; }
    if (s is CallStmt bare) { ProcessEffectCall(s, bare, state, index); return; }
    if (s is BlockStmt nested) {
      var child = new BlockState { Block = nested, Packets = PacketsForBlock(nested) };
      ProcessBlock(child);
      if (!reporter.HasErrors && NextPacket(child) != null) Err("CMC004", NextPacket(child).Stmt.Tok, "extra unobserved trace packet in nested block");
      return;
    }
    Err("CMC008", s.Tok, "unsupported executable statement " + s.GetType().Name);
  }

  // `return;` is the only admitted exit: it ends its block, follows the
  // initial packet, and the results were assigned by ordinary statements.
  void ProcessReturn(ReturnStmt rs, BlockState state, int index) {
    if ((rs.Rhss != null && rs.Rhss.Count != 0) || rs.HiddenUpdate != null) { Err("CMC013", rs.Tok, "only a bare `return;` is admitted"); return; }
    if (index != state.Block.Body.Count - 1) { Err("CMC013", rs.Tok, "return must be the last statement of its block"); return; }
    if (initialPacketPos < 0 || Pos(rs.Tok) < initialPacketPos) Err("CMC013", rs.Tok, "return precedes the initial trace packet");
  }

  // ------------------------------------------------------ assignments

  void ProcessAssignLike(Statement top, List<Expression> lhss, List<AssignmentRhs> rhss, BlockState state, int index) {
    var calls = top.DescendantsAndSelf.OfType<CallStmt>().Where(c => !(rhss.Count == 1 && rhss[0] is TypeRhs t && ReferenceEquals(t.InitCall, c))).ToList();
    if (calls.Count > 0) {
      if (calls.Count != 1) { Err("CMC005", top.Tok, "exactly one effectful call per executable statement is supported"); return; }
      ProcessEffectCall(top, calls[0], state, index);
      return;
    }
    if (lhss.Count != 1 || rhss.Count != 1) { Err("CMC004", top.Tok, "ordinary assignment must have exactly one LHS and one RHS"); return; }
    if (lhss.Any(l => ReferenceEquals(AsVar(l), traceVar))) { Err("CMC003", top.Tok, "trace assignment is not a well-formed packet"); return; }
    if (rhss[0] is TypeRhs tr) {
      if (tr.ArrayDimensions != null) ProcessAlloc(top, lhss[0], tr, state, index);
      else ProcessNew(top, lhss[0], tr, state, index);
      return;
    }
    if (rhss[0] is not ExprRhs er) { Err("CMC008", top.Tok, "unsupported assignment RHS " + rhss[0].GetType().Name); return; }
    var events = new List<Expected>();
    var lhs = Strip(lhss[0]);
    if (lhs is IdentifierExpr || lhs is AutoGhostIdentifierExpr) {
      var v = AsVar(lhs);
      if (v == null || v.IsGhost || !OwnsVariable(v)) { Err("CMC004", lhs.Tok, "assignment target must be a non-ghost local or output of this root"); return; }
      EvalExpr(er.Expr, events);
      if (reporter.HasErrors) return;
    } else if (lhs is SeqSelectExpr sel && sel.SelectOne) {
      var role = RoleOf(sel.Seq);
      if (role < 0) { Err("CMC010", sel.Seq.Tok, "array write target has no registered role identity"); return; }
      // The generated Java evaluates the index before the right-hand side.
      EvalExpr(sel.E0, events);
      EvalExpr(er.Expr, events);
      if (reporter.HasErrors) return;
      events = Coalesce(events);
      events.Add(new Expected { Kind = "Write", Site = Site(), Role = role, Address = sel.E0 });
      ConsumeAll(state, index, events, "array write");
      return;
    } else if (lhs is MemberSelectExpr fm && fm.Member is Field field && field.Name == "destroyed" && Strip(fm.Obj) is ThisExpr &&
               current.Class != null && current.Name.EndsWith(".Destroy") &&
               Strip(er.Expr) is LiteralExpr bl && bl.Value is bool bv && bv) {
      return; // the public lifecycle flag of the object itself
    } else { Err("CMC008", lhs.Tok, "unsupported assignment LHS " + lhs.GetType().Name); return; }
    events = Coalesce(events);
    if (events.Count == 0) return;
    ConsumeAll(state, index, events, "assignment");
  }

  int RoleOf(Expression arrayExpr) {
    var v = AsVar(arrayExpr);
    if (v == null || v.IsGhost || !OwnsVariable(v) || !IsArrayType(v.Type)) return -1;
    return RoleTable.TryGetValue(current.Name + ":" + v.Name, out var role) ? role : -1;
  }

  bool OwnsVariable(IVariable v) =>
    current.M.Ins.Any(x => ReferenceEquals(x, v)) || current.M.Outs.Any(x => ReferenceEquals(x, v)) ||
    (v is LocalVariable && current.M.Body.DescendantsAndSelf.OfType<VarDeclStmt>().Any(d => d.Locals.Any(l => ReferenceEquals(l, v))));

  void ProcessAlloc(Statement top, Expression lhsExpr, TypeRhs tr, BlockState state, int index) {
    if (tr.ArrayDimensions.Count != 1) { Err("CMC010", tr.Tok, "allocation must have exactly one array dimension"); return; }
    if (tr.InitCall != null || tr.InitDisplay != null || tr.Bindings != null) {
      Err("CMC010", tr.Tok, "allocation may not carry displays, init calls or bindings");
      return;
    }
    var v = AsVar(lhsExpr);
    var elem = TypeSig(tr.EType);
    if (v == null || v.IsGhost || !OwnsVariable(v) || v is Formal fin && current.M.Ins.Contains(fin)) {
      Err("CMC010", lhsExpr.Tok, Label + ": allocation target must be a non-ghost local or output");
      return;
    }
    var events = new List<Expected>();
    var dim = tr.ArrayDimensions[0];
    EvalExpr(dim, events);
    if (tr.ElementInit != null) {
      // Admitted only: a lambda ignoring its index and returning a non-ghost local.
      if (Strip(tr.ElementInit) is not LambdaExpr lam || lam.BoundVars.Count != 1 || lam.Range != null ||
          AsVar(lam.Body) is not LocalVariable init || init.IsGhost || Mentions(lam.Body, lam.BoundVars[0])) {
        Err("CMC010", tr.ElementInit.Tok, "allocation initializer must be a constant `i => local`");
        return;
      }
    }
    if (reporter.HasErrors) return;
    allocations.Add((v.Name, elem));
    events = Coalesce(events);
    events.Add(new Expected { Kind = "Alloc", Site = Site(), Address = dim });
    ConsumeAll(state, index, events, "allocation");
  }

  // `new PublicKey(...)` / `new SecretKey(...)`: argument events, Call(site,id,arity)
  // and the constructor's derived (empty) init trace.
  void ProcessNew(Statement top, Expression lhsExpr, TypeRhs tr, BlockState state, int index) {
    var init = tr.InitCall;
    if (init == null || init.Method is not Constructor ctor || !byMethod.TryGetValue(ctor, out var callee) || !callee.IsCtor) {
      Err("CMC008", tr.Tok, "object construction is admitted only for the two reviewed key constructors");
      return;
    }
    var v = AsVar(lhsExpr);
    if (v == null || v.IsGhost || !OwnsVariable(v)) { Err("CMC010", lhsExpr.Tok, "constructed object must be bound to a non-ghost local or output"); return; }
    var events = new List<Expected>();
    int arity = 0;
    for (int i = 0; i < init.Args.Count; i++) {
      if (ctor.Ins[i].IsGhost) continue;
      EvalExpr(init.Args[i], events);
      arity++;
    }
    if (reporter.HasErrors) return;
    constructed.Add(callee.Class);
    events = Coalesce(events);
    events.Add(new Expected { Kind = "Call", Site = Site(), Target = callee.Id, Arity = arity });
    events.Add(new Expected { Kind = "Exact", ExactFn = callee.Trace });
    ConsumeAll(state, index, events, "constructor call");
  }

  // ------------------------------------------------------------- calls

  void ProcessEffectCall(Statement top, CallStmt cs, BlockState state, int index) {
    if (cs.Method == null) { Err("CMC005", cs.Tok, "effectful call has no resolved method target"); return; }
    var m = cs.Method;
    int target;
    Root callee = null;
    if (byMethod.TryGetValue(m, out callee)) {
      if (callee.IsCtor) { Err("CMC005", cs.Tok, "constructor call outside `new`"); return; }
      target = callee.Id;
    } else if (TracedExternal.TryGetValue(m.FullName, out target)) {
    } else { Err("CMC005", cs.Tok, "unregistered effectful callee " + m.FullName); return; }

    var receiverEvents = new List<Expected>();
    if (m.IsStatic) {
      if (cs.Receiver != null && Strip(cs.Receiver) is not StaticReceiverExpr) { Err("CMC005", cs.Tok, "static call with an instance receiver"); return; }
    } else {
      // Instance Destroy: receiver is a non-ghost variable or a const field of this.
      var rcv = Strip(cs.Receiver);
      bool ok = (AsVar(rcv) is IVariable rv && !rv.IsGhost && OwnsVariable(rv)) ||
                (rcv is MemberSelectExpr rf && rf.Member is ConstantField && Strip(rf.Obj) is ThisExpr);
      if (!ok || callee == null || !callee.Name.EndsWith(".Destroy")) { Err("CMC005", cs.Tok, "instance call must be Destroy on a non-ghost key variable or const field"); return; }
    }
    if (cs.Lhs.Count != m.Outs.Count) { Err("CMC005", cs.Tok, "call output count does not match the exact callee signature"); return; }
    IVariable child = null;
    var writes = new List<(SeqSelectExpr sel, int role)>();
    for (int i = 0; i < cs.Lhs.Count; i++) {
      var formal = m.Outs[i];
      var l = Strip(cs.Lhs[i]);
      if (!formal.IsGhost && l is SeqSelectExpr sel && sel.SelectOne) {
        var role = RoleOf(sel.Seq);
        if (role < 0) { Err("CMC010", sel.Seq.Tok, "call output array element target has no registered role identity"); return; }
        var iv = AsVar(sel.E0);
        if (iv == null || iv.IsGhost) { Err("CMC004", sel.E0.Tok, "call output element index must be a non-ghost variable"); return; }
        writes.Add((sel, role));
        continue;
      }
      var v = AsVar(l);
      if (v == null) { Err("CMC005", cs.Lhs[i].Tok, "call output binding is not a resolved variable"); return; }
      if (v.IsGhost != formal.IsGhost) { Err("CMC005", cs.Lhs[i].Tok, "call output ghostness does not match the exact callee output " + i); return; }
      if (!TypeEq(v.Type, formal.Type)) { Err("CMC005", cs.Lhs[i].Tok, "call output type does not match the exact callee output " + i); return; }
      if (ReferenceEquals(v, traceVar)) { Err("CMC003", cs.Lhs[i].Tok, "call output cannot clobber the trace"); return; }
      if (!formal.IsGhost && !OwnsVariable(v)) { Err("CMC005", cs.Lhs[i].Tok, "call output must bind a local or output of this root"); return; }
      if (formal.IsGhost && formal.Name == "trace" && TypeSig(formal.Type) == "seq<int>") {
        if (child != null) { Err("CMC005", cs.Tok, "exactly one ghost trace output is supported"); return; }
        child = v;
      }
    }
    if (child == null) { Err("CMC005", cs.Tok, "effectful call has no ghost child trace output"); return; }
    if (!definitions.TryGetValue(child, out var childDefs) || childDefs.Count != 1 || !IsWithin(childDefs[0].Stmt, top)) {
      Err("CMC005", cs.Tok, "effectful child trace local must have exactly one defining output in this call");
      return;
    }
    var events = new List<Expected>(receiverEvents);
    int arity = 0;
    for (int i = 0; i < cs.Args.Count; i++) {
      if (m.Ins[i].IsGhost) continue;
      EvalExpr(cs.Args[i], events);
      arity++;
    }
    if (reporter.HasErrors) return;
    events = Coalesce(events);
    events.Add(new Expected { Kind = "Call", Site = Site(), Target = target, Arity = arity });
    events.Add(new Expected { Kind = "Child", ChildLocal = child });
    foreach (var (sel, role) in writes)
      events.Add(new Expected { Kind = "Write", Site = Site(), Role = role, Address = sel.E0 });
    ConsumeAll(state, index, events, "effectful call");
  }

  // ------------------------------------------------------------- loops

  void ProcessLoop(ForLoopStmt fl, BlockState state, int index) {
    if (!fl.GoingUp) { Err("CMC011", fl.Tok, "only finite ascending for loops are supported"); return; }
    if (fl.LoopIndex == null || fl.LoopIndex.IsGhost || TypeSig(fl.LoopIndex.Type) != "NativeTypes.I") {
      Err("CMC011", fl.Tok, "loop iterator must be a non-ghost NativeTypes.I bound variable");
      return;
    }
    loopIndices.Add(fl.LoopIndex);
    var start = fl.Start;
    var end = fl.End;
    if (end == null || fl.Body == null) { Err("CMC011", fl.Tok, "unbounded/bodyless for loop is unsupported"); return; }
    foreach (var expression in end.DescendantsAndSelf.OfType<Expression>()) {
      var variable = AsVar(expression);
      if (variable != null && definitions.TryGetValue(variable, out var defs) && defs.Any(d => IsWithin(d.Stmt, fl.Body))) {
        Err("CMC011", fl.Tok, "loop end expression variable is assigned inside the loop body");
        return;
      }
    }
    var boundOps = new List<Expected>();
    EvalExpr(start, boundOps);
    EvalExpr(end, boundOps);
    if (reporter.HasErrors) return;
    if (boundOps.Any(e => e.Kind != "Ops")) { Err("CMC011", fl.Tok, "loop bound expressions with calls or reads are unsupported"); return; }
    int startSite = Site(), endSite = Site(), checkSite = Site();
    var boundEvents = Coalesce(boundOps);
    boundEvents.Add(new Expected { Kind = "LoopBound", Site = startSite, Address = start });
    boundEvents.Add(new Expected { Kind = "LoopBound", Site = endSite, Address = end });
    var lastBound = ConsumeAll(state, index, boundEvents, "loop bound");
    if (lastBound == null) return;
    RequireClosedBefore(state, index, lastBound, "loop");
    if (reporter.HasErrors) return;

    var body = new BlockState { Block = fl.Body, Packets = PacketsForBlock(fl.Body) };
    ConsumeAtBodyEntry(body, new List<Expected> { new Expected { Kind = "LoopCheck", Site = checkSite, Guard = true, IterationVar = fl.LoopIndex } }, "loop entry check");
    if (reporter.HasErrors) return;
    ProcessBlock(body);
    if (reporter.HasErrors) return;
    if (NextPacket(body) != null) { Err("CMC011", NextPacket(body).Stmt.Tok, "extra unobserved trace packet in loop body"); return; }
    ConsumeAfterLoop(state, index, fl, new List<Expected> { new Expected { Kind = "LoopCheck", Site = checkSite, Guard = false, Iteration = end } }, "loop false exit");
  }

  // The entry observations of every iteration must be the first leaves of the
  // body's first packet, before any executable body statement.
  void ConsumeAtBodyEntry(BlockState body, List<Expected> events, string what) {
    var p = NextPacket(body);
    if (p == null) { Err("CMC011", body.Block.Tok, "missing " + what + " at loop body entry"); return; }
    for (int i = 0; i < p.Index; i++)
      if (!body.Block.Body[i].IsGhost) { Err("CMC011", body.Block.Body[i].Tok, what + " must precede every executable loop-body statement"); return; }
    foreach (var ev in events) {
      if (p.Consumed || p.Initial) { Err("CMC011", p.Stmt.Tok, "missing " + what + " at loop body entry"); return; }
      ConsumeOne(p, ev, what);
      if (reporter.HasErrors) return;
    }
  }

  // The exit observations must be the next packet after the loop, with no
  // executable statement in between, and nothing else in that packet's prefix.
  void ConsumeAfterLoop(BlockState state, int index, Statement loop, List<Expected> events, string what) {
    var exit = NextPacket(state);
    if (exit == null || exit.Index <= index) { Err("CMC011", loop.Tok, "missing " + what + " packet after the loop"); return; }
    for (int k = index + 1; k < exit.Index; k++)
      if (!state.Block.Body[k].IsGhost) { Err("CMC011", state.Block.Body[k].Tok, "executable statement between a loop and its " + what + " packet"); return; }
    if (exit.LeafIndex != 1) { Err("CMC011", exit.Stmt.Tok, what + " must begin its packet"); return; }
    foreach (var ev in events) {
      ConsumeOne(exit, ev, what);
      if (reporter.HasErrors) return;
    }
  }

  // while G { body }: every evaluation of G (each entry and the final exit)
  // records G's own events followed by Branch(site, G) at the start of the body
  // and once after the loop.
  void ProcessWhile(WhileStmt ws, BlockState state, int index) {
    if (ws.Guard == null || ws.Body == null) { Err("CMC011", ws.Tok, "nondeterministic or bodyless while loop"); return; }
    var guardEvents = new List<Expected>();
    EvalGuard(ws.Guard, guardEvents);
    if (reporter.HasErrors) return;
    guardEvents = Coalesce(guardEvents);
    guardEvents.Add(new Expected { Kind = "Branch", Site = Site(), Address = ws.Guard });
    var next = NextPacket(state);
    if (next != null && next.Index < index && !next.Consumed && next.LeafIndex < next.Leaves.Count) {
      Err("CMC011", next.Stmt.Tok, "observations before a while loop must be closed before it");
      return;
    }
    var body = new BlockState { Block = ws.Body, Packets = PacketsForBlock(ws.Body) };
    ConsumeAtBodyEntry(body, guardEvents, "while guard (entry)");
    if (reporter.HasErrors) return;
    ProcessBlock(body);
    if (reporter.HasErrors) return;
    if (NextPacket(body) != null) { Err("CMC011", NextPacket(body).Stmt.Tok, "extra unobserved trace packet in while body"); return; }
    ConsumeAfterLoop(state, index, ws, guardEvents, "while guard (exit)");
  }

  // ---------------------------------------------------------------- if

  void ProcessIf(IfStmt iff, BlockState state, int index) {
    if (iff.IsBindingGuard || iff.Guard == null) { Err("CMC012", iff.Tok, "binding or nondeterministic if-guards are unsupported"); return; }
    var events = new List<Expected>();
    EvalGuard(iff.Guard, events);
    if (reporter.HasErrors) return;
    events = Coalesce(events);
    events.Add(new Expected { Kind = "Branch", Site = Site(), Address = iff.Guard });
    var last = ConsumeAll(state, index, events, "if guard");
    if (last == null) return;
    RequireClosedBefore(state, index, last, "if");
    if (reporter.HasErrors) return;
    var thn = new BlockState { Block = iff.Thn, Packets = PacketsForBlock(iff.Thn) };
    ProcessBlock(thn);
    if (reporter.HasErrors) return;
    if (NextPacket(thn) != null) { Err("CMC012", NextPacket(thn).Stmt.Tok, "extra unobserved packet in then-branch"); return; }
    if (iff.Els is BlockStmt els) {
      var eb = new BlockState { Block = els, Packets = PacketsForBlock(els) };
      ProcessBlock(eb);
      if (reporter.HasErrors) return;
      if (NextPacket(eb) != null) Err("CMC012", NextPacket(eb).Stmt.Tok, "extra unobserved packet in else-branch");
    } else if (iff.Els != null) {
      Err("CMC012", iff.Els.Tok, "else branch must be a block");
    }
  }

  // `a || b` / `a && b` records Branch(site, a) after a's events; b's events,
  // if any, are a conditional on a.
  void EvalGuard(Expression e, List<Expected> events) {
    e = Strip(e);
    if (e is LiteralExpr lit && lit.Value is bool) return;
    if (e is UnaryOpExpr u && u.ResolvedOp == UnaryOpExpr.ResolvedOpcode.BoolNot) { EvalGuard(u.E, events); return; }
    if (e is BinaryExpr o && (o.ResolvedOp == BinaryExpr.ResolvedOpcode.Or || o.ResolvedOp == BinaryExpr.ResolvedOpcode.And)) {
      EvalGuard(o.E0, events);
      events.Add(new Expected { Kind = "Branch", Site = Site(), Address = o.E0 });
      var tail = new List<Expected>();
      EvalGuard(o.E1, tail);
      var tailEvents = Coalesce(tail);
      if (tailEvents.Count != 0)
        events.Add(new Expected { Kind = "Cond", Test = o.E0, TailWhenTrue = o.ResolvedOp == BinaryExpr.ResolvedOpcode.And, Tail = tailEvents });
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
      if (ev.Kind == "Ops" && result.Count > 0 && result[^1].Kind == "Ops") {
        var prev = result[^1];
        var sum = new int[7];
        for (int i = 0; i < 7; i++) sum[i] = prev.Ops[i] + ev.Ops[i];
        result[^1] = new Expected { Kind = "Ops", Ops = sum };
      } else result.Add(ev);
    }
    return result;
  }

  static readonly string[] DatatypeLeaves = {
    "KemSpec.Result", "KemSpec.FailureKind", "NativeCodec.DecodeResult", "NativeSampling.FeedResult", "NativeMlKem.Encapsulation"
  };

  static bool AdmittedLeafType(Microsoft.Dafny.Type t) {
    if (IsNumericType(t) || t.NormalizeExpand() is BoolType) return true;
    var sig = TypeSig(t);
    if (sig == AB || sig == AI || sig == AAI || sig == SK || sig == PK) return true;
    return DatatypeLeaves.Any(d => sig == d || sig.StartsWith(d + "<"));
  }

  // A public scalar: a literal, a non-ghost for-loop index, a declared-public input formal of the
  // current root, or an array length, through numeric conversions.
  bool IsPublicScalar(Expression e) {
    e = Strip(e);
    if (e is ConversionExpr c && IsNumericType(c.Type) && IsNumericType(c.E.Type)) return IsPublicScalar(c.E);
    if (e is LiteralExpr) return true;
    if (e is MemberSelectExpr ms && ms.MemberName == "Length" && IsArrayType(ms.Obj.Type)) return true;
    var v = AsVar(e);
    if (v == null || v.IsGhost) return false;
    if (loopIndices.Contains(v)) return true;
    return v is Formal f && current?.M != null && current.M.Ins.Contains(f) && current.Public.Contains(f.Name);
  }

  void EvalExpr(Expression e, List<Expected> events) {
    if (e == null) return;
    e = Strip(e);
    if (e is IdentifierExpr || e is AutoGhostIdentifierExpr || e is LiteralExpr) {
      var v = AsVar(e);
      if (v != null && v.IsGhost) { Err("CMC008", e.Tok, "executable expression reads the ghost variable " + v.Name); return; }
      if (!AdmittedLeafType(e.Type)) Err("CMC008", e.Tok, "unsupported executable leaf type " + TypeSig(e.Type));
      return;
    }
    if (e is ConversionExpr cv) {
      if (!(IsNumericType(cv.E.Type) && IsNumericType(cv.Type))) { Err("CMC008", cv.Tok, "unreviewed conversion from " + TypeSig(cv.E.Type) + " to " + TypeSig(cv.Type)); return; }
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
      if (IsComparison(b.ResolvedOp) || b.ResolvedOp == BinaryExpr.ResolvedOpcode.And || b.ResolvedOp == BinaryExpr.ResolvedOpcode.Or) {
        Err("CMC008", b.Tok, "comparisons and short-circuit operators are only admitted in branch guards");
        return;
      }
      if (!IsArithmetic(b.ResolvedOp)) { Err("CMC008", b.Tok, "unsupported runtime binary operation " + b.ResolvedOp); return; }
      if (!IsNumericType(b.E0.Type) || !IsNumericType(b.E1.Type) || !IsNumericType(b.Type)) { Err("CMC008", b.Tok, "non-numeric runtime operation operand"); return; }
      // The generated Java's runtime helpers for these operations are not payload-free in general:
      // bv8/bv16/bv32 shifts (dafny.Helpers.bvNShift*) branch on the payload sign, and Euclidean
      // division/modulus branch on operand signs. Admit only bv64 shifts by a literal distance and
      // division/modulus of public scalars (the forms NativeMlKem.Select and ExpandMatrix use).
      // Executable function calls are rejected outright (CMC008), so no helper can hide either form.
      if (b.ResolvedOp == BinaryExpr.ResolvedOpcode.LeftShift || b.ResolvedOp == BinaryExpr.ResolvedOpcode.RightShift) {
        if (TypeSig(b.Type) != "bv64" || TypeSig(b.E0.Type) != "bv64" || !TryInt(b.E1, out _)) {
          Err("CMC016", b.Tok, "payload-sensitive runtime shift: only a bv64 shift by a literal distance is admitted (got " + TypeSig(b.Type) + ")");
          return;
        }
      }
      if (b.ResolvedOp == BinaryExpr.ResolvedOpcode.Div || b.ResolvedOp == BinaryExpr.ResolvedOpcode.Mod) {
        if (!IsPublicScalar(b.E0) || !IsPublicScalar(b.E1)) {
          Err("CMC016", b.Tok, "payload-sensitive runtime division/modulus: both operands must be public scalars");
          return;
        }
      }
      EvalExpr(b.E0, events);
      EvalExpr(b.E1, events);
      events.Add(new Expected { Kind = "Ops", Ops = OpCounts(b.ResolvedOp) });
      return;
    }
    if (e is SeqSelectExpr sel && sel.SelectOne) {
      if (!IsArrayType(sel.Seq.Type)) { Err("CMC008", sel.Seq.Tok, "element read must target a rank-one array"); return; }
      var role = RoleOf(sel.Seq);
      if (role < 0) { Err("CMC010", sel.Seq.Tok, "array read has no registered role identity"); return; }
      EvalExpr(sel.E0, events);
      events.Add(new Expected { Kind = "Read", Site = Site(), Role = role, Address = sel.E0 });
      return;
    }
    if (e is MemberSelectExpr ms) {
      var obj = Strip(ms.Obj);
      bool plainObject = (AsVar(obj) is IVariable ov && !ov.IsGhost) || obj is ThisExpr ||
                         (obj is MemberSelectExpr inner && inner.Member is ConstantField && !inner.Member.IsGhost);
      if (ms.MemberName == "Length" && IsArrayType(ms.Obj.Type)) { EvalExpr(ms.Obj, events); return; }
      if ((ms.Member is DatatypeDiscriminator || ms.Member is DatatypeDestructor) && AsVar(obj) is IVariable dv && !dv.IsGhost &&
          DatatypeLeaves.Any(d => TypeSig(dv.Type) == d || TypeSig(dv.Type).StartsWith(d + "<"))) return;
      if (ms.Member is ConstantField cf && !cf.IsGhost && plainObject && (TypeSig(obj.Type) == SK || TypeSig(obj.Type) == PK)) {
        if (obj is MemberSelectExpr) EvalExpr(obj, events);
        return;
      }
      Err("CMC008", e.Tok, "unsupported executable member/field expression " + ms.MemberName);
      return;
    }
    if (e is DatatypeValue dtv) {
      var dt = dtv.Ctor.EnclosingDatatype.FullName;
      if (!DatatypeLeaves.Contains(dt)) { Err("CMC008", e.Tok, "unsupported datatype value " + dt); return; }
      foreach (var a in dtv.Arguments) EvalExpr(a, events);
      return;
    }
    if (e is ITEExpr ite) {
      var testEvents = new List<Expected>();
      EvalGuard(ite.Test, testEvents);
      var thn = new List<Expected>();
      var els = new List<Expected>();
      EvalExpr(ite.Thn, thn);
      EvalExpr(ite.Els, els);
      if (reporter.HasErrors) return;
      events.AddRange(Coalesce(testEvents));
      events.Add(new Expected { Kind = "Branch", Site = Site(), Address = ite.Test });
      events.Add(new Expected { Kind = "Ite", Test = ite.Test, Thn = Coalesce(thn), Els = Coalesce(els) });
      return;
    }
    if (e is FunctionCallExpr || e is ApplySuffix) {
      var fc = DirectCall(e);
      if (fc != null && markers.Values.Any(x => ReferenceEquals(x, fc.Function)))
        Err("CMC008", e.Tok, "SourceTrace marker used in an executable expression");
      else
        Err("CMC008", e.Tok, "unregistered executable function call " + (fc?.Function?.FullName ?? "<unresolved>"));
      return;
    }
    Err("CMC008", e.Tok, "unsupported executable expression " + e.GetType().Name);
  }

  // ------------------------------------------------------- leaf matching

  void ConsumeOne(TracePacket p, Expected ev, string what) {
    lastArgs = new List<Expression>();
    var where = p.Stmt?.Tok ?? current.M?.Tok;
    if (p.LeafIndex >= p.Leaves.Count) {
      Err(ev.Kind is "Child" or "Exact" ? "CMC005" : "CMC004", where, "missing " + ev.Kind + " observation in " + what);
      return;
    }
    var leaf = p.Leaves[p.LeafIndex];
    if (ev.Kind == "Child") {
      if (!ReferenceEquals(AsVar(leaf), ev.ChildLocal)) Err("CMC005", leaf.Tok, "expected the exact actual child trace local");
      else p.LeafIndex++;
      return;
    }
    if (ev.Kind == "Exact") {
      var c = DirectCall(leaf);
      if (c == null || ev.ExactFn == null || !ReferenceEquals(c.Function, ev.ExactFn) || c.Args.Count != 0)
        Err("CMC006", leaf.Tok, "expected exactly " + (ev.ExactFn?.Name ?? "?") + "() immediately after the Call event");
      else p.LeafIndex++;
      return;
    }
    if (ev.Kind == "Cond" || ev.Kind == "Ite") {
      if (Strip(leaf) is not ITEExpr ci || !TypedEq(ev.Test, ci.Test)) {
        Err("CMC012", leaf.Tok, (ev.Kind == "Cond" ? "short-circuit work" : "if-expression arms") + " must be recorded as a conditional on the exact test");
        return;
      }
      List<Expected> thnEvents, elsEvents;
      if (ev.Kind == "Cond") {
        thnEvents = ev.TailWhenTrue ? ev.Tail : new List<Expected>();
        elsEvents = ev.TailWhenTrue ? new List<Expected>() : ev.Tail;
      } else { thnEvents = ev.Thn; elsEvents = ev.Els; }
      foreach (var (branch, list) in new[] { (ci.Thn, thnEvents), (ci.Els, elsEvents) }) {
        var sub = new TracePacket { Stmt = p.Stmt, Leaves = IsEmptySeq(branch) ? new List<Expression>() : ConcatLeaves(branch).ToList(), LeafIndex = 0 };
        foreach (var t in list) {
          ConsumeOne(sub, t, what + " (conditional arm)");
          if (reporter.HasErrors) return;
        }
        if (!sub.Consumed) { Err("CMC012", leaf.Tok, "conditional arm records observations the actual arm does not perform"); return; }
      }
      p.LeafIndex++;
      return;
    }
    var call = DirectCall(leaf);
    if (call == null || call.Function == null) { Err("CMC004", leaf.Tok, "trace packet leaf is not an exact SourceTrace marker"); return; }
    if (!markers.TryGetValue(ev.Kind, out var expectedMarker) || !ReferenceEquals(call.Function, expectedMarker)) {
      Err("CMC004", leaf.Tok, "trace packet event order mismatch: expected " + ev.Kind);
      return;
    }
    Expression A(int k) => call.Args[k];
    for (int k = 0; k < call.Args.Count; k++) lastArgs.Add(A(k));
    switch (ev.Kind) {
      case "Call":
        if (call.Args.Count != 3 || !TryInt(A(0), out var site) || site != ev.Site || !TryInt(A(1), out var target) || target != ev.Target ||
            !TryInt(A(2), out var arity) || arity != ev.Arity) {
          Err("CMC005", call.Tok, "Call event does not match the exact actual callsite/target/arity (want " + ev.Site + "," + ev.Target + "," + ev.Arity + ")");
          return;
        }
        break;
      case "Read":
      case "Write":
        if (call.Args.Count != 3 || !TryInt(A(0), out var rsite) || rsite != ev.Site || !TryInt(A(1), out var role) || role != ev.Role) {
          Err("CMC010", call.Tok, ev.Kind + " event site/role does not match the actual access (want " + ev.Site + "," + ev.Role + ")");
          return;
        }
        if (!BoundEq(ev.Address, A(2))) { Err("CMC007", call.Args[2].Tok, ev.Kind + " address is not typed-identical to the actual index expression"); return; }
        break;
      case "Alloc":
        if (call.Args.Count != 2 || !TryInt(A(0), out var asite) || asite != ev.Site || !BoundEq(ev.Address, A(1))) {
          Err("CMC010", call.Tok, "Alloc event does not match the actual allocation size/site (want site " + ev.Site + ")");
          return;
        }
        break;
      case "LoopBound":
        if (call.Args.Count != 2 || !TryInt(A(0), out var bsite) || bsite != ev.Site || !BoundEq(ev.Address, A(1))) {
          Err("CMC011", call.Tok, "LoopBound event does not match the actual loop bound/site (want site " + ev.Site + ")");
          return;
        }
        break;
      case "LoopCheck": {
        if (call.Args.Count != 3) { Err("CMC011", call.Tok, "LoopCheck must retain its exact three fields"); return; }
        bool iterOk = ev.IterationVar != null ? BoundEqVar(ev.IterationVar, A(2)) : BoundEq(ev.Iteration, A(2));
        if (!TryInt(A(0), out var csite) || csite != ev.Site || Strip(A(1)) is not LiteralExpr g || g.Value is not bool gv || gv != ev.Guard || !iterOk) {
          Err("CMC011", call.Tok, "LoopCheck event does not match the actual guard/iteration/site (want site " + ev.Site + ")");
          return;
        }
        break;
      }
      case "Ops":
        if (call.Args.Count != 7) { Err("CMC004", call.Tok, "Ops event must have exactly seven counts"); return; }
        for (int i = 0; i < 7; i++)
          if (!TryInt(A(i), out var count) || count != ev.Ops[i]) {
            Err("CMC004", call.Args[i].Tok, "Ops count does not match the actual executable operations at family " + i + " (want " + string.Join(",", ev.Ops) + ")");
            return;
          }
        break;
      case "Branch":
        if (call.Args.Count != 2 || !TryInt(A(0), out var brsite) || brsite != ev.Site || !TypedEq(ev.Address, A(1))) {
          Err("CMC012", call.Tok, "Branch event does not match the actual guard/site (want site " + ev.Site + ")");
          return;
        }
        break;
      default:
        Err("CMC004", leaf.Tok, "unsupported trace event kind " + ev.Kind);
        return;
    }
    p.LeafIndex++;
  }
}
