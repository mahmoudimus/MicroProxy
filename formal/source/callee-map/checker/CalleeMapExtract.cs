using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Text.Json;
using Microsoft.Dafny;
using Microsoft.Dafny.Plugins;

// Resolved-AST extractor for the joint callee map.  It does not decide any
// policy: it reports, for the configured modules, every executable root that
// carries a trace (traced methods, ghost-trace tuple functions, untraced roots
// with a sibling `<Name>Trace` function, constructors publishing a ghost trace
// field, constructors without one whose class has a module-level ghost
// `<Class>InitTrace()`) and every Call marker occurrence with the callee the occurrence is
// bound to in the resolved program.  callee_map.py applies the namespace,
// collision and drift policy to that JSON.  The binding rules are syntactic
// over Dafny's own resolved AST (no lexing or regexes):
//
//   Call(..) + x            x a local defined by a call statement   -> call-output
//   Call(..) + s.f          s defined by `new C(..)`, f a ghost field -> constructor-field
//   Call(..) + G(..)        G the trace function of a root            -> trace-function
//                            (a constructor's `<Class>InitTrace` counts: bound by convention)
// A root's arity counts its non-ghost formals only (SourceTrace convention).
//   Call(..) + F(..).1      F an executable ghost-trace tuple function -> tuple-trace
//   Call(..) + Ev(.., F(..), ..) exactly one executable call of the
//                            marker's arity inside the next event       -> argument
//   Call(..) + G(..)        G any other ghost function                 -> summary (id only)
//   Call(..) + Ev(..)       any other event                            -> inline  (id only)
//   Call(..) last in chain   statement form: the next append to the same
//                            variable in the same block is used; otherwise chain-end
//
// This is trusted reviewed tooling, not a semantics of Dafny.  Environment:
//   CALLEE_MAP_MODULES   comma-separated exact module names to extract
//   CALLEE_MAP_MARKERS   comma-separated full names of Call marker functions
//   CALLEE_MAP_EVENTS    comma-separated full-name prefixes of event functions
//   CALLEE_MAP_ROOTS     optional `Module:Name|Name;Module2:...` root filters
//   CALLEE_MAP_CALL_TAG  integer tag that opens an encoded Call event (1, HKDF 13)
//   CALLEE_MAP_CALL_CTORS comma-separated full names of datatype constructors that
//                        denote a Call observation (may be empty)
//   CALLEE_MAP_OUT       output JSON path
//
// Besides marker occurrences it reports every Call observation written without
// a marker (`raw_calls`): a construction of a configured Call constructor (for
// example `O.Call(..)`, also inside `O.Encode(..)`) anywhere, or a sequence
// display of ints whose first element folds to the Call tag (`[1, s, t, a]`)
// in a trace position (see TracePos).  It scans every non-lemma member of every
// resolved module except the markers and the vocabulary module that declares the
// constructors.  Policy rejects them all.
public sealed class CalleeMapExtractConfiguration : PluginConfiguration {
  public override Rewriter[] GetRewriters(ErrorReporter reporter) =>
    new Rewriter[] { new CalleeMapExtractRewriter(reporter) };
}

public sealed class CalleeMapExtractRewriter : Rewriter {
  readonly ErrorReporter reporter;
  HashSet<string> markerNames;
  List<string> eventPrefixes;

  public CalleeMapExtractRewriter(ErrorReporter reporter) : base(reporter) { this.reporter = reporter; }

  void Err(IOrigin tok, string msg) => reporter.Error(MessageSource.Rewriter, tok ?? Token.NoToken, "CALLEE-MAP: " + msg);

  static List<string> EnvList(string name) =>
    (Environment.GetEnvironmentVariable(name) ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

  // ------------------------------------------------------------ expressions

  static Expression Unwrap(Expression e) {
    while (e is ConcreteSyntaxExpression cse && cse.ResolvedExpression != null && !ReferenceEquals(cse.ResolvedExpression, e))
      e = cse.ResolvedExpression;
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

  static FunctionCallExpr DirectCall(Expression e) {
    e = Strip(e);
    if (e is FunctionCallExpr fc) return fc;
    return null;
  }

  static bool IsConcat(Expression e) => Strip(e) is BinaryExpr b && b.ResolvedOp == BinaryExpr.ResolvedOpcode.Concat;

  static List<Expression> ConcatLeaves(Expression e) {
    e = Strip(e);
    if (e is BinaryExpr b && b.ResolvedOp == BinaryExpr.ResolvedOpcode.Concat) {
      var l = ConcatLeaves(b.E0); l.AddRange(ConcatLeaves(b.E1)); return l;
    }
    return new List<Expression> { e };
  }

  static bool TryInt(Expression e, out BigInteger value) {
    e = Strip(e);
    if (e is ConversionExpr cv) return TryInt(cv.E, out value);
    if (e is LiteralExpr lit && lit.Value is BigInteger big) { value = big; return true; }
    if (e is NegationExpression neg && TryInt(neg.E, out var inner)) { value = -inner; return true; }
    if (e is UnaryOpExpr u && u.ResolvedOp == UnaryOpExpr.ResolvedOpcode.BVNot) { value = 0; return false; }
    value = 0; return false;
  }

  static bool TryConst(Expression e, out BigInteger value) {
    if (TryInt(e, out value)) return true;
    e = Strip(e);
    if (e is BinaryExpr b && TryConst(b.E0, out var l) && TryConst(b.E1, out var r)) {
      switch (b.ResolvedOp) {
        case BinaryExpr.ResolvedOpcode.Add: value = l + r; return true;
        case BinaryExpr.ResolvedOpcode.Sub: value = l - r; return true;
        case BinaryExpr.ResolvedOpcode.Mul: value = l * r; return true;
      }
    }
    if (e is ITEExpr ite && TryConst(ite.Thn, out var t) && TryConst(ite.Els, out var f) && t == f) { value = t; return true; }
    value = 0; return false;
  }

  // `Datatype.Ctor` (Dafny's own DatatypeCtor.FullName carries a '#' prefix).
  static string CtorName(DatatypeCtor c) => c.EnclosingDatatype.FullName + "." + c.Name;

  static IEnumerable<Expression> AllExpressions(Expression root, HashSet<Expression> seen) {
    var stack = new Stack<Expression>();
    if (root != null) stack.Push(root);
    while (stack.Count > 0) {
      var e = stack.Pop();
      if (e == null || !seen.Add(e)) continue;
      yield return e;
      if (e is ConcreteSyntaxExpression cse && cse.ResolvedExpression != null) stack.Push(cse.ResolvedExpression);
      foreach (var sub in e.SubExpressions) stack.Push(sub);
    }
  }

  // ------------------------------------------------------------ raw Call spellings
  //
  // Constructor rule: a construction of a configured Call constructor anywhere in a
  // scanned member.  Literal rule: an int sequence display whose first element
  // folds to the Call tag in a trace position.  Trace positions are the leaves of
  // every concatenation chain that contains a marker or event call, the right-hand
  // side of every assignment to a ghost seq<int> variable or field, and, closing
  // over them, the result positions of every function called in a trace position
  // (`.1` of ghost-trace tuple functions included) through ITE, match, let, slices,
  // statement expressions and the expression definitions of method locals.

  readonly HashSet<(Function, bool)> rawQueued = new();
  readonly Queue<(Function fn, bool component1)> rawQueue = new();
  HashSet<ModuleDefinition> vocabularyModules;

  bool InVocabulary(Function f) =>
    f.EnclosingClass?.EnclosingModuleDefinition is ModuleDefinition md && vocabularyModules.Contains(md);

  void RawEnqueue(Function f, bool component1) {
    if (f == null || f.Body == null || markerNames.Contains(f.FullName) || InVocabulary(f)) return;
    if (rawQueued.Add((f, component1))) rawQueue.Enqueue((f, component1));
  }

  void RecordRaw(Expression e, string kind, string detail, string module, string enclosing) {
    var loc = Loc(e.Tok);
    if (!seenRaw.Add(loc + "|" + kind)) return;
    rawCalls.Add(new Dictionary<string, object> {
      ["module"] = module, ["enclosing"] = enclosing, ["kind"] = kind, ["detail"] = detail, ["location"] = loc });
  }

  void TracePos(Expression e, bool component1, Context ctx, Dictionary<IVariable, Expression> lets,
                HashSet<Expression> seen, string module, string enclosing) {
    e = Strip(e);
    if (e == null || !seen.Add(e)) return;
    void Go(Expression x, bool c1) => TracePos(x, c1, ctx, lets, seen, module, enclosing);
    if (!component1 && IsConcat(e)) { foreach (var l in ConcatLeaves(e)) Go(l, false); return; }
    switch (e) {
      case SeqDisplayExpr sd:
        if (!component1 && sd.Elements.Count > 0 && TryConst(sd.Elements[0], out var first) && first == callTag)
          RecordRaw(e, "literal", "[" + callTag + ", ..] of length " + sd.Elements.Count, module, enclosing);
        return;
      case DatatypeValue dv when component1:
        if (dv.Ctor?.EnclosingDatatype is TupleTypeDecl && dv.Arguments.Count == 2) Go(dv.Arguments[1], false);
        return;
      case ITEExpr ite: Go(ite.Thn, component1); Go(ite.Els, component1); return;
      case MatchExpr me: foreach (var c in me.Cases) Go(c.Body, component1); return;
      case NestedMatchExpr nme: foreach (var c in nme.Cases) Go(c.Body, component1); return;
      case LetExpr le: {
        var inner = new Dictionary<IVariable, Expression>(lets, ReferenceEqualityComparer.Instance);
        if (le.Exact)
          for (int i = 0; i < le.LHSs.Count && i < le.RHSs.Count; i++)
            if (le.LHSs[i].Var != null) inner[le.LHSs[i].Var] = le.RHSs[i];
        TracePos(le.Body, component1, ctx, inner, seen, module, enclosing);
        return;
      }
      case StmtExpr se: Go(se.E, component1); return;
      case SeqSelectExpr ss when !ss.SelectOne && !component1: Go(ss.Seq, false); return;
      case SeqUpdateExpr su when !component1: Go(su.Seq, false); return;
      case MemberSelectExpr ms when !component1 && ms.MemberName == "1": Go(ms.Obj, true); return;
      case FunctionCallExpr fc: RawEnqueue(fc.Function, component1); return;
    }
    var v = AsVar(e);
    if (v == null) return;
    if (lets.TryGetValue(v, out var rhs)) Go(rhs, component1);
    if (ctx != null && ctx.ExprDefs.TryGetValue(v, out var defs)) foreach (var d in defs) Go(d, component1);
  }

  bool IsTraceChain(Expression e) => IsConcat(e) && ConcatLeaves(e).Any(l => IsCallMarker(l) || IsEvent(l));

  void ScanRaw(MemberDecl member, string module) {
    var exprs = new List<Expression>();
    Context ctx = null;
    var ghostAssigned = new List<Expression>();
    if (member is Method m) {
      exprs.AddRange(m.Req.Select(x => x.E)); exprs.AddRange(m.Ens.Select(x => x.E));
      if (m.Body != null) {
        ctx = new Context { Module = module, Enclosing = m.FullName };
        CollectDefs(m.Body, ctx);
        foreach (var st in Walk(m.Body)) {
          exprs.AddRange(st.SubExpressions);
          if (st is NestedMatchStmt nm) exprs.Add(nm.Source);
          List<Expression> lhss = null; List<AssignmentRhs> rhss = null;
          if (st is AssignStatement a) { lhss = a.Lhss; rhss = a.Rhss; }
          else if (st is SingleAssignStmt sa) { lhss = new() { sa.Lhs }; rhss = new() { sa.Rhs }; }
          if (lhss == null) continue;
          for (int i = 0; i < lhss.Count && i < rhss.Count; i++) {
            var l = Strip(lhss[i]);
            bool ghostTrace = (AsVar(l) is IVariable lv && lv.IsGhost && IsTraceSeq(lv.Type))
              || (l is MemberSelectExpr lms && lms.Member is Field lf && lf.IsGhost && IsTraceSeq(lf.Type));
            if (ghostTrace && rhss[i] is ExprRhs er) ghostAssigned.Add(er.Expr);
          }
        }
      }
    } else if (member is Function f) {
      exprs.AddRange(f.Req.Select(x => x.E)); exprs.AddRange(f.Ens.Select(x => x.E));
      if (f.Body != null) exprs.Add(f.Body);
      if (rootsByTraceFn.ContainsKey(f.FullName)) RawEnqueue(f, false);
      if (!f.IsGhost && IsGhostTraceTuple(f)) RawEnqueue(f, true);
    } else return;
    var seen = new HashSet<Expression>(ReferenceEqualityComparer.Instance);
    var chains = new List<Expression>();
    foreach (var root in exprs)
      foreach (var e in AllExpressions(root, seen)) {
        if (e is DatatypeValue dv && dv.Ctor != null && callCtorNames.Contains(CtorName(dv.Ctor)))
          RecordRaw(e, "constructor", CtorName(dv.Ctor), module, member.FullName);
        if (IsTraceChain(e)) chains.Add(e);
      }
    if (member is Function ff && ff.Body != null && chains.Count > 0 && IsTraceSeq(ff.ResultType)) RawEnqueue(ff, false);
    var posSeen = new HashSet<Expression>(ReferenceEqualityComparer.Instance);
    var none = new Dictionary<IVariable, Expression>(ReferenceEqualityComparer.Instance);
    foreach (var c in chains.Concat(ghostAssigned)) TracePos(c, false, ctx, none, posSeen, module, member.FullName);
  }

  void DrainRaw() {
    while (rawQueue.Count > 0) {
      var (f, c1) = rawQueue.Dequeue();
      var md = f.EnclosingClass?.EnclosingModuleDefinition;
      TracePos(f.Body, c1, null, new Dictionary<IVariable, Expression>(ReferenceEqualityComparer.Instance),
               new HashSet<Expression>(ReferenceEqualityComparer.Instance), md?.Name ?? "", f.FullName);
    }
  }

  bool IsCallMarker(Expression e) {
    var fc = DirectCall(e);
    return fc != null && fc.Function != null && markerNames.Contains(fc.Function.FullName);
  }

  bool IsEvent(Expression e) {
    var fc = DirectCall(e);
    return fc != null && fc.Function != null && eventPrefixes.Any(p => fc.Function.FullName.StartsWith(p, StringComparison.Ordinal));
  }

  static string Loc(IOrigin tok) {
    var t = tok?.StartToken ?? tok;
    var path = t?.Filepath ?? "";
    if (string.IsNullOrEmpty(path) && t?.Uri != null && t.Uri.IsFile) path = t.Uri.LocalPath;
    return Path.GetFileName(path) + ":" + (t?.line ?? 0) + ":" + (t?.col ?? 0);
  }

  // ------------------------------------------------------------ roots

  sealed class RootInfo {
    public string Name, Module, Kind, TraceFunction, TraceBinding;
    public int Arity;
    public MemberDecl Decl;
  }

  readonly List<RootInfo> roots = new();
  readonly Dictionary<MemberDecl, RootInfo> rootByDecl = new(ReferenceEqualityComparer.Instance);
  readonly Dictionary<string, List<RootInfo>> rootsByTraceFn = new();
  readonly List<Dictionary<string, object>> untracedExecutables = new();
  readonly List<Dictionary<string, object>> occurrences = new();
  readonly HashSet<string> seenMarkers = new();
  readonly List<Dictionary<string, object>> rawCalls = new();
  readonly HashSet<string> seenRaw = new();
  HashSet<string> callCtorNames;
  BigInteger callTag;

  static bool IsTraceSeq(Microsoft.Dafny.Type t) {
    t = t.NormalizeExpand();
    return t is SeqType st && st.Arg.NormalizeExpand() is IntType;
  }

  static bool IsGhostTraceTuple(Function f) {
    if (f.ResultType.NormalizeExpand() is UserDefinedType ud && ud.ResolvedClass is TupleTypeDecl tt && tt.Dims == 2) {
      var g = tt.ArgumentGhostness;
      return g.Count == 2 && !g[0] && g[1] && ud.TypeArgs.Count == 2 && IsTraceSeq(ud.TypeArgs[1]);
    }
    return false;
  }

  static string EqRhsTraceFn(Expression ens, Func<Expression, bool> lhsOk, out bool inline) {
    inline = false;
    var e = Strip(ens);
    if (e is not BinaryExpr b || (b.ResolvedOp != BinaryExpr.ResolvedOpcode.SeqEq && b.ResolvedOp != BinaryExpr.ResolvedOpcode.EqCommon)) return null;
    if (!lhsOk(b.E0)) return null;
    var fc = DirectCall(b.E1);
    if (fc != null && fc.Function != null && fc.Function.IsGhost && IsTraceSeq(fc.Function.ResultType)) return fc.Function.FullName;
    inline = true;
    return null;
  }

  void CollectRoots(ModuleDefinition module, HashSet<string> filter) {
    foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>()) {
      var ghostFns = td.Members.OfType<Function>().Where(f => f.IsGhost).ToDictionary(f => f.Name, f => f);
      Dictionary<string, Function> moduleGhost = module.TopLevelDecls.OfType<DefaultClassDecl>()
        .SelectMany(d => d.Members.OfType<Function>()).Where(f => f.IsGhost).GroupBy(f => f.Name).ToDictionary(g => g.Key, g => g.First());
      Function Sibling(string name) =>
        ghostFns.TryGetValue(name + "Trace", out var s) ? s : moduleGhost.TryGetValue(name + "Trace", out var m) ? m : null;

      foreach (var member in td.Members) {
        RootInfo r = null;
        if (member is Method m && !m.IsGhost && !m.IsLemmaLike) {
          var traceOut = m.Outs.Where(o => o.IsGhost && o.Name == "trace" && IsTraceSeq(o.Type)).ToList();
          if (m is Constructor) {
            string tf = null; bool inl = false;
            foreach (var en in m.Ens) {
              tf = EqRhsTraceFn(en.E, l => Strip(l) is MemberSelectExpr ms && ms.Member is Field fld && fld.IsGhost && IsTraceSeq(fld.Type), out inl);
              if (tf != null) break;
            }
            if (tf != null) r = new RootInfo { Kind = "constructor", TraceFunction = tf, TraceBinding = "ensures" };
            // A constructor without a ghost trace field (NativeMlKem's key classes): its trace function is
            // the module-level ghost function `<Class>InitTrace`, which the caller appends after
            // Call(site,id,arity). Dafny cannot state it (a constructor has no outputs); the component's
            // coverage checker derives it from the constructor body. Bound by convention, like an
            // untraced method's `<Name>Trace` sibling.
            else if (moduleGhost.TryGetValue(td.Name + "InitTrace", out var init) && IsTraceSeq(init.ResultType) && init.Ins.Count == 0)
              r = new RootInfo { Kind = "untraced-constructor", TraceFunction = init.FullName, TraceBinding = "convention" };
          } else if (traceOut.Count == 1) {
            string tf = null; bool anyInline = false;
            foreach (var en in m.Ens) {
              var cand = EqRhsTraceFn(en.E, l => ReferenceEquals(AsVar(l), traceOut[0]), out var inl);
              anyInline |= inl;
              if (cand != null) { tf = cand; break; }
            }
            r = new RootInfo { Kind = "traced-method", TraceFunction = tf, TraceBinding = tf != null ? "ensures" : anyInline ? "inline" : "none" };
          } else {
            var s = Sibling(m.Name);
            if (s != null) r = new RootInfo { Kind = "untraced-method", TraceFunction = s.FullName, TraceBinding = "convention" };
          }
          if (r != null) r.Arity = m.Ins.Count(i => !i.IsGhost);
        } else if (member is Function f && !f.IsGhost) {
          if (IsGhostTraceTuple(f)) {
            string tf = null; bool anyInline = false;
            foreach (var en in f.Ens) {
              var cand = EqRhsTraceFn(en.E, l => Strip(l) is MemberSelectExpr ms && ms.MemberName == "1" && DirectCall(ms.Obj)?.Function == f, out var inl);
              anyInline |= inl;
              if (cand != null) { tf = cand; break; }
            }
            r = new RootInfo { Kind = "traced-function", TraceFunction = tf, TraceBinding = tf != null ? "ensures" : anyInline ? "inline" : "none" };
          } else {
            var s = Sibling(f.Name);
            if (s != null) r = new RootInfo { Kind = "untraced-function", TraceFunction = s.FullName, TraceBinding = "convention" };
          }
          if (r != null) r.Arity = f.Ins.Count(i => !i.IsGhost);
        }
        bool executable = (member is Method em && !em.IsGhost && !em.IsLemmaLike) || (member is Function ef && !ef.IsGhost);
        if (r != null && filter != null && !filter.Contains(member.Name)) r = null;
        if (r == null) {
          if (executable)
            untracedExecutables.Add(new Dictionary<string, object> {
              ["module"] = module.Name, ["name"] = member.FullName,
              ["kind"] = member is Method ? (member is Constructor ? "constructor" : "method") : "function" });
          continue;
        }
        r.Name = member.FullName; r.Module = module.Name; r.Decl = member;
        roots.Add(r); rootByDecl[member] = r;
        if (r.TraceFunction != null) {
          if (!rootsByTraceFn.TryGetValue(r.TraceFunction, out var lst)) rootsByTraceFn[r.TraceFunction] = lst = new();
          lst.Add(r);
        }
      }
    }
  }

  // ------------------------------------------------------------ bindings

  sealed class Context {
    public string Module, Enclosing, Part;
    public Dictionary<IVariable, List<MemberDecl>> CallDefs = new(ReferenceEqualityComparer.Instance);
    public Dictionary<IVariable, List<MemberDecl>> NewDefs = new(ReferenceEqualityComparer.Instance);
    public Dictionary<IVariable, int> OtherDefs = new(ReferenceEqualityComparer.Instance);
    public Dictionary<IVariable, List<Expression>> ExprDefs = new(ReferenceEqualityComparer.Instance);
  }

  // `.1` of an executable ghost-trace tuple function call, directly or through
  // a local whose every definition is such a call of the same function.
  Function TupleTraceCallee(MemberSelectExpr sel, Context ctx, out bool viaLocal) {
    viaLocal = false;
    if (sel.MemberName != "1") return null;
    if (DirectCall(sel.Obj) is FunctionCallExpr tfc && tfc.Function != null && !tfc.Function.IsGhost && IsGhostTraceTuple(tfc.Function))
      return tfc.Function;
    if (AsVar(sel.Obj) is IVariable lv && ctx.ExprDefs.TryGetValue(lv, out var rhss) && rhss.Count > 0 && !ctx.CallDefs.ContainsKey(lv) && !ctx.NewDefs.ContainsKey(lv)) {
      var fns = rhss.Select(r => DirectCall(r)?.Function).ToList();
      if (fns.All(f => f != null && !f.IsGhost && IsGhostTraceTuple(f)) && fns.Distinct().Count() == 1) { viaLocal = true; return fns[0]; }
    }
    return null;
  }

  Dictionary<string, object> Classify(Expression leaf, int arity, Context ctx) {
    var res = new Dictionary<string, object>();
    var e = Strip(leaf);
    var v = AsVar(e);
    if (v != null) {
      if (ctx.CallDefs.TryGetValue(v, out var ms) && ms.Count > 0 && !ctx.OtherDefs.ContainsKey(v)) {
        var names = ms.Select(x => x.FullName).Distinct().ToList();
        res["kind"] = "call-output"; res["callees"] = names; return res;
      }
      res["kind"] = "local-other"; res["detail"] = v.Name; return res;
    }
    if (e is MemberSelectExpr sel) {
      if (TupleTraceCallee(sel, ctx, out var viaLocal) is Function tf) {
        res["kind"] = "tuple-trace"; res["callees"] = new List<string> { tf.FullName };
        if (viaLocal) res["detail"] = "local";
        return res;
      }
      if (sel.Member is Field fld && fld.IsGhost && AsVar(sel.Obj) is IVariable ov && ctx.NewDefs.TryGetValue(ov, out var ctors)) {
        res["kind"] = "constructor-field"; res["callees"] = ctors.Select(x => x.FullName).Distinct().ToList(); res["detail"] = fld.Name; return res;
      }
      res["kind"] = "other"; res["detail"] = "member " + sel.MemberName; return res;
    }
    var fc = DirectCall(e);
    if (fc != null && fc.Function != null) {
      if (IsEvent(e)) {
        var inner = fc.Args.SelectMany(a => Strip(a).DescendantsAndSelf).Select(x => Strip(x)).OfType<FunctionCallExpr>()
          .Where(c => c.Function != null && !c.Function.IsGhost && c.Args.Count == arity).Select(c => c.Function.FullName).Distinct().ToList();
        if (inner.Count == 1) { res["kind"] = "argument"; res["callees"] = inner; res["detail"] = fc.Function.Name; return res; }
        res["kind"] = "inline"; res["detail"] = fc.Function.Name; return res;
      }
      if (fc.Function.IsGhost && rootsByTraceFn.TryGetValue(fc.Function.FullName, out var rs)) {
        res["kind"] = "trace-function"; res["callees"] = rs.Select(r => r.Name).ToList(); res["detail"] = fc.Function.FullName; return res;
      }
      if (fc.Function.IsGhost) { res["kind"] = "summary"; res["detail"] = fc.Function.FullName; return res; }
      res["kind"] = "other"; res["detail"] = "executable " + fc.Function.FullName; return res;
    }
    if (e is SeqDisplayExpr sd && sd.Elements.Count == 0) { res["kind"] = "other"; res["detail"] = "empty"; return res; }
    res["kind"] = "other"; res["detail"] = e.GetType().Name; return res;
  }

  void Record(FunctionCallExpr marker, Dictionary<string, object> binding, Context ctx) {
    var key = Loc(marker.Tok) + "|" + ctx.Part;
    if (!seenMarkers.Add(key)) return;
    var o = new Dictionary<string, object> {
      ["module"] = ctx.Module, ["enclosing"] = ctx.Enclosing, ["part"] = ctx.Part,
      ["marker"] = marker.Function.FullName, ["location"] = Loc(marker.Tok)
    };
    var names = new[] { "site", "target", "arity" };
    for (int i = 0; i < 3; i++) {
      if (i < marker.Args.Count && TryInt(marker.Args[i], out var val)) o[names[i]] = (long)val;
      else o[names[i]] = null;
    }
    foreach (var kv in binding) o["binding_" + kv.Key] = kv.Value;
    occurrences.Add(o);
  }

  int ArityOf(FunctionCallExpr marker) =>
    marker.Args.Count == 3 && TryInt(marker.Args[2], out var a) ? (int)a : -1;

  // Scan an expression tree.  `tail` supplies a binding for a Call marker that
  // is the last leaf of the top-level chain (statement look-ahead), or null.
  void ScanExpr(Expression root, Context ctx, Func<int, Dictionary<string, object>> tail) {
    var e = Strip(root);
    if (e == null) return;
    if (IsConcat(e) || IsCallMarker(e)) {
      var leaves = ConcatLeaves(e);
      for (int i = 0; i < leaves.Count; i++) {
        if (IsCallMarker(leaves[i])) {
          var marker = DirectCall(leaves[i]);
          Dictionary<string, object> b;
          if (i + 1 < leaves.Count) b = Classify(leaves[i + 1], ArityOf(marker), ctx);
          else b = tail?.Invoke(ArityOf(marker)) ?? new Dictionary<string, object> { ["kind"] = "chain-end" };
          Record(marker, b, ctx);
        } else {
          ScanExpr(leaves[i], ctx, null);
        }
      }
      return;
    }
    foreach (var sub in e.SubExpressions) ScanExpr(sub, ctx, null);
  }

  // Source-order statement walk; match cases are walked through their written
  // bodies (the same statements ScanStmt visits), not a flattened clone.
  static IEnumerable<Statement> Walk(Statement s) {
    yield return s;
    IEnumerable<Statement> children = s is NestedMatchStmt nm ? nm.Cases.SelectMany(c => c.Body)
      : s is MatchStmt ms ? ms.Cases.SelectMany(c => c.Body) : s.SubStatements;
    foreach (var c in children) foreach (var d in Walk(c)) yield return d;
  }

  // Definitions of locals in a method body: call outputs and `new C(..)`.
  void CollectDefs(Statement body, Context ctx) {
    foreach (var s in Walk(body)) {
      if (s is CallStmt cs && cs.Method != null) {
        foreach (var l in cs.Lhs) {
          var v = AsVar(l);
          if (v == null) continue;
          if (!ctx.CallDefs.TryGetValue(v, out var lst)) ctx.CallDefs[v] = lst = new();
          lst.Add(cs.Method);
        }
      }
      List<Expression> lhss = null; List<AssignmentRhs> rhss = null;
      if (s is AssignStatement a) { lhss = a.Lhss; rhss = a.Rhss; }
      else if (s is SingleAssignStmt sa) { lhss = new() { sa.Lhs }; rhss = new() { sa.Rhs }; }
      if (lhss == null) continue;
      bool hasCall = Walk(s).OfType<CallStmt>().Any();
      for (int i = 0; i < lhss.Count && i < rhss.Count; i++) {
        var v = AsVar(lhss[i]);
        if (v == null) continue;
        if (rhss[i] is TypeRhs tr && tr.InitCall?.Method != null) {
          if (!ctx.NewDefs.TryGetValue(v, out var lst)) ctx.NewDefs[v] = lst = new();
          lst.Add(tr.InitCall.Method);
        } else if (!hasCall) {
          ctx.OtherDefs[v] = 1;
          if (rhss[i] is ExprRhs er) {
            if (!ctx.ExprDefs.TryGetValue(v, out var el)) ctx.ExprDefs[v] = el = new();
            el.Add(er.Expr);
          }
        }
      }
    }
  }

  static (IVariable target, Expression rhs) AppendForm(Statement s) {
    if (s is AssignStatement a && a.Lhss.Count == 1 && a.Rhss.Count == 1 && a.Rhss[0] is ExprRhs er) return (AsVar(a.Lhss[0]), er.Expr);
    if (s is SingleAssignStmt sa && sa.Rhs is ExprRhs ser) return (AsVar(sa.Lhs), ser.Expr);
    if (s is VarDeclStmt vd && vd.Assign != null) return AppendForm(vd.Assign);
    return (null, null);
  }

  void ScanBlock(List<Statement> stmts, Context ctx) {
    for (int i = 0; i < stmts.Count; i++) {
      var s = stmts[i];
      var (target, rhs) = AppendForm(s);
      if (target != null && rhs != null) {
        int idx = i;
        Func<int, Dictionary<string, object>> tail = arity => {
          for (int j = idx + 1; j < stmts.Count; j++) {
            var (t2, r2) = AppendForm(stmts[j]);
            if (t2 == null || !ReferenceEquals(t2, target) || r2 == null) continue;
            var leaves = ConcatLeaves(r2);
            if (leaves.Count >= 2 && ReferenceEquals(AsVar(leaves[0]), target)) {
              var res = Classify(leaves[1], arity, ctx);
              res["lookahead"] = Loc(stmts[j].Tok);
              return res;
            }
            break;
          }
          return new Dictionary<string, object> { ["kind"] = "chain-end" };
        };
        ScanExpr(rhs, ctx, tail);
        continue;
      }
      ScanStmt(s, ctx);
    }
  }

  void ScanStmt(Statement s, Context ctx) {
    if (s is BlockStmt b) { ScanBlock(b.Body, ctx); return; }
    if (s is NestedMatchStmt nm) {
      ScanExpr(nm.Source, ctx, null);
      foreach (var c in nm.Cases) ScanBlock(c.Body, ctx);
      return;
    }
    if (s is MatchStmt ms) {
      ScanExpr(ms.Source, ctx, null);
      foreach (var c in ms.Cases) ScanBlock(c.Body, ctx);
      return;
    }
    foreach (var e in s.SubExpressions) ScanExpr(e, ctx, null);
    foreach (var sub in s.SubStatements) {
      if (sub is BlockStmt bb) ScanBlock(bb.Body, ctx);
      else ScanStmt(sub, ctx);
    }
  }

  // ------------------------------------------------------------ driver

  public override void PostResolve(Program program) {
    var modules = EnvList("CALLEE_MAP_MODULES");
    markerNames = new HashSet<string>(EnvList("CALLEE_MAP_MARKERS"));
    eventPrefixes = EnvList("CALLEE_MAP_EVENTS");
    var outPath = Environment.GetEnvironmentVariable("CALLEE_MAP_OUT");
    callCtorNames = new HashSet<string>(EnvList("CALLEE_MAP_CALL_CTORS"));
    var tok = program.GetStartOfFirstFileToken();
    if (!BigInteger.TryParse(Environment.GetEnvironmentVariable("CALLEE_MAP_CALL_TAG") ?? "", out callTag) || callTag < 1) {
      Err(tok, "missing or invalid CALLEE_MAP_CALL_TAG"); return;
    }
    var allCtors = program.Modules().SelectMany(m => m.TopLevelDecls.OfType<DatatypeDecl>()).SelectMany(d => d.Ctors).ToList();
    foreach (var ctorName in callCtorNames) {
      if (!allCtors.Any(c => CtorName(c) == ctorName)) {
        Err(tok, "Call constructor " + ctorName + " is not a resolved datatype constructor; candidates: "
          + string.Join(", ", allCtors.Where(c => c.Name == ctorName.Split('.').Last()).Select(CtorName)));
        return;
      }
    }
    if (modules.Count == 0 || markerNames.Count == 0 || eventPrefixes.Count == 0 || string.IsNullOrEmpty(outPath)) {
      Err(tok, "missing CALLEE_MAP_MODULES, CALLEE_MAP_MARKERS, CALLEE_MAP_EVENTS or CALLEE_MAP_OUT"); return;
    }
    var filters = new Dictionary<string, HashSet<string>>();
    foreach (var spec in (Environment.GetEnvironmentVariable("CALLEE_MAP_ROOTS") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) {
      var parts = spec.Split(':', 2);
      if (parts.Length != 2) { Err(tok, "malformed CALLEE_MAP_ROOTS entry " + spec); return; }
      filters[parts[0]] = new HashSet<string>(parts[1].Split('|', StringSplitOptions.RemoveEmptyEntries));
    }
    var defs = new List<ModuleDefinition>();
    foreach (var name in modules) {
      var matches = program.Modules().Where(m => m.Name == name).ToList();
      if (matches.Count != 1) { Err(tok, "expected exactly one module " + name + ", found " + matches.Count); return; }
      defs.Add(matches[0]);
    }
    foreach (var markerName in markerNames) {
      bool found = program.Modules().SelectMany(m => m.TopLevelDecls.OfType<TopLevelDeclWithMembers>())
        .SelectMany(t => t.Members.OfType<Function>()).Any(f => f.FullName == markerName && f.IsGhost && f.Ins.Count == 3);
      if (!found) { Err(tok, "Call marker " + markerName + " is not a resolved ghost function of arity 3"); return; }
    }
    for (int i = 0; i < defs.Count; i++) CollectRoots(defs[i], filters.TryGetValue(modules[i], out var f) ? f : null);
    foreach (var k in filters.Keys) if (!modules.Contains(k)) { Err(tok, "root filter for unextracted module " + k); return; }
    foreach (var (module, name) in filters.SelectMany(kv => kv.Value.Select(n => (kv.Key, n))))
      if (!roots.Any(r => r.Module == module && r.Decl.Name == name)) { Err(tok, "filtered root " + module + "." + name + " not found"); return; }

    // Call observations written without a marker: every non-lemma member of every
    // resolved module except the markers themselves and the module that declares
    // the Call constructors (the vocabulary, whose Encode spells the tag).
    vocabularyModules = new HashSet<ModuleDefinition>(program.Modules()
      .Where(m => m.TopLevelDecls.OfType<DatatypeDecl>().SelectMany(d => d.Ctors).Any(c => callCtorNames.Contains(CtorName(c)))),
      ReferenceEqualityComparer.Instance);
    foreach (var module in program.Modules()) {
      if (vocabularyModules.Contains(module)) continue;
      foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>())
        foreach (var member in td.Members) {
          if (markerNames.Contains(member.FullName)) continue;
          if (member is Method lm && lm.IsLemmaLike) continue;
          ScanRaw(member, module.Name);
        }
    }
    DrainRaw();

    foreach (var module in defs) {
      foreach (var td in module.TopLevelDecls.OfType<TopLevelDeclWithMembers>()) {
        foreach (var member in td.Members) {
          if (eventPrefixes.Any(p => member.FullName.StartsWith(p, StringComparison.Ordinal)) || markerNames.Contains(member.FullName)) continue;
          if (member is Method m) {
            if (m.IsLemmaLike) continue;
            var ctx = new Context { Module = module.Name, Enclosing = m.FullName };
            if (m.Body != null) { CollectDefs(m.Body, ctx); ctx.Part = "body"; ScanBlock(m.Body.Body, ctx); }
            ctx.Part = "ensures";
            foreach (var en in m.Ens) ScanExpr(en.E, ctx, null);
          } else if (member is Function f) {
            var ctx = new Context { Module = module.Name, Enclosing = f.FullName };
            if (f.Body != null) { ctx.Part = "body"; ScanExpr(f.Body, ctx, null); }
            ctx.Part = "ensures";
            foreach (var en in f.Ens) ScanExpr(en.E, ctx, null);
          }
        }
      }
    }

    var doc = new Dictionary<string, object> {
      ["schema"] = "microproxy.callee-map-extract/1",
      ["modules"] = modules,
      ["markers"] = markerNames.OrderBy(x => x, StringComparer.Ordinal).ToList(),
      ["roots"] = roots.Select(r => new Dictionary<string, object> {
        ["name"] = r.Name, ["module"] = r.Module, ["kind"] = r.Kind, ["arity"] = r.Arity,
        ["trace_function"] = r.TraceFunction, ["trace_binding"] = r.TraceBinding }).ToList(),
      ["untraced_executables"] = untracedExecutables,
      ["occurrences"] = occurrences,
      ["call_tag"] = (long)callTag,
      ["call_constructors"] = callCtorNames.OrderBy(x => x, StringComparer.Ordinal).ToList(),
      ["raw_calls"] = rawCalls,
    };
    File.WriteAllText(outPath, JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = true }) + "\n");
    Console.WriteLine("CALLEE-MAP-EXTRACT OK: modules=" + modules.Count + " roots=" + roots.Count + " occurrences=" + occurrences.Count + " raw_calls=" + rawCalls.Count);
  }
}
