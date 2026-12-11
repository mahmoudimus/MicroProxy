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
// field) and every Call marker occurrence with the callee the occurrence is
// bound to in the resolved program.  callee_map.py applies the namespace,
// collision and drift policy to that JSON.  The binding rules are syntactic
// over Dafny's own resolved AST (no lexing or regexes):
//
//   Call(..) + x            x a local defined by a call statement   -> call-output
//   Call(..) + s.f          s defined by `new C(..)`, f a ghost field -> constructor-field
//   Call(..) + G(..)        G the trace function of a root            -> trace-function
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
//   CALLEE_MAP_OUT       output JSON path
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
          if (r != null) r.Arity = m.Ins.Count;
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
          if (r != null) r.Arity = f.Ins.Count;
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
    var tok = program.GetStartOfFirstFileToken();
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
    };
    File.WriteAllText(outPath, JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = true }) + "\n");
    Console.WriteLine("CALLEE-MAP-EXTRACT OK: modules=" + modules.Count + " roots=" + roots.Count + " occurrences=" + occurrences.Count);
  }
}
