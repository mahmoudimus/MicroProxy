"""Joint callee-map policy over resolved-AST extracts.

`CalleeMapExtract` (checker/) reports roots and Call-marker occurrences with the callee each
occurrence is bound to in Dafny's resolved AST. This module turns those extracts into the joint
callee map and rejects, with a stable code, every condition that would make a numeric call label
ambiguous across the whole call graph:

  JCM001 registry/partition malformed (duplicate or misaligned namespace, unknown component,
         module extracted twice, module missing from the extracts)
  JCM002 non-literal site, target or arity
  JCM003 namespaced target (>= 1000) outside the partition or in the wrong component's namespace
  JCM004 component-local target (< 1000) bound to another component without a declared legacy scope
  JCM005 two distinct callees share one global id, or one local label resolves to two ids
  JCM006 one root is called under two global ids
  JCM007 unresolved target: no root is bound to the label in the occurrence's scope
  JCM008 bound callee is not a traced root (or not in a registered module), or the binding is
         ambiguous (one occurrence bound to several callees) or unclassifiable
  JCM009 Call arity differs from the callee's parameter count
  JCM010 a summary trace function follows Calls resolving to different roots
  JCM011 extracted map differs from the frozen map (drift)
  JCM012 frozen map bytes do not match the pinned SHA-256
  JCM013 local label outside [1, 100)
  JCM014 a Call observation is written without an approved marker: a Call constructor (`O.Call`,
         also inside `O.Encode`) or an int sequence display whose first element is the Call tag
  JCM015 a label inside a summary trace function also names a different root in the enclosing
         component's own scope, so the label would mean two callees depending on the scope

Nothing here is a theorem: it is trusted reviewed tooling over a trusted extractor.
"""

import hashlib
import json
from collections import defaultdict

DIRECT = ('call-output', 'trace-function', 'tuple-trace', 'constructor-field', 'argument')
ID_ONLY = ('inline', 'summary', 'chain-end')
WIDTH = 100
SCHEMA = 'microproxy.callee-map/1'


class MapError(Exception):
    def __init__(self, errors):
        super().__init__('\n'.join(f'{c} {m}' for c, m in errors))
        self.errors = errors


def canonical(obj):
    return json.dumps(obj, indent=1, sort_keys=True) + '\n'


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def module_of(name):
    return name.split('.', 1)[0]


def validate_registry(reg):
    errors = []
    part = reg.get('partition')
    if not isinstance(part, dict) or not part:
        return [('JCM001', 'registry has no partition')]
    bases = {}
    for comp, base in part.items():
        if not isinstance(base, int) or base < 1000 or base % WIDTH != 0:
            errors.append(('JCM001', f'namespace {comp}={base!r} is not a multiple of {WIDTH} >= 1000'))
        elif base in bases:
            errors.append(('JCM001', f'namespace {base} shared by {bases[base]} and {comp}'))
        else:
            bases[base] = comp
    units = {u.get('entry') for u in reg.get('units', [])}
    for u in reg.get('units', []):
        tag = u.get('call_tag')
        if not isinstance(tag, int) or isinstance(tag, bool) or tag < 1:
            errors.append(('JCM001', f'unit {u.get("entry")!r} has no positive integer call_tag'))
        if not isinstance(u.get('call_constructors', []), list):
            errors.append(('JCM001', f'unit {u.get("entry")!r} call_constructors is not a list'))
    seen_modules, seen_components = {}, set()
    for c in reg.get('components', []):
        comp, mod = c.get('component'), c.get('module')
        if comp not in part:
            errors.append(('JCM001', f'component {comp!r} has no namespace'))
        if comp in seen_components:
            errors.append(('JCM001', f'component {comp} registered twice'))
        seen_components.add(comp)
        if mod in seen_modules:
            errors.append(('JCM001', f'module {mod} registered for {seen_modules[mod]} and {comp}'))
        seen_modules[mod] = comp
        if c.get('unit') not in units:
            errors.append(('JCM001', f'component {comp} names unknown unit {c.get("unit")!r}'))
        for legacy in c.get('legacy_local_scopes', []):
            if legacy not in part:
                errors.append(('JCM001', f'component {comp} declares legacy scope of unknown {legacy!r}'))
    return errors


def build_map(reg, extracts):
    """Return the joint callee map for `extracts` (a list of extractor JSON documents) or raise MapError."""
    errors = validate_registry(reg)
    if errors:
        raise MapError(errors)
    part = reg['partition']
    comp_of_module = {c['module']: c['component'] for c in reg['components']}
    module_of_comp = {c['component']: c['module'] for c in reg['components']}
    legacy = {c['component']: set(c.get('legacy_local_scopes', [])) for c in reg['components']}
    comp_of_base = {b: c for c, b in part.items()}

    roots, occurrences, untraced, extracted = {}, [], defaultdict(list), defaultdict(int)
    for doc in extracts:
        for m in doc['modules']:
            extracted[m] += 1
        for r in doc['roots']:
            if r['module'] in comp_of_module:
                roots[r['name']] = r
        for o in doc['occurrences']:
            if o['module'] in comp_of_module:
                occurrences.append(o)
        for u in doc['untraced_executables']:
            if u['module'] in comp_of_module:
                untraced[comp_of_module[u['module']]].append(u['name'])
    for doc in extracts:
        for rc in doc.get('raw_calls', []):
            errors.append(('JCM014', f"Call observation without an approved marker ({rc['kind']}: {rc['detail']}) "
                                     f"in {rc['enclosing']} at {rc['location']}"))
        if 'raw_calls' not in doc:
            errors.append(('JCM014', 'extract for ' + ','.join(doc['modules']) + ' does not report raw_calls'))
    for mod, comp in comp_of_module.items():
        if extracted[mod] != 1:
            errors.append(('JCM001', f'module {mod} ({comp}) extracted {extracted[mod]} times, expected once'))
    if errors:
        raise MapError(errors)

    def where(o):
        return f"{o['enclosing']} {o['part']} {o['location']} Call({o['site']},{o['target']},{o['arity']})"

    def callee_comp(name):
        return comp_of_module.get(module_of(name))

    gid_roots = defaultdict(set)        # global id -> roots
    root_gids = defaultdict(set)        # root -> global ids
    scope = defaultdict(lambda: defaultdict(set))  # component -> raw label -> global ids
    resolved = {}                       # id(o) -> global id
    leaf_callees = set()
    legacy_used = defaultdict(set)
    gid_arity = defaultdict(set)
    gid_bindings = defaultdict(lambda: defaultdict(int))
    gid_callers = defaultdict(set)

    for o in occurrences:
        if not all(isinstance(o.get(k), int) for k in ('site', 'target', 'arity')):
            errors.append(('JCM002', 'non-literal Call arguments at ' + where(o)))
            continue
        raw = o['target']
        if raw < 1000 and not 1 <= raw < WIDTH:
            errors.append(('JCM013', f'local label {raw} outside [1,{WIDTH}) at ' + where(o)))
            continue
        if raw >= 1000 and (raw // WIDTH) * WIDTH not in comp_of_base:
            errors.append(('JCM003', f'target {raw} is outside every registered namespace at ' + where(o)))
            continue
        if raw >= 1000 and raw % WIDTH == 0:
            errors.append(('JCM013', f'namespaced target {raw} has local label 0 at ' + where(o)))
            continue

    if errors:
        raise MapError(errors)

    # Pass A: direct bindings.
    for o in occurrences:
        kind = o.get('binding_kind')
        if kind not in DIRECT:
            if kind not in ID_ONLY:
                errors.append(('JCM008', f'unclassified binding {kind!r} ({o.get("binding_detail")}) at ' + where(o)))
            continue
        callees = o.get('binding_callees') or []
        if len(callees) != 1:
            errors.append(('JCM008', f'binding to {len(callees)} callees {callees} at ' + where(o)))
            continue
        callee = callees[0]
        ccomp, comp = callee_comp(callee), comp_of_module[o['module']]
        if ccomp is None:
            errors.append(('JCM008', f'callee {callee} is not in a registered module at ' + where(o)))
            continue
        if callee in roots:
            arity = roots[callee]['arity']
        elif kind == 'argument':
            leaf_callees.add(callee)
            arity = o['arity']
        else:
            errors.append(('JCM008', f'callee {callee} is not a traced root at ' + where(o)))
            continue
        raw = o['target']
        if raw >= 1000:
            ns_comp = comp_of_base[(raw // WIDTH) * WIDTH]
            if ns_comp != ccomp:
                errors.append(('JCM003', f'target {raw} is in the {ns_comp} namespace but binds {ccomp} root {callee} at ' + where(o)))
                continue
            gid = raw
        elif ccomp == comp:
            gid = part[comp] + raw
        elif ccomp in legacy[comp]:
            gid = part[ccomp] + raw
            legacy_used[(comp, ccomp)].add(raw)
        else:
            errors.append(('JCM004', f'local label {raw} in {comp} binds {ccomp} root {callee} without a declared legacy scope at ' + where(o)))
            continue
        if arity != o['arity']:
            errors.append(('JCM009', f'Call arity {o["arity"]} but {callee} takes {arity} at ' + where(o)))
        resolved[id(o)] = gid
        gid_roots[gid].add(callee)
        root_gids[callee].add(gid)
        scope[comp][raw].add(gid)
        gid_bindings[gid][kind] += 1
        gid_callers[gid].add(o['enclosing'])
        gid_arity[gid].add(o['arity'])

    # Pass B/C: id-only occurrences resolve through the label scope of their enclosing component, or,
    # inside a summary trace function, through the scope of the root that summary stands for. A label
    # inside a summary function is resolved only after every Call that the summary follows has been
    # resolved, so the summarised root (and hence the scope) is fixed before any inner label is read;
    # it never falls back to the enclosing component's own scope.
    summary_of = defaultdict(set)
    pending = [o for o in occurrences if o.get('binding_kind') in ID_ONLY]
    summary_refs = defaultdict(list)
    for o in pending:
        if o.get('binding_kind') == 'summary':
            summary_refs[o['binding_detail']].append(o)
    ambiguous = set()
    for _ in range(len(pending) + 1):
        progress = False
        for o in pending:
            if id(o) in resolved or id(o) in ambiguous:
                continue
            enclosing = o['enclosing']
            if enclosing in summary_refs:
                if any(id(r) not in resolved for r in summary_refs[enclosing]):
                    continue
                gid, clash = lookup_inner(o, comp_of_module, summary_of, gid_roots, scope)
                if clash is not None:
                    errors.append(('JCM015', clash + ': ' + where(o)))
                    ambiguous.add(id(o))
                    progress = True
                    continue
            else:
                gid = lookup(o, comp_of_module, gid_roots, scope)
            if gid is None:
                continue
            resolved[id(o)] = gid
            progress = True
            if o.get('binding_kind') == 'summary':
                for r in gid_roots[gid]:
                    summary_of[o['binding_detail']].add(r)
            gid_bindings[gid][o['binding_kind']] += 1
            gid_callers[gid].add(o['enclosing'])
            gid_arity[gid].add(o['arity'])
        if not progress:
            break
    for o in pending:
        if id(o) not in resolved and id(o) not in ambiguous:
            errors.append(('JCM007', 'no root is bound to this label in its scope: ' + where(o)))

    for gid, rs in sorted(gid_roots.items()):
        if len(rs) > 1:
            errors.append(('JCM005', f'global id {gid} is shared by {sorted(rs)}'))
    for comp, labels in sorted(scope.items()):
        for raw, gids in sorted(labels.items()):
            if len(gids) > 1:
                errors.append(('JCM005', f'label {raw} in {comp} resolves to ids {sorted(gids)}'))
    for r, gids in sorted(root_gids.items()):
        if len(gids) > 1:
            errors.append(('JCM006', f'root {r} is called under ids {sorted(gids)}'))
    for g, rs in sorted(summary_of.items()):
        if len(rs) > 1:
            errors.append(('JCM010', f'summary {g} follows Calls to {sorted(rs)}'))
    for gid, ars in sorted(gid_arity.items()):
        if len(ars) > 1:
            errors.append(('JCM009', f'global id {gid} is called with arities {sorted(ars)}'))
    if errors:
        raise MapError(errors)

    ids = []
    for gid in sorted(gid_roots):
        (root,) = gid_roots[gid]
        info = roots.get(root)
        ids.append({
            'id': gid,
            'component': comp_of_base[(gid // WIDTH) * WIDTH],
            'local': gid % WIDTH,
            'root': root,
            'kind': info['kind'] if info else 'leaf',
            'trace_function': info['trace_function'] if info else None,
            'trace_binding': info['trace_binding'] if info else 'none',
            'arity': next(iter(gid_arity[gid])),
            'callers': sorted(gid_callers[gid]),
            'bindings': dict(sorted(gid_bindings[gid].items())),
        })
    called = {e['root'] for e in ids}
    edges = defaultdict(lambda: {'callers': set(), 'legacy': False})
    for o in occurrences:
        gid = resolved[id(o)]
        caller_comp = comp_of_module[o['module']]
        callee_comp_ = comp_of_base[(gid // WIDTH) * WIDTH]
        if caller_comp != callee_comp_:
            e = edges[(caller_comp, callee_comp_, gid)]
            e['callers'].add(o['enclosing'])
            e['legacy'] = e['legacy'] or o['target'] < 1000
    occ_rows = sorted(
        [o['module'], o['enclosing'], o['part'], o['site'], o['target'], o['arity'], o['binding_kind'], resolved[id(o)]]
        for o in occurrences)
    return {
        'schema': SCHEMA,
        'qualification': False,
        'partition': dict(sorted(part.items(), key=lambda kv: kv[1])),
        'components': [{'component': c['component'], 'module': c['module'], 'namespace': part[c['component']],
                        'root_filter': c.get('roots'),
                        'roots': sum(1 for r in roots.values() if comp_of_module[r['module']] == c['component'])}
                       for c in sorted(reg['components'], key=lambda c: part[c['component']])],
        'vocabularies': {u['entry']: u['markers'] for u in sorted(reg['units'], key=lambda u: u['entry'])},
        'ids': ids,
        'uncalled_roots': sorted(
            ({'root': r['name'], 'component': comp_of_module[r['module']], 'kind': r['kind'],
              'trace_function': r['trace_function']} for r in roots.values() if r['name'] not in called),
            key=lambda x: x['root']),
        'leaf_callees': sorted(leaf_callees),
        'summaries': {g: sorted(rs)[0] for g, rs in sorted(summary_of.items())},
        'legacy_local_scopes': [{'caller': a, 'callee': b, 'labels': sorted(v)}
                                for (a, b), v in sorted(legacy_used.items())],
        'cross_component_edges': [{'caller': a, 'callee': b, 'id': g, 'root': next(iter(gid_roots[g])),
                                   'callers': sorted(e['callers']), 'component_local_label': e['legacy']}
                                  for (a, b, g), e in sorted(edges.items())],
        'untraced_executables': {c: sorted(v) for c, v in sorted(untraced.items())},
        'occurrence_count': len(occurrences),
        'occurrences_sha256': sha256_text(canonical(occ_rows)),
    }


def lookup(o, comp_of_module, gid_roots, scope):
    """Resolve an id-only label outside summary functions: namespaced ids directly, local labels in
    the enclosing component's own scope."""
    raw = o['target']
    if raw >= 1000:
        return raw if raw in gid_roots else None
    gids = scope.get(comp_of_module[o['module']], {}).get(raw, set())
    return next(iter(gids)) if len(gids) == 1 else None


def lookup_inner(o, comp_of_module, summary_of, gid_roots, scope):
    """Resolve a label inside a summary function in the scope of the one root it summarises.

    Returns (global id or None, clash message or None). A local label that also names a different
    root in the enclosing component's own scope is a clash (JCM015), whichever scope would win."""
    raw = o['target']
    rs = summary_of.get(o['enclosing'], set())
    if len(rs) != 1:
        return None, None
    (root,) = rs
    target_comp = comp_of_module.get(module_of(root))
    if target_comp is None:
        return None, None
    if raw >= 1000:
        return (raw if raw in gid_roots else None), None
    inner = scope.get(target_comp, {}).get(raw, set())
    own_comp = comp_of_module[o['module']]
    own = scope.get(own_comp, {}).get(raw, set()) if own_comp != target_comp else set()
    if own and own != inner:
        return None, (f'label {raw} in summary {o["enclosing"]} resolves to {sorted(inner)} in the {target_comp} '
                      f'scope of {root} but to {sorted(own)} in the {own_comp} scope')
    return (next(iter(inner)) if len(inner) == 1 else None), None


def compare_frozen(fresh, frozen_text, expected_sha256):
    errors = []
    actual = sha256_text(frozen_text)
    if expected_sha256 is not None and actual != expected_sha256:
        errors.append(('JCM012', f'frozen map sha256 {actual} != pinned {expected_sha256}'))
    if canonical(fresh) != frozen_text:
        frozen = json.loads(frozen_text)
        keys = sorted(k for k in set(fresh) | set(frozen) if fresh.get(k) != frozen.get(k))
        errors.append(('JCM011', 'extracted map differs from the frozen map in: ' + ', '.join(keys)))
    return errors
