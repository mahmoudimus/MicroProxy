# Vendored Larky runtime

The Python-compatibility runtime of [starlarky](https://github.com/verygoodsecurity/starlarky)'s
`larky` module (baseline: release v1.4.1, commit `758cc689`; first vendored at `b0d93f7`), which
the standard library in `org/microproxy/starlark/{stdlib,vendor}` (see
`org.microproxy.starlark.stdlib.Stdlib`) is built on: Larky's globals (`_struct`,
`_mutablestruct`, `_partial`, `_property`, ...), Python builtins (`bytes`, `bytearray`, `int`,
`iter`, `next`, `getattr`, ...), the class model (`object`, `type`, `super`, `classmethod`,
`staticmethod`), structs, codecs, and the native modules the `.star` files load. Apache License
2.0; original copyright headers are kept where the files had them. Which upstream project and
version each ported `.star` file came from is in [`VENDORED.md`](VENDORED.md).

Copied (packages under `org.microproxy.thirdparty.larky`):

- `annot/` (`Library`, `StarlarkConstructor`), `LarkySemantics`, `parser/StarlarkUtil`.
- `modules/`: `BinasciiModule` (`jbinascii`), `C99MathModule` (`c99math`), `CodecsModule`
  (`codecs`), `CollectionsModule` (`jcollections`), `ResultModule` (`jresult`), `StructModule`
  (`jstruct`), `SysModule` (`sys`), `ZLibModule` (`jzlib`), `XMLModule` (`jxml`) with
  `xml/LarkyXMLNamespaceContext`, `UrllibModule` (`jurllib`) with `urllib/` (`UrlParts`,
  `UrllibRequest`), and `multidict/` (`MultiDictModule`, `jmultidict`, with `LarkyMultiDict` and
  `Args`; from starlarky 1.4.1); `codecs/`, `globals/` (with 1.4.1's `UrlSplitter`), `types/`
  (and `results/`, `structs/`),
  `testing/AssertionsModule` (`assertions`), and from `utils/` `ByteArrayUtil` and `StringCache`.
- `objects/` (Larky's Python object model), with 1.4.1's classes written in Java
  (`LarkyNativeClass`, `LarkyNativeObject`, `descriptor/LarkyNativeMethod` and
  `descriptor/LarkyNativeProperty`).
- `re/PyRegexTranslator` (adapted, see below).
- Into the interpreter's packages (they need package access): `StarlarkEvalWrapper`,
  `StarlarkSequence`, `StarlarkIterator`, `NamedTuple` (from the `larky` module's
  `net/starlark/java/eval`).

Not copied: the evaluator, script engine, console and module supplier (MicroProxy's loader is
`org.microproxy.starlark.stdlib.Stdlib`), and every module that needs BouncyCastle, Tink,
protobuf, WSS4J, Gson or re2j, or is specific to one company: crypto (`CryptoModule` and
`modules/crypto`), `OpenSSLModule`, `ECDHModule`, `X509Module`, `ProtoBufModule`, the vault,
network-token and PII modules, `JsonModule` (replaced, see below), `RegexModule` (rewritten), and
the JUnit-based `UnittestModule` (the tests have their own).

Changes from upstream:

- Packages renamed to `org.microproxy.thirdparty.larky` (and, for the interpreter, from
  `net.starlark.java` to `org.microproxy.thirdparty.starlark`).
- Lombok removed: `Partial` and `Property` have hand-written constructors (and `Property` a
  builder); `@SneakyThrows` bodies catch and rethrow through `utils/Sneaky`.
- JetBrains annotations replaced by `javax.annotation` (JSR 305) ones, or dropped (`@Contract`).
- `TextUtil` no longer uses commons-text (`StringEscapeUtils.escapeJava`, `EntityArrays`,
  `CharSequenceTranslator.hex` are reimplemented); `ByteArrayUtil` no longer uses BouncyCastle's
  `Pack`; `AssertionsModule` and `LarkyXMLNamespaceContext` use `java.util.regex` instead of re2j,
  and the latter spells out the XML-DSig namespace instead of importing `XMLSignature`.
- `utils/Reporter` logs through `System.Logger` instead of writing to a Larky console.
- Regular expressions run on `java.util.regex` instead of RE2: `re/PyRegexTranslator` emits Java
  syntax (Unicode property classes for `\d \w \s`, look-around for `\b`, `^`, `$`, numbered
  backreferences; look-around, backreferences, atomic groups and possessive quantifiers are
  accepted; conditional groups are rejected); `re/PyRegex` and `re/RegexPattern` are rewritten for
  Java's matcher (regions with transparent, non-anchoring bounds; matching aborts at the calling
  thread's deadline, a `System.nanoTime()` value), and `RegexModule` is the `jregex` module.
- Structs (`SimpleStruct`), Python objects (`LarkyPyObject`) and the strings `codecs.decode` and
  `utf_8_decode` return count against the calling thread's allocation budget (see the
  interpreter's `README.md`).
- Values keep no `StarlarkThread` (starlarky #849 and #901, adapted): structs, Python objects,
  properties, iterators, named tuples, `super`, type classes and XML namespace registries run
  their code in the caller's thread, the thread they are handed or else `StarlarkThread.current()`
  (`StarlarkUtil.orRequireCaller`), and fail closed with an `IllegalStateException`
  (`StarlarkUtil.requireCaller`) outside any evaluation, since MicroProxy shares loaded modules
  between scripts and connections. Python objects without `__eq__` still compare by identity
  outside an evaluation. Host code reads script values after a call through
  `org.microproxy.starlark.StarlarkScript#read` (and `#truth`), which runs the read in an
  evaluation of its own under the script's limits. A mutable struct keeps its creator's
  `Mutability` (for freezing), not the thread. `larky.property`'s `get`/`set` take the caller's
  thread and declare their parameters. `StarlarkUtil.valueToStarlark` returns a frozen `Dict` as
  it is instead of copying it (which would rehash struct keys).
- From starlarky 1.4.1 (#903, #904): `@vendor//multidict` is a facade over the native
  `LarkyMultiDict` (`_multidict_core.star`), `urllib.request.Request` is the native
  `UrllibRequest`, `urllib.parse` splits short URLs natively (`_split_url`) and its `unwrap` and
  `_split*` helpers call `jurllib`, and `larky.star`'s `_is_instance` tries `_builtin_instance`
  first. A multidict's version counts its own changes (the shared counter is gone). Left out:
  `LarkyHttpMultiDict` and `MultiDictModule.new_http_headers` (only `@vgs//http` used them),
  `LarkyMultiDict.visitItems` and the helpers only that subclass used. Adapted: an instance of a
  class written in Java keeps no thread (`LarkyNativeObject.getCurrentThread()` is
  `StarlarkThread.current()`, and a write from Java outside an evaluation fails through
  `StarlarkUtil.requireCaller`); a multidict compared from Java outside an evaluation with
  anything but another multidict is unequal, since that comparison runs script code. Native loops
  charge their steps through `StarlarkThread.chargeSteps` (see the interpreter's `README.md`), so
  they stop at the step, memory and time budgets and report which ran out; instances, multidict
  entries (and the slots an `update` from another multidict takes, and the key copy a `for` loop
  iterates), requests' fields and `StarlarkStrings`' new strings count against the allocation
  budget. Every method that changes a native instance checks its mutability first, so one made
  at a shared module's top level, frozen with it, is only read.
- The native module classes, `classmethod`/`staticmethod`, `LarkyBoundedWhileTrue` and Larky's
  `Sentinel` carry Error Prone's `@Immutable` (starlarky #848), as documentation: MicroProxy does
  not run Error Prone. `org.microproxy.thirdparty.IsolationStructureTest` (test) fails on a new
  field that holds a `StarlarkThread` or a static `Throwable` (a reflection version of #848's
  ratchet; see its documentation for what it does not cover).
- Natives that were not copied are MicroProxy's own, in `org.microproxy.starlark.stdlib`:
  `@stdlib//json` (`JsonModule`) decodes and indents with the interpreter's `json` module, adds
  `dumps`/`loads`, and encodes as Python does (starlarky's #774): only JSON types, object keys
  sorted, anything else through `default=` or "Object of type T is not JSON serializable"; `jhashlib` (`HashlibModule`, the JDK's `MessageDigest` and
  `Mac`) replaces the `Crypto.Hash` modules `hashlib.star` loaded; `jrandom` (`RandomModule`,
  `SecureRandom`) replaces `jcrypto`'s `Random`.
- Unused classes were left out (`SimpleStructWithMethods`, `ReadWriteDataBuffer`, `ScopedProperty`,
  `FnvHash`, `NumOpsUtils`, `LarkyParserInputUtils`).

## Sync from `b0d93f7` to v1.4.1 (`758cc689`)

Taken (issue #265; starlarky's pull request numbers):

- #770: `larky.property` is a data descriptor, and struct descriptors dispatch through
  `descriptorMethod`.
- #773, adapted in MicroProxy's `RandomModule`: CPython 3.12 `randrange`/`randint`/`sample`/
  `shuffle`/`getrandbits` semantics and messages; the per-call byte cap stays 16 MiB. Its test
  file, and `test_zlib.star`'s 64 KiB random buffer.
- #774, adapted in MicroProxy's `JsonModule`: only JSON types, `default=`, and the type that
  cannot be serialized in the message.
- #784: zlib inflates in 64 KiB chunks up to `jzlib.max_output_bytes()`; `Error.withThread`
  handles an unchecked exception with no cause.
- #795: `safe()` returns a Java callable, so `safe()` calls nest.
- #806: `codecs.decode(b, "utf-8")` decodes as CPython does (`TextUtil.starlarkDecodeUtf8` is
  gone).
- #847: `StopIteration`, `IndexError` and `AttributeError` are new on each raise.
- #848: `@Immutable` on the native modules and a reflection version of the isolation ratchet
  (`IsolationStructureTest`).
- #849 and #901, adapted: values keep no thread (see above).
- #902, adapted: `PyRegex` publishes its compiled variants through an `AtomicReferenceArray`.
- #903 and #904: the native multidict, `urllib.request.Request` and `urllib.parse` helpers, classes
  written in Java (see above), with `_rich_compare.star`, `_multidict_core.star` and
  `_result_core.star`.
- #908 (`7da67e84`): its import cleanups in the vendored classes.
- #780, adapted: [`VENDORED.md`](VENDORED.md) and a `# Ported from` header in each ported `.star`
  file, for MicroProxy's files only.
- The library and test `.star` files equal v1.4.1's, apart from the header line and the changes
  `VENDORED.md` lists under "MicroProxy changes".

Already true of MicroProxy's loader (`org.microproxy.starlark.stdlib.Stdlib`), so nothing to port:

- #845 (a `load()` takes a module from the evaluator's environment only when the entry is a
  `Module`): the loader never consults a script's environment; a label resolves only to a native
  in `Stdlib.NATIVES` (in `@stdlib`) or to a `.star` file on the class path.
- #893 (bundled libraries kept apart from host resource streams): `Loader.read` closes the stream
  and decodes UTF-8 (`ParserInput.fromUTF8`); only class path library modules enter the loader's
  cache, and scripts cannot load files.

## Kept behind

Upstream changes from `b0d93f7` to v1.4.1 that are not taken, and why:

- #846 (the loaded-module cache off by default; `ModuleCache`, `ProgramCache` and their tests):
  MicroProxy's loader compiles each module once per process and shares it by design, running
  shared values in the caller's thread. `SharedModuleConcurrencyTest` runs scripts concurrently
  over shared modules instead.
- #894, #895, #896, #897 (typed host settings, evaluation metadata, library-init steps charged to
  each evaluation, CLI step limits): they live in the evaluator, JSR-223 engine and CLI, which are
  not vendored. MicroProxy has `StarlarkScript.Limits` and `Stdlib.MODULE_LIMITS`, and runs each
  module's top level once under `MODULE_LIMITS` rather than charging it to scripts.
- #849's `StarlarkInterop`/`HostValues` and `CurrentEvaluation`'s own `ThreadLocal`, and #904's
  `Computation`: MicroProxy uses `StarlarkThread.current()`/`enter` and `StarlarkScript#read`.
- #848's ASM-based rules (lambda captures, static, non-final and mutable fields) and its
  allowlist, and the Error Prone plugin: they need new build dependencies.
- #902's `RegexMatcher` (MicroProxy's `PyRegex` makes a matcher per call) and its `test_re.star`
  case, which loads RE2's `@stdlib//re2j` (MicroProxy's is `jregex`).
- #904's comment in `re.star` about `-Dlarky.moduleCache` (MicroProxy has no such switch).
- #903 and #920: `LarkyHttpMultiDict`, `MultiDictModule.new_http_headers`, `visitItems` and the
  helpers only they use, and ordered response headers: only `@vgs//http` uses them.
- #908's `_mutablestruct_factory`, the struct `Factory`/`MethodFields` and
  `StarlarkFunction.withClosureBinding`: only the crypto modules use them.
- #901's `UnittestModuleThreadTest`: MicroProxy's test `UnittestModule` already runs tests in the
  caller's thread. #845's `EnvironmentBindingLoadTest` and #893's `ResourceContentStarFileTest`
  test classes that are not vendored (JSR-223, vault, `ResourceContentStarFile`).
- #776 (a test-only module's message): in `ModuleSupplier` and the evaluator, not vendored.
- Upstream tests of classes MicroProxy does not vendor (the evaluator, `LarkyScript`, JSR-223,
  `@vgs//`): the package moves and harness edits of #849 (`SharedModuleIsolationTest`,
  `TypeAnnotationTest`, `LarkyEvaluatorTest`, `StarlarkInteropTest`), #894 (`SafeRecoveryTest`)
  and #895 (`CachedTestScript`, `LibraryInitStepsTest`); #920's `LarkyHttpMultiDictTest`; and
  #904's `ArchitectureTest` (it also needs ArchUnit, a new dependency). The
  `StructThreadIsolationTest` case #908 adds tests `_mutablestruct_factory` with the crypto
  modules through JSR-223; MicroProxy's `StructThreadIsolationTest` has the other cases.
- Already true of MicroProxy's own code, so nothing to port: #902's `PyRegexTranslator` change
  (MicroProxy's `Translation` has only final fields and no RE2 piece list) and `RegexPattern`
  change (MicroProxy's is final, holds a final `PyRegex` and has no pattern-less form, so the
  null dereference it fixes cannot occur); #908's `@Immutable` import changes in `re/` (MicroProxy
  rewrote those files); #904's `MutableStruct.setField(thread, ...)` (the `LarkyObject` default
  delegates to `setField(name, value)`, which runs a property setter in the caller's thread); and
  #901's `JsonModule` change (not vendored; MicroProxy's `@stdlib//json` is its own).
- Out of scope for MicroProxy: cryptography, JOSE, OpenSSL, X.509, DUKPT, vault and `@vgs//`
  (#779, #783, #808, #857, #861, #863, #864, #868, #771, #834, #835); JSR-223 (#836, #841, #866);
  the REPL and CLI (#788, #859); starlarky's Python shim for its tests (#907,
  `larky/src/test/larky.py`); native-image configuration (#777 and the `reflect-config.json` edits
  of later commits); CI, build, release and dependency updates; and documentation and agent
  guidance (#781, #782, #833, #838).

Vendored files not taken at all: the evaluator, script engine, console, module supplier and the
modules listed under "Not copied" above; and, of the `.star` library, `vendor/{Crypto,
cryptography,OpenSSL,OpenPGP,jose,xmlsig,lxml,pydukpt,iso8583,MasterCard}` and
`vendor/larky_ecdh.star` (cryptography or company-specific, out of scope), `vendor/past` (only
`lxml` uses it), `vendor/jsonpath_ng.star` (not vendored at `b0d93f7`, and unchanged through
v1.4.1), every `vgs/` module, and their tests (`vendor_tests/{Crypto,ECDH,MasterCard,OpenPGP,
OpenSSL,iso8583,jose,lxml,pydukpt,xmlsig}`, `vendor_tests/test_jsonpath.star`, `vgs_tests/`).
