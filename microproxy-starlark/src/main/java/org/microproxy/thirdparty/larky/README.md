# Vendored Larky runtime

The Python-compatibility runtime of [starlarky](https://github.com/verygoodsecurity/starlarky)'s
`larky` module (commit `b0d93f7`), which the standard library in
`org/microproxy/starlark/{stdlib,vendor}` (see `org.microproxy.starlark.stdlib.Stdlib`) is built
on: Larky's globals (`_struct`, `_mutablestruct`, `_partial`, `_property`, ...), Python builtins
(`bytes`, `bytearray`, `int`, `iter`, `next`, `getattr`, ...), the class model (`object`, `type`,
`super`, `classmethod`, `staticmethod`), structs, codecs, and the native modules the `.star` files
load. Apache License 2.0; original copyright headers are kept where the files had them.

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
