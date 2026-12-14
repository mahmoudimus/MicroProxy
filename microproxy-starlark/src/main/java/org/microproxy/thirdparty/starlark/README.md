# Vendored Starlark interpreter

The Java Starlark interpreter from [Bazel](https://github.com/bazelbuild/bazel)
(`net.starlark.java`), as maintained with additions (bytes, field and index assignment,
expiration deadlines) in the `libstarlark` module of
[verygoodsecurity/starlarky](https://github.com/verygoodsecurity/starlarky) (baseline: release
v1.4.1, commit `758cc689`; first vendored at `b0d93f7`). Both are Apache License 2.0; the original
copyright headers are kept on every file.

Changes from upstream:

- Packages renamed from `net.starlark.java` to `org.microproxy.thirdparty.starlark`.
- The command-line REPL (`cmd`) and the annotation processor (`annot/processor`) are omitted.
- `CpuProfiler` logs through `System.Logger` instead of Flogger.
- JetBrains nullness annotations are replaced by `javax.annotation` (JSR 305) ones.
- A builtin returning a `Structure` whose class has `getAssociatedTypeConstructor()` is typed with
  that type instead of an anonymous struct (`MethodDescriptor`, `CallUtils.getAssociatedStarlarkType`),
  so `response(...)` is a `Response` to the type checker.
- From starlarky's `larky` module (which keeps them in the interpreter's packages):
  `eval/StarlarkEvalWrapper`, `eval/StarlarkSequence`, `eval/StarlarkIterator` and
  `eval/NamedTuple`, for the Larky runtime in `org.microproxy.thirdparty.larky`.
- `StarlarkThread.current()` returns the thread running the innermost call on the current Java
  thread (kept by `push`/`pop`), so that Larky values shared between scripts run code in their
  caller's thread. `StarlarkThread.enter(thread)` makes a thread current until the returned
  `Entry` is closed, and then restores what was current before (as starlarky's
  `CurrentEvaluation.enter`); MicroProxy's entry points (a script's top level and hook calls in
  `StarlarkScript`, module loads in `Stdlib`, host reads in `StarlarkScript.read`) enter their
  thread, so no evaluation stays current on a pooled Java thread after it ends. An argument error
  (`ArgumentProcessor.pushCallableAndThrow`) pops the frame it pushed once the error holds the
  stack.
- From starlarky's later commits (#901): `HasBinary.Threaded`, a binary operator that receives the
  executing thread; `EvalUtils.binaryOp` tries it before `HasBinary.binaryOp` on each operand.
  `bytes`/`bytearray` `+` and `*` give a bytearray result the executing evaluation's
  `Mutability` rather than the left operand's (`StarlarkBytes.binaryOpWithMutability`), and
  `PercentFormat` passes the thread per call instead of keeping it.
- `bytes.decode` receives the thread, and uses the decoder installed with
  `StarlarkBytes.setDecoder` (CPython's codecs, by the standard library) only under the semantics
  flag `StarlarkBytes.PYTHON_CODECS`; otherwise it uses Java's charsets as before, now reporting an
  unknown encoding as an `EvalException` rather than an unchecked Java exception.
- Allocation accounting (`eval/Allocations`, new): a thread counts the approximate bytes of the
  values its calls create (`StarlarkThread.getAllocatedBytes`), against an optional budget
  (`setMaxAllocatedBytes`); past it, `allocate` throws an `EvalException` ("memory budget
  exceeded") and every later step fails too. It counts bytes created, not bytes reachable.
  Counted where values are made: lists (`MutableStarlarkList`, `RegularImmutableStarlarkList` and
  `ImmutableSingletonStarlarkList` constructors, and each growth of a list's array), tuples
  (`Tuple.wrap`), dicts (`MutableDict` constructor, and new entries in `putEntry`, `putEntries` and
  `setdefault`, counted when the size reaches a power of two), bytes (the `StarlarkBytes`
  constructor), strings made by `+`, `*`, `%`, slicing, `str`, `repr` and the string methods
  (`join`, `replace`, `split`, `upper`, `format`, ...), list comprehensions as they grow,
  `json.encode`/`decode`/`indent`, `bytes.decode` and `hex`. Strings, lists, tuples and bytes
  repeated with `*`, lists concatenated with `+`, and `list(range(n))` are checked before they
  are allocated (`checkAllocation`), so `"x" * 10**9` fails without allocating (a repeat past a
  sequence's capacity still fails as an excessive repeat, for which `ext/ByteList.MAXIMUM_CAPACITY`
  is public); `replace` and
  `json.encode` check as their output grows. Code that cannot throw counts with `allocateLater`,
  which makes the thread's next step fail instead. `allocateCurrent` counts against the thread of
  `current()`, for code that is not handed its thread.
- The deadline is a `System.nanoTime()` value (`setDeadlineNanos`, `hasDeadline`,
  `getDeadlineNanos`) instead of epoch milliseconds read from a `Clock` (`setClock`/`getClock` are
  gone; `setExpirationMs`/`getExpirationMs` convert), and `exceededBudget()` reports the bound a
  failed call ran out of: steps, memory, or time (also when a builtin such as a regular expression
  gave up at the deadline).
- From the `larky` runtime, struct (`SimpleStruct`) and object (`LarkyPyObject`) constructors and
  `codecs.decode` count what they make too.
- From starlarky 1.4.1 (#904): `Structure.Threaded`, a structure whose fields run code and so
  receive the executing thread for `x.f`, `getattr(x, "f")` and `x.f = v` (`Eval`, `EvalUtils.setField`,
  `Starlark.getattr`); and `StarlarkOperators` and `StarlarkStrings`, public entry points to
  package-private operators and string methods for Java-implemented types. `StarlarkStrings.lower`
  throws `EvalException`, as MicroProxy's `str.lower` counts its result; `strip` and
  `title(String, StarlarkSemantics)` count theirs with `allocateCurrentLater`.
- `StarlarkThread.chargeSteps(n)` (MicroProxy) charges native work to the step budget and fails at
  once as the interpreter's step check does: at the step limit (spending the rest of it), past the
  allocation budget, or past the deadline, recording the budget in `exceededBudget()`. Upstream's
  native step charging compared `getMaxExecutionSteps()` and threw an unrecorded error.

## Sync from `b0d93f7` to v1.4.1 (`758cc689`)

Taken (issue #265; starlarky's pull request numbers), each described above: #805 (`repr` of a
bytearray is `bytearray(b"...")`), #901 (`HasBinary.Threaded`, the executing evaluation's
`Mutability` for bytes `+` and `*`, `PercentFormat` without a stored thread), #904
(`Structure.Threaded`, `StarlarkOperators`, `StarlarkStrings`), and the JUnit 5 versions of
#901's `EvalUtilsTest` cases (`EvalUtilsThreadedTest`), `StarlarkByteArrayTest` and
`StructureThreadedTest`.

## Kept behind

Upstream interpreter changes from `b0d93f7` to v1.4.1 that are not taken, and why:

- #810 (`PrinterTest` prints a deeply nested list on a thread with a 256 KiB stack): a test-only
  fix to `PrinterTest`, which MicroProxy does not vendor.
- #788's `syntax/InteractiveInput` and its test: REPL support; the REPL is not vendored.
- #908's `StarlarkFunction.withClosureBinding`: only the crypto modules' struct factories use it.
- #895's `EvaluationMetadata` field in `StarlarkEvalWrapper`: the type belongs to the evaluator,
  which is not vendored.
- `libstarlark/pom.xml` (dependency updates and #848's Error Prone plugin): build changes, out
  of scope.
- starlarky's libstarlark differences patch (edited by #810, #901, #904, #908): upstream's own
  record of its fork; MicroProxy records its changes in this file.

The proxy-facing API lives in `org.microproxy.starlark`; nothing outside this module depends on
these classes.
