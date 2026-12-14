package org.microproxy.starlark.stdlib;

import com.google.common.collect.ImmutableMap;
import java.util.ArrayDeque;
import java.util.Map;
import org.microproxy.thirdparty.starlark.eval.Module;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;
import org.microproxy.thirdparty.starlark.syntax.ParserInput;
import org.microproxy.thirdparty.starlark.syntax.Program;
import org.microproxy.thirdparty.starlark.syntax.StarlarkFile;

/**
 * Runs a script as a standard-library module runs (the library's environment and its loads), for
 * tests of ported library code that need Python's builtins ({@code next}, {@code type}, ...).
 */
public final class StdlibEval {

    private static final Stdlib.Loader LOADER = new Stdlib.Loader(Stdlib.NATIVES);

    private StdlibEval() {}

    /** Runs {@code source} with the default allocation budget of a hook call; returns its module. */
    public static Module exec(String name, String source) throws Exception {
        return exec(name, source, Map.of(), org.microproxy.starlark.StarlarkScript.Limits.DEFAULT_MAX_ALLOC_BYTES);
    }

    /**
     * Runs {@code source}, with {@code extra} predeclared beside the library's environment and an
     * allocation budget of {@code maxAllocBytes}; returns its module.
     */
    public static Module exec(String name, String source, Map<String, Object> extra, long maxAllocBytes)
            throws Exception {
        Map<String, Object> env = extra.isEmpty() ? Stdlib.ENVIRONMENT
                : ImmutableMap.<String, Object>builder().putAll(Stdlib.ENVIRONMENT).putAll(extra).buildKeepingLast();
        Module module = Module.withPredeclared(Stdlib.MODULE_SEMANTICS, env);
        StarlarkFile file = StarlarkFile.parse(ParserInput.fromString(source, name), Stdlib.MODULE_FILE_OPTIONS);
        Program program = Program.compileFile(file, module);
        Map<String, Module> loads = LOADER.loadAll(program.getLoads(), true, new ArrayDeque<>());
        try (Mutability mu = Mutability.create(name)) {
            StarlarkThread thread = StarlarkThread.createTransient(mu, Stdlib.MODULE_SEMANTICS);
            thread.setLoader(loads::get);
            thread.setMaxExecutionSteps(100_000_000L);
            thread.setMaxAllocatedBytes(maxAllocBytes);
            thread.setPrintHandler((t, msg) -> {});
            try (StarlarkThread.Entry ignored = StarlarkThread.enter(thread)) {
                Starlark.execFileProgram(program, module, thread);
            }
        }
        return module;
    }
}
