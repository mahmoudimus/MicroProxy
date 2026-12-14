/*
 * Copyright 2026 Very Good Security Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.microproxy.thirdparty.larky.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.microproxy.starlark.stdlib.Stdlib;
import org.microproxy.starlark.stdlib.StdlibEval;
import org.microproxy.thirdparty.starlark.eval.Module;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;

/**
 * Reading or writing a field runs its property's getter or setter (or {@code __getattr__}) on the
 * thread of the code that does it: the interpreter passes its thread ({@code Structure.Threaded}).
 *
 * <p>Each case calls a function on one thread while another is the current evaluation, and checks
 * which thread printed. MicroProxy: the module is evaluated as a library module is ({@link
 * StdlibEval}), and "current" is entered with {@link StarlarkThread#enter} (upstream's
 * {@code CurrentEvaluation.enter}).
 */
class ThreadedFieldAccessTest {

  // the semantics of library modules (Stdlib's)
  private static final StarlarkSemantics SEMANTICS = Stdlib.withPythonStrings(StarlarkSemantics.DEFAULT);

  private static Module module;

  @BeforeAll
  static void evaluate() throws Exception {
    module = StdlibEval.exec("threaded_fields.star", """
        load("@stdlib//larky", larky="larky")
        load("@stdlib//types", types="types")

        def _get(*args):
            print("get")
            return 1

        def _set(*args):
            print("set")

        FROZEN = larky.mutablestruct(p=larky.property(_get, _set))
        HOOKED = larky.struct(__getattr__=lambda name: _get())
        K = types.new_class("K", (), {}, lambda ns: ns.update({"p": larky.property(_get, _set)}))
        INSTANCE = K()

        def struct_read():
            return FROZEN.p

        def struct_getattr_hook():
            return HOOKED.other

        def struct_write():
            s = larky.mutablestruct(p=larky.property(_get, _set))
            s.p = 2

        def struct_augmented_write():
            s = larky.mutablestruct(p=larky.property(_get, _set))
            s.p += 2

        def struct_setattr():
            s = larky.mutablestruct(p=larky.property(_get, _set))
            setattr(s, "p", 2)

        def instance_read():
            return INSTANCE.p

        def instance_write():
            k = K()
            k.p = 2
        """);
  }

  /** What each thread printed when {@code function} ran on "caller" while "current" was the current evaluation. */
  private static List<String> printed(String function) throws Exception {
    List<String> printed = new ArrayList<>();
    try (Mutability mu = Mutability.create("test")) {
      StarlarkThread current = StarlarkThread.createTransient(mu, SEMANTICS);
      current.setPrintHandler((thread, message) -> printed.add("current: " + message));
      StarlarkThread caller = StarlarkThread.createTransient(mu, SEMANTICS);
      caller.setPrintHandler((thread, message) -> printed.add("caller: " + message));
      try (StarlarkThread.Entry ignored = StarlarkThread.enter(current)) {
        Starlark.call(caller, module.getGlobal(function), List.of(), Map.of());
      }
    }
    return printed;
  }

  @Test
  void aStructPropertyIsReadOnTheCallersThread() throws Exception {
    assertEquals(List.of("caller: get"), printed("struct_read"));
    assertEquals(List.of("caller: get"), printed("struct_getattr_hook"));
  }

  @Test
  void aStructPropertyIsSetOnTheCallersThread() throws Exception {
    assertEquals(List.of("caller: set"), printed("struct_write"));
    assertEquals(List.of("caller: get", "caller: set"), printed("struct_augmented_write"));
    assertEquals(List.of("caller: set"), printed("struct_setattr"));
  }

  @Test
  void anInstancePropertyIsReadAndSetOnTheCallersThread() throws Exception {
    assertEquals(List.of("caller: get"), printed("instance_read"));
    assertEquals(List.of("caller: set"), printed("instance_write"));
  }
}
