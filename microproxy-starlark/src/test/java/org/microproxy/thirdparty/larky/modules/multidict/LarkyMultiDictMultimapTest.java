// Copyright 2026 Very Good Security Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package org.microproxy.thirdparty.larky.modules.multidict;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.common.collect.ListMultimap;
import com.google.common.collect.Maps;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.starlark.stdlib.Stdlib;
import org.microproxy.starlark.stdlib.StdlibEval;
import org.microproxy.thirdparty.starlark.eval.Module;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;

/**
 * A multidict, read from Java, is a read-only ListMultimap of its lines. MicroProxy: without
 * upstream's {@code @vgs//http/headers} cases; the case-insensitive cases use {@code CIMultiDict}.
 */
class LarkyMultiDictMultimapTest {

  private static LarkyMultiDict global(String script, String name) throws Exception {
    return (LarkyMultiDict) StdlibEval.exec("multimap.star", script).getGlobal(name);
  }

  @Test
  void aMultidictIsAListMultimapOfItsLinesInOrder() throws Exception {
    ListMultimap<Object, Object> headers = global("""
        load("@vendor//multidict", "CIMultiDict")
        headers = CIMultiDict([("Set-Cookie", "a=1"), ("X-Trace", "one"), ("set-cookie", "b=2")])
        """, "headers");

    // not a java.util.Map, which would show one value per key
    assertFalse(((Object) headers) instanceof Map);
    assertEquals(3, headers.size());
    assertEquals(
        List.of(Maps.immutableEntry("Set-Cookie", "a=1"), Maps.immutableEntry("X-Trace", "one"),
            Maps.immutableEntry("set-cookie", "b=2")),
        List.copyOf(headers.entries()));
    assertEquals(List.of("a=1", "one", "b=2"), List.copyOf(headers.values()));
    // case-insensitive, as the multidict is
    assertEquals(List.of("a=1", "b=2"), List.copyOf(headers.get("SET-COOKIE")));
    assertTrue(headers.containsKey("x-trace"));
    assertTrue(headers.containsEntry("set-cookie", "a=1"));
    assertFalse(headers.containsEntry("set-cookie", "one"));
    assertEquals(List.of("Set-Cookie", "X-Trace"), List.copyOf(headers.keySet()));
    assertEquals(3, headers.keys().size());
    assertEquals(List.of("Set-Cookie", "X-Trace"), List.copyOf(headers.asMap().keySet()));
    assertEquals(List.of("a=1", "b=2"), List.copyOf(headers.asMap().get("Set-Cookie")));
  }

  @Test
  void aCaseSensitiveMultidictMatchesKeysExactly() throws Exception {
    ListMultimap<Object, Object> md = global("""
        load("@vendor//multidict", "MultiDict")
        md = MultiDict([("A", "1"), ("a", "2"), ("A", "3")])
        """, "md");

    assertEquals(List.of("1", "3"), List.copyOf(md.get("A")));
    assertEquals(List.of("2"), List.copyOf(md.get("a")));
    assertEquals(List.of("A", "a"), List.copyOf(md.keySet()));
  }

  @Test
  void theViewIsReadOnly() throws Exception {
    ListMultimap<Object, Object> md = global("""
        load("@vendor//multidict", "MultiDict")
        md = MultiDict([("A", "1")])
        """, "md");

    assertThrows(UnsupportedOperationException.class, () -> md.put("B", "2"));
    assertThrows(UnsupportedOperationException.class, () -> md.removeAll("A"));
    assertThrows(UnsupportedOperationException.class, () -> md.replaceValues("A", List.of("2")));
    assertThrows(UnsupportedOperationException.class, md::clear);
    assertEquals(1, md.size());
  }

  @Test
  void theViewFollowsChangesTheScriptMakes() throws Exception {
    Module module = StdlibEval.exec("multimap_view.star", """
        load("@vendor//multidict", "CIMultiDict")
        def build():
            return CIMultiDict([("A", "1")])
        def add(md):
            md.add("a", "2")
        """);
    StarlarkSemantics semantics = Stdlib.withPythonStrings(StarlarkSemantics.DEFAULT);
    try (Mutability mutability = Mutability.create("multimap-view")) {
      StarlarkThread thread = StarlarkThread.createTransient(mutability, semantics);
      try (StarlarkThread.Entry ignored = StarlarkThread.enter(thread)) {
        LarkyMultiDict md =
            (LarkyMultiDict) Starlark.call(thread, module.getGlobal("build"), List.of(), Map.of());
        List<Object> values = md.get("A");
        assertEquals(List.of("1"), List.copyOf(values));

        Starlark.call(thread, module.getGlobal("add"), List.of(md), Map.of());

        assertEquals(List.of("1", "2"), List.copyOf(values));
        assertEquals(2, md.entries().size());
      }
    }
  }

  /** An istr key is a script object: hashing it from Java, after evaluation, must not call into Starlark. */
  @Test
  void istrKeysAreReadableFromJavaAfterEvaluation() throws Exception {
    for (String ctor : List.of("CIMultiDict", "MultiDict")) {
      ListMultimap<Object, Object> md = global("""
          load("@vendor//multidict", "CIMultiDict", "MultiDict", "istr")
          md = %s([(istr("Set-Cookie"), "a=1"), ("X-Trace", "one"), (istr("set-cookie"), "b=2")])
          key = istr("Set-Cookie")
          """.formatted(ctor), "md");
      boolean ci = ctor.equals("CIMultiDict");

      // an istr key shows as its string, in every view
      assertEquals(ci ? 2 : 3, md.keySet().size(), ctor);
      assertEquals(ci ? List.of("Set-Cookie", "X-Trace") : List.of("Set-Cookie", "X-Trace", "set-cookie"),
          List.copyOf(md.keySet()), ctor);
      assertTrue(md.keySet().contains("X-Trace"), ctor);
      assertTrue(md.keySet().contains("Set-Cookie"), ctor);
      assertEquals(ci ? 2 : 3, md.asMap().size(), ctor);
      assertEquals(List.of("a=1"), List.copyOf(md.asMap().get("Set-Cookie")).subList(0, 1), ctor);
      assertTrue(md.containsKey("Set-Cookie"), ctor);
      assertTrue(md.containsEntry("Set-Cookie", "a=1"), ctor);
      assertEquals(ci ? List.of("a=1", "b=2") : List.of("a=1"), List.copyOf(md.get("Set-Cookie")), ctor);
      assertEquals(3, md.keys().size(), ctor);
      assertEquals(1, md.keys().count("X-Trace"), ctor);
      assertEquals("Set-Cookie", List.copyOf(md.entries()).get(0).getKey(), ctor);
      assertEquals(3, md.entries().size(), ctor);
      md.entries().hashCode();
      md.keySet().hashCode();
      md.asMap().hashCode();
    }
  }
}
