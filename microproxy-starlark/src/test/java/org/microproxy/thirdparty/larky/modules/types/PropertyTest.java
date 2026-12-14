package org.microproxy.thirdparty.larky.modules.types;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.microproxy.thirdparty.larky.objects.descriptor.LarkyDataDescriptor;

import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkCallable;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;
import org.microproxy.thirdparty.starlark.eval.Tuple;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class PropertyTest {

  @BeforeEach
  void noEvaluationIsCurrent() {
    // StarlarkThreadCurrentTest checks that a finished evaluation leaves no thread current.
    assertNull(StarlarkThread.current());
  }

  private static StarlarkCallable accessor(StarlarkThread expectedThread, Tuple expectedArgs) {
    return new StarlarkCallable() {
      @Override
      public String getName() {
        return "accessor";
      }

      @Override
      public Object call(StarlarkThread thread, Tuple args, Dict<String, Object> kwargs) {
        assertSame(expectedThread, thread);
        assertEquals(expectedArgs, args);
        assertEquals(Dict.empty(), kwargs);
        return "value";
      }
    };
  }

  @Test
  void classAccessReturnsPropertyWithoutCallingGetter() throws Exception {
    try (Mutability mu = Mutability.create("property")) {
      StarlarkThread thread = StarlarkThread.createTransient(mu, StarlarkSemantics.DEFAULT);
      Property property = Property.builder().build();
      LarkyDataDescriptor descriptor = (LarkyDataDescriptor) property;
      assertSame(property, descriptor.__get__(null, null, thread));
      assertSame(property, descriptor.__get__(Starlark.NONE, null, null));
    }
  }

  @Test
  void getWithoutAGetterIsAnEvalException() throws Exception {
    try (Mutability mu = Mutability.create("property")) {
      StarlarkThread thread = StarlarkThread.createTransient(mu, StarlarkSemantics.DEFAULT);
      Property property = Property.builder().build();
      EvalException e = assertThrows(EvalException.class, () -> property.get(thread));
      assertEquals("AttributeError: unreadable attribute", e.getMessage());
      assertEquals("null", property.toString());
    }
  }

  @Test
  void descriptorAccessUsesSuppliedThreadOrFallsBackToCurrentEvaluation() throws Exception {
    try (Mutability current = Mutability.create("current");
         Mutability active = Mutability.create("active")) {
      StarlarkThread currentThread = StarlarkThread.createTransient(current, StarlarkSemantics.DEFAULT);
      StarlarkThread activeThread = StarlarkThread.createTransient(active, StarlarkSemantics.DEFAULT);
      for (StarlarkThread suppliedThread : new StarlarkThread[]{activeThread, null}) {
        StarlarkThread expectedThread = suppliedThread == null ? currentThread : activeThread;
        Property property = Property.builder()
          .fget(accessor(expectedThread, Tuple.of("instance")))
          .fset(accessor(expectedThread, Tuple.of("instance", "assigned")))
          .build();
        LarkyDataDescriptor descriptor = (LarkyDataDescriptor) property;
        try (StarlarkThread.Entry ignored = StarlarkThread.enter(currentThread)) {
          assertEquals("value", descriptor.__get__("instance", null, suppliedThread));
          descriptor.__set__("instance", "assigned", suppliedThread);
        }
      }
    }
  }

  @Test
  void getAndSetUseTheCallersThreadAndNoThreadOutsideAnEvaluationFailsClosed() throws Exception {
    try (Mutability mu = Mutability.create("caller")) {
      StarlarkThread caller = StarlarkThread.createTransient(mu, StarlarkSemantics.DEFAULT);
      Property property = Property.builder()
        .fget(accessor(caller, Tuple.empty()))
        .fset(accessor(caller, Tuple.of("assigned")))
        .build();
      assertEquals("value", property.get(caller));
      property.set("assigned", "name", caller);
      IllegalStateException e = assertThrows(IllegalStateException.class, () -> property.get(null));
      assertTrue(e.getMessage().contains("no Starlark evaluation is active"));
      assertThrows(IllegalStateException.class, () -> property.set("assigned", "name", null));
      assertThrows(IllegalStateException.class,
        () -> ((LarkyDataDescriptor) property).__get__("instance", null, null));
    }
  }

  @Test
  void writeOnlyPropertyReadRaisesAttributeErrorAndSetterStillWorks() throws Exception {
    try (Mutability mu = Mutability.create("write-only property")) {
      StarlarkThread thread = StarlarkThread.createTransient(mu, StarlarkSemantics.DEFAULT);
      Property property = Property.builder()
        .fset(accessor(thread, Tuple.of("instance", "assigned")))
        .build();
      for (StarlarkThread suppliedThread : new StarlarkThread[]{thread, null}) {
        assertSame(property, property.__get__(null, null, suppliedThread));
        assertSame(property, property.__get__(Starlark.NONE, null, suppliedThread));
        assertEquals("AttributeError: unreadable attribute",
          assertThrows(EvalException.class,
            () -> property.__get__("instance", null, suppliedThread)).getMessage());
        try (StarlarkThread.Entry ignored = StarlarkThread.enter(thread)) {
          property.__set__("instance", "assigned", suppliedThread);
        }
      }
    }
  }

  @Test
  void unsupportedWritesAndDeletesRaisePropertyErrors() {
    Property property = Property.builder().build();
    LarkyDataDescriptor descriptor = (LarkyDataDescriptor) property;
    // Let the descriptor methods supply the precise errors, including getter-only properties.
    assertFalse(descriptor.readonly());
    assertFalse(descriptor.optional());
    assertEquals("AttributeError: can't set attribute",
      assertThrows(EvalException.class, () -> descriptor.__set__("instance", "value", null)).getMessage());
    assertEquals("AttributeError: can't delete attribute",
      assertThrows(EvalException.class, () -> descriptor.__delete__("instance", null)).getMessage());
  }

  /**
   * MicroProxy: read with no thread from inside an evaluation (a Starlark call on the same Java
   * thread), the getter and setter run in that evaluation's thread.
   */
  @Test
  void descriptorAccessWithoutThreadRunsInTheCallersThread() throws Exception {
    try (Mutability active = Mutability.create("active")) {
      StarlarkThread activeThread = StarlarkThread.createTransient(active, StarlarkSemantics.DEFAULT);
      Property property = Property.builder()
        .fget(accessor(activeThread, Tuple.of("instance")))
        .fset(accessor(activeThread, Tuple.of("instance", "assigned")))
        .build();
      StarlarkCallable caller = new StarlarkCallable() {
        @Override
        public String getName() {
          return "caller";
        }

        @Override
        public Object call(StarlarkThread thread, Tuple args, Dict<String, Object> kwargs)
            throws EvalException, InterruptedException {
          Object got = property.__get__("instance", null, null);
          property.__set__("instance", "assigned", null);
          return got;
        }
      };
      assertEquals("value", Starlark.call(activeThread, caller, List.of(), Map.of()));
      assertNull(StarlarkThread.current());
    }
  }
}
