package org.microproxy.thirdparty.larky.modules.types;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class PropertyTest {

  /**
   * Runs {@code body} on a new Java thread, where no Starlark call is running, so that {@link
   * StarlarkThread#current()} is null. (On a test runner's thread it need not be: a call that
   * fails while binding its arguments leaves its frame pushed, so an earlier test's thread can
   * remain current there.)
   */
  private static void onFreshThread(Executable body) throws Exception {
    Throwable[] failure = new Throwable[1];
    Thread t = new Thread(() -> {
      try {
        assertNull(StarlarkThread.current());
        body.execute();
      } catch (Throwable e) {
        failure[0] = e;
      }
    });
    t.start();
    t.join();
    if (failure[0] instanceof Exception e) {
      throw e;
    }
    if (failure[0] instanceof Error e) {
      throw e;
    }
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
      Property property = Property.builder().thread(thread).build();
      LarkyDataDescriptor descriptor = (LarkyDataDescriptor) property;
      assertSame(property, descriptor.__get__(null, null, thread));
      assertSame(property, descriptor.__get__(Starlark.NONE, null, null));
    }
  }

  @Test
  void descriptorAccessUsesActiveThreadOrFallsBackToCreatingThread() throws Exception {
    onFreshThread(() -> {
      try (Mutability creating = Mutability.create("creating");
           Mutability active = Mutability.create("active")) {
        StarlarkThread creatingThread = StarlarkThread.createTransient(creating, StarlarkSemantics.DEFAULT);
        StarlarkThread activeThread = StarlarkThread.createTransient(active, StarlarkSemantics.DEFAULT);
        for (StarlarkThread suppliedThread : new StarlarkThread[]{activeThread, null}) {
          StarlarkThread expectedThread = suppliedThread == null ? creatingThread : activeThread;
          Property property = Property.builder()
            .thread(creatingThread)
            .fget(accessor(expectedThread, Tuple.of("instance")))
            .fset(accessor(expectedThread, Tuple.of("instance", "assigned")))
            .build();
          LarkyDataDescriptor descriptor = (LarkyDataDescriptor) property;
          assertEquals("value", descriptor.__get__("instance", null, suppliedThread));
          descriptor.__set__("instance", "assigned", suppliedThread);
        }
      }
    });
  }

  @Test
  void writeOnlyPropertyReadRaisesAttributeErrorAndSetterStillWorks() throws Exception {
    onFreshThread(() -> {
      try (Mutability mu = Mutability.create("write-only property")) {
        StarlarkThread thread = StarlarkThread.createTransient(mu, StarlarkSemantics.DEFAULT);
        Property property = Property.builder()
          .thread(thread)
          .fset(accessor(thread, Tuple.of("instance", "assigned")))
          .build();
        for (StarlarkThread suppliedThread : new StarlarkThread[]{thread, null}) {
          assertSame(property, property.__get__(null, null, suppliedThread));
          assertSame(property, property.__get__(Starlark.NONE, null, suppliedThread));
          assertEquals("AttributeError: unreadable attribute",
            assertThrows(EvalException.class,
              () -> property.__get__("instance", null, suppliedThread)).getMessage());
          property.__set__("instance", "assigned", suppliedThread);
        }
      }
    });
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
   * MicroProxy: a property made while a shared module loads keeps the loader's thread. Read with
   * no thread from inside another evaluation, its getter and setter run in that evaluation's
   * thread (StarlarkThread.current()), not the loader's.
   */
  @Test
  void descriptorAccessWithoutThreadRunsInTheCallersThread() throws Exception {
    try (Mutability creating = Mutability.create("creating");
         Mutability active = Mutability.create("active")) {
      StarlarkThread creatingThread = StarlarkThread.createTransient(creating, StarlarkSemantics.DEFAULT);
      StarlarkThread activeThread = StarlarkThread.createTransient(active, StarlarkSemantics.DEFAULT);
      Property property = Property.builder()
        .thread(creatingThread)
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
    }
  }
}
