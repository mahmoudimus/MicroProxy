package org.microproxy.thirdparty.larky.modules.types;

import org.microproxy.thirdparty.larky.objects.descriptor.LarkyDataDescriptor;
import org.microproxy.thirdparty.larky.objects.type.LarkyType;
import org.microproxy.thirdparty.larky.parser.StarlarkUtil;

import org.microproxy.thirdparty.starlark.annot.StarlarkAnnotations;
import org.microproxy.thirdparty.starlark.annot.StarlarkMethod;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkCallable;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;
import org.microproxy.thirdparty.starlark.eval.StarlarkValue;
import org.microproxy.thirdparty.starlark.eval.Tuple;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;
import javax.annotation.Nullable;
public class Property implements StarlarkValue, LarkyDataDescriptor {

  final private StarlarkCallable fget;
  final private StarlarkCallable fset;
  final private StarlarkThread thread;

  Property(StarlarkCallable fget, StarlarkCallable fset, StarlarkThread thread) {
    this.fget = fget;
    this.fset = fset;
    this.thread = thread;
  }

  @Override
  public Object __get__(Object obj, LarkyType type, @Nullable StarlarkThread thread)
      throws InterruptedException, EvalException {
    if (obj == null || obj == Starlark.NONE) {
      return this;
    }
    if (this.fget == null) {
      throw new EvalException("AttributeError: unreadable attribute");
    }
    // MicroProxy: a property made at module load is shared by every script that loads the
    // module, so fall back to the calling thread rather than the creator's.
    return Starlark.call(
        thread != null ? thread : StarlarkUtil.callerOr(this.thread),
        this.fget, Tuple.of(obj), Dict.empty());
  }

  @Override
  public void __set__(Object obj, Object value, @Nullable StarlarkThread thread)
      throws InterruptedException, EvalException {
    if (this.fset == null) {
      throw new EvalException("AttributeError: can't set attribute");
    }
    Starlark.call(
        thread != null ? thread : StarlarkUtil.callerOr(this.thread),
        this.fset, Tuple.of(obj, value), Dict.empty());
  }

  @Override
  public void __delete__(Object obj, @Nullable StarlarkThread thread) throws EvalException {
    throw new EvalException("AttributeError: can't delete attribute");
  }

  @Override
  public boolean readonly() {
    // Dispatch to __set__ even without fset so it supplies the property-specific error.
    return false;
  }

  @Override
  public boolean optional() {
    return false;
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builds a {@link Property}. */
  public static final class Builder {
    private StarlarkCallable fget;
    private StarlarkCallable fset;
    private StarlarkThread thread;

    public Builder fget(StarlarkCallable fget) {
      this.fget = fget;
      return this;
    }

    public Builder fset(StarlarkCallable fset) {
      this.fset = fset;
      return this;
    }

    public Builder thread(StarlarkThread thread) {
      this.thread = thread;
      return this;
    }

    public Property build() {
      return new Property(fget, fset, thread);
    }
  }

  @StarlarkMethod(
    name = "get",
    doc = "call"
  )
  public Object get() throws InterruptedException, EvalException {
    return Starlark.call(StarlarkUtil.callerOr(this.thread), this.fget, Tuple.empty(), Dict.empty());
  }

  @StarlarkMethod(
    name = "set",
    doc = "call"
  )
  public Object set(Object val, String fieldName) throws InterruptedException, EvalException {
    if(this.fset == null) {
      throw new EvalException(String.format(
          "Property (%1$s) does not define a setter!", fieldName));
    }
    return Starlark.call(StarlarkUtil.callerOr(this.thread), this.fset, Tuple.of(val), Dict.empty());
  }

  public Object call() throws NoSuchMethodException, EvalException {
    return call(null, null);
  }
  /**
   * Invokes this method using {@code obj} as a target and {@code args} as Java arguments.
   *
   * <p>Methods with {@code void} return type return {@code None} following Python convention.
   *
   * <p>The Mutability is used if it is necessary to allocate a Starlark copy of a Java result.
   */
  public Object call(Object[] args, @Nullable Mutability mu) throws NoSuchMethodException, EvalException {
    Object result = null;
    Method method = null;

    try {
      if(args != null && args.length == 2) {
        method = this.getClass().getMethod("set", Object.class, String.class);
        result = method.invoke(this, args[0], String.valueOf(args[1]));
      }
      else {
        method = this.getClass().getMethod("get");
        result = method.invoke(this);
      }
    } catch (IllegalArgumentException | IllegalAccessException ex) {
      // "Can't happen": unexpected type mismatch.
      // Show details to aid debugging (see e.g. b/162444744).
      StringBuilder buf = new StringBuilder();
      buf.append(
          String.format(
              "IllegalArgumentException (%s) in Starlark call of %s, obj=%s (%s), args=[",
              ex.getMessage(), method, Starlark.repr(this, StarlarkSemantics.DEFAULT), Starlark.type(this)));
      String sep = "";
      for (Object arg : args) {
        buf.append(String.format("%s%s (%s)", sep, Starlark.repr(arg, StarlarkSemantics.DEFAULT), Starlark.type(arg)));
        sep = ", ";
      }
      buf.append(']');
      throw new IllegalArgumentException(buf.toString());

    } catch (InvocationTargetException e) {
      throw new EvalException(e.getCause());
    }
    if (method.getReturnType().equals(Void.TYPE)) {
      return Starlark.NONE;
    }

    StarlarkMethod starlarkMethod = StarlarkAnnotations.getStarlarkMethod(method);
    assert starlarkMethod != null;

    if (result == null && !starlarkMethod.allowReturnNones()) {
      throw new IllegalStateException(
          "method invocation returned null: " +
              starlarkMethod.name() +
              Tuple.copyOf(Arrays.asList(args)));
    }
    return StarlarkUtil.valueToStarlark(result);
  }

  @Override
  public String toString() {
    return fget.toString();
  }
}
