package org.microproxy.thirdparty.larky.modules.types;

import org.microproxy.thirdparty.larky.objects.descriptor.LarkyDataDescriptor;
import org.microproxy.thirdparty.larky.objects.type.LarkyType;
import org.microproxy.thirdparty.larky.parser.StarlarkUtil;

import org.microproxy.thirdparty.starlark.annot.Param;
import org.microproxy.thirdparty.starlark.annot.StarlarkMethod;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkCallable;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;
import org.microproxy.thirdparty.starlark.eval.StarlarkValue;
import org.microproxy.thirdparty.starlark.eval.Tuple;

import javax.annotation.Nullable;
public class Property implements StarlarkValue, LarkyDataDescriptor {

  final private StarlarkCallable fget;
  final private StarlarkCallable fset;

  Property(StarlarkCallable fget, StarlarkCallable fset) {
    this.fget = fget;
    this.fset = fset;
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
    // A property made at module load is shared by every script that loads the module: without a
    // thread, run in the caller's evaluation, and fail closed outside one.
    return Starlark.call(
        StarlarkUtil.orRequireCaller(thread), this.fget, Tuple.of(obj), Dict.empty());
  }

  @Override
  public void __set__(Object obj, Object value, @Nullable StarlarkThread thread)
      throws InterruptedException, EvalException {
    if (this.fset == null) {
      throw new EvalException("AttributeError: can't set attribute");
    }
    Starlark.call(
        StarlarkUtil.orRequireCaller(thread), this.fset, Tuple.of(obj, value), Dict.empty());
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

    public Builder fget(StarlarkCallable fget) {
      this.fget = fget;
      return this;
    }

    public Builder fset(StarlarkCallable fset) {
      this.fset = fset;
      return this;
    }

    public Property build() {
      return new Property(fget, fset);
    }
  }

  /**
   * Calls the getter with no arguments on {@code thread}, the caller's thread. A property does
   * not keep the thread that created it: it is shared by everything that holds it (a struct in a
   * loaded module, ...), and an evaluation's thread is finished when that evaluation is.
   *
   * @param thread the calling thread; the {@linkplain StarlarkThread#current() current} one when
   *     null
   */
  @StarlarkMethod(
    name = "get",
    doc = "call",
    useStarlarkThread = true
  )
  public Object get(@Nullable StarlarkThread thread) throws InterruptedException, EvalException {
    if (this.fget == null) {
      // a Java host can build a property without a getter; as __get__ does
      throw new EvalException("AttributeError: unreadable attribute");
    }
    return Starlark.call(
        StarlarkUtil.orRequireCaller(thread), this.fget, Tuple.empty(), Dict.empty());
  }

  /** As {@link #get}: calls the setter with {@code val} on the caller's thread. */
  // The parameters are declared so that Starlark checks the call. Without them every call failed
  // with a Java reflection error that showed this method's Java signature to the script.
  @StarlarkMethod(
    name = "set",
    doc = "Calls the setter with val. field_name names the field in the error if there is none.",
    parameters = {
      @Param(name = "val"),
      @Param(name = "field_name", defaultValue = "''", named = true)
    },
    useStarlarkThread = true
  )
  public Object set(Object val, String fieldName, @Nullable StarlarkThread thread)
      throws InterruptedException, EvalException {
    if(this.fset == null) {
      throw new EvalException(String.format(
          "Property (%1$s) does not define a setter!", fieldName));
    }
    return Starlark.call(
        StarlarkUtil.orRequireCaller(thread), this.fset, Tuple.of(val), Dict.empty());
  }

  @Override
  public String toString() {
    return String.valueOf(fget);
  }
}
