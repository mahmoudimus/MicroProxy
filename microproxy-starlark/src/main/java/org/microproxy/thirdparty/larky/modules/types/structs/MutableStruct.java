package org.microproxy.thirdparty.larky.modules.types.structs;

import org.microproxy.thirdparty.larky.modules.types.Property;
import org.microproxy.thirdparty.larky.modules.types.PyProtocols;
import org.microproxy.thirdparty.larky.parser.StarlarkUtil;

import org.microproxy.thirdparty.starlark.annot.StarlarkMethod;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkEvalWrapper;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;

import javax.annotation.Nullable;

import org.microproxy.thirdparty.larky.modules.utils.Sneaky;

class MutableStruct extends SimpleStruct {
  // The struct's own freeze state: the Mutability of the thread that created it. Not the thread.
  private final Mutability mutability;

  MutableStruct(Dict<String, Object> fields, Mutability mutability) {
    super(fields);
    this.mutability = mutability;
  }

  @Override
  @StarlarkMethod(name = PyProtocols.__DICT__, structField = true)
  public Dict<String, Object> dunderDict() throws EvalException {
    return composeAndFillDunderDictBuilder()
        .build(this.mutability);
  }

  @Override
  public Object getField(String name, @Nullable StarlarkThread thread) {
    Object field = super.getField(name, thread);
    /* if we have assigned a field that is a descriptor, we can invoke it */
    if (field == null
        || !Property.class.isAssignableFrom(field.getClass())) {
      return field;
    }
    final Property field1 = (Property) field;
    try {
      // on the caller's thread (the current evaluation's when the caller has none)
      return field1.get(thread);
    } catch (EvalException exception) {
      String s = String.format(
        "Exception encountered for property '%s' pointing to: '%s': %s",
        name, field, exception
      );
      throw new StarlarkEvalWrapper.Exc.RuntimeEvalException(s, exception, thread);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new StarlarkEvalWrapper.Exc.RuntimeEvalException(e, thread);
    }
  }

  @Override
  public void setField(String name, Object value) throws EvalException {
    if (this.mutability.isFrozen()) {
      throw new EvalException("Attempting to update a frozen structure");
    }
    Object field = this.fields.get(name);
    /* if we have assigned a field that is a descriptor, we can invoke it */
    if (field == null
          || !Property.class.isAssignableFrom(field.getClass())
          || Property.class.isAssignableFrom(value.getClass())) {
      ((Dict<String, Object>) fields).putEntry(name, value);
      return;
    }

    try {
      ((Property) field).set(value, name, StarlarkUtil.requireCaller());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new EvalException(e);
    }
  }

  @Override
  public String toString() {
    try {
      String result;
      if (this.fields.containsKey("data")) {
        result = this.fields.get("data").toString();
      } else {
        Dict<String, Object> d = Dict.cast(this.fields, String.class, Object.class, "cast");
        result = Starlark.repr(d, StarlarkSemantics.DEFAULT);
      }
      return result;
    } catch (Throwable sneaky) {
      throw Sneaky.sneakyThrow(sneaky);
    }
  }

}
