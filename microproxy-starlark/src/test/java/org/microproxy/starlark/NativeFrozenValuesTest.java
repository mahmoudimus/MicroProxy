package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Mutability;

/**
 * A native multidict or urllib request in a script's globals is frozen with them and read by every
 * evaluation of the script at once, so each method that changes one must fail before it changes
 * anything: the multidict's entries and version, and the request's fields, stay as they were.
 */
class NativeFrozenValuesTest {

    private static final String SOURCE = """
            load("@vendor//multidict", "multidict")
            load("@stdlib//urllib/request", "Request")

            MD = multidict.CIMultiDict([("A", "1"), ("a", "2"), ("b", "3")])
            OTHER = multidict.MultiDict([("a", "9"), ("c", "8")])
            REQ = Request("http://shared.example/p", data="x", headers={"x-a": "1"})

            def md_add():
                MD.add("c", "4")
            def md_extend():
                MD.extend([("c", "4")])
            def md_extend_multidict():
                MD.extend(OTHER)
            def md_update():
                MD.update(a="5")
            def md_update_multidict():
                MD.update(OTHER)
            def md_clear():
                MD.clear()
            def md_setitem():
                MD["a"] = "5"
            def md_setitem_new():
                MD["z"] = "5"
            def md_delitem():
                MD.__delitem__("a")
            def md_setdefault():
                MD.setdefault("z", "5")
            def md_popone():
                MD.popone("a")
            def md_pop():
                MD.pop("b")
            def md_popall():
                MD.popall("a")
            def md_popitem():
                MD.popitem()
            def md_setattr():
                MD.extra = 1
            def req_add_header():
                REQ.add_header("x-b", "2")
            def req_add_unredirected_header():
                REQ.add_unredirected_header("x-b", "2")
            def req_remove_header():
                REQ.remove_header("X-a")
            def req_set_proxy():
                REQ.set_proxy("proxy.example", "http")
            def req_parse():
                REQ._parse()
            def req_full_url():
                REQ.full_url = "http://other.example/"
            def req_data():
                REQ.data = "y"
            def req_method():
                REQ.method = "PUT"
            def req_field():
                REQ.host = "other.example"
            def req_new_attribute():
                REQ.extra = 1
            def req_init():
                REQ.__init__("http://other.example/")

            def state():
                return [
                    multidict.getversion(MD),
                    [list(item) for item in MD.items()],
                    REQ.get_full_url(),
                    REQ.host,
                    REQ.data,
                    REQ.get_method(),
                    [list(item) for item in REQ.header_items()],
                ]
            """;

    private static final List<String> CHANGES = List.of(
            "md_add", "md_extend", "md_extend_multidict", "md_update", "md_update_multidict",
            "md_clear", "md_setitem", "md_setitem_new", "md_delitem", "md_setdefault", "md_popone",
            "md_pop", "md_popall", "md_popitem", "md_setattr",
            "req_add_header", "req_add_unredirected_header", "req_remove_header", "req_set_proxy",
            "req_parse", "req_full_url", "req_data", "req_method", "req_field", "req_new_attribute",
            "req_init");

    private static Object state(StarlarkScript script) throws Exception {
        try (Mutability mu = Mutability.create("state")) {
            return script.call("state", mu).toString();
        }
    }

    @Test
    void everyChangeToAFrozenNativeValueFailsAndChangesNothing() throws Exception {
        StarlarkScript script = StarlarkScript.compile(
                SOURCE, "frozen_native.star", StarlarkScript.Limits.DEFAULT, Map.of());
        Object before = state(script);
        for (String change : CHANGES) {
            EvalException e = assertThrows(EvalException.class, () -> {
                try (Mutability mu = Mutability.create(change)) {
                    script.call(change, mu);
                }
            }, change);
            assertTrue(e.getMessage().contains("frozen"), change + ": " + e.getMessage());
            assertEquals(before, state(script), change);
        }
    }
}
