package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpFiltersChain;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** Rules that send something to a server match only servers whose name nobody else can have. */
class ServerNamesTest {

    private static boolean matches(FlowFilter filter, String url) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, url);
        return filter.matches(FlowFilter.flow(r, url, null));
    }

    @ParameterizedTest
    @CsvSource(textBlock = """
            bank.test,          bank.test,                true
            bank\\.test,        www.bank.test,            true
            bank.test,          BANK.TEST.:8443,          true
            bank.test,          bank.test.evil.example,   false
            bank.test,          evilbank.test,            false
            bank.test,          evil-bank.test,           false
            bank.test,          bankxtest.example,        false
            bank.test,          bank.testing,             false
            192.0.2.7,          192.0.2.7,                true
            192.0.2.7,          192.0.2.70,               false
            192.0.2.7,          evil.192.0.2.7,           false
            2001:db8::1,        [2001:db8:0:0::1]:8080,   true
            2001:db8::1,        [2001:db8::12],           false
            '\\[2001:db8::1\\]', [2001:DB8::1],           true
            """)
    void aPlainNameIsThatHost(String rule, String host, boolean expected) {
        String argument = rule.replace("\\\\", "\\");
        assertEquals(expected, matches(FlowFilter.parse("~d " + argument).forServer(), "http://" + host + "/"), argument);
        assertEquals(List.of(), FlowFilter.parse("~d " + argument).looseParts());
    }

    /** Behind a {@code !}, finding more sends less. */
    @Test
    void anExclusionGoesOnSearching() {
        FlowFilter f = FlowFilter.parse("!~d bank.test").forServer();
        assertFalse(matches(f, "http://bank.test.evil.example/"));
        assertTrue(matches(f, "http://shop.test/"));
        assertFalse(matches(FlowFilter.parse("!(!~d bank.test)").forServer(), "http://bank.test.evil.example/"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"^bank\\.test$", "^(www|api)\\.bank\\.test$", "^(?:.*\\.)?bank\\.test$", "^.+\\.bank\\.test$",
        "^[^.]+\\.bank\\.test$", "^api[0-9]+\\.bank\\.test$", "^api-\\d{1,3}\\.bank\\.test$", "^([a-z0-9-]+\\.)*bank\\.test$",
        "^bank\\.(com|test)$", "^192\\.0\\.2\\.\\d+$", "^10\\.0\\.[0-9]{1,3}\\.[0-9]{1,3}$", "^(api[0-9]|www)\\.bank\\.test$"})
    void aWholeHostIsFine(String regex) {
        assertTrue(ServerNames.wholeHost(regex), regex);
    }

    @ParameterizedTest
    @ValueSource(strings = {"^bank\\.test", "bank\\.test$", "^bank.test$", "^api.bank\\.test$", "^.*bank\\.test$", "^\\w+bank\\.test$",
        "^[^.]*bank\\.test$", "^bank\\..*$", "^bank\\.test|shop\\.test$", "^bank\\.test\\$", "^[a-z.]+$", "^(evil|x)*bank\\.test$",
        "^[+-9]+\\.bank\\.test$|", "(?i)^bank\\.test$", "^bank\\.test(?=x)$", "^bank\\Q.\\Etest$", "^$", "^.$", "^(.*)bank\\.test$",
        "^[^.]+(evil)?bank\\.test$", "^bank\\.test$|x",
        "^bank\\.[a-z]+$", "^bank\\.com[a-z]*$", "^bank\\.com?$", "^bank\\.co[mn]$", "^bank\\.co(\\.uk)?$", "^bank\\.(test|[a-z]+)$",
        "^bank\\.([a-z]+|test)$", "^bank\\.te(st)?$", "^bank\\.com[0-9]*$"})
    void whatAnotherCanRegisterIsNot(String regex) {
        assertFalse(ServerNames.wholeHost(regex), regex);
        assertEquals(1, FlowFilter.parse("~d \"" + regex.replace("\\", "\\\\") + "\"").looseParts().size(), regex);
    }

    @ParameterizedTest
    @ValueSource(strings = {"^(.+\\.)?bank\\.example:443$", "\\.bank\\.example:443$", "^localhost:", "^bank\\.example:\\d+$", "^bank\\.example:(443|8443)$",
        "^(?:www|api)\\.bank\\.example:"})
    void aWholeHostAndPortIsFine(String regex) {
        assertEquals(List.of(), LooseServerRules.ofIgnoredHosts(List.of(regex)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"bank\\.example", "bank\\.example:443$", "^bank.example:443$", "^bank\\.example", "^10\\.", "^bank\\.example:?", "^bank\\.example:|x"})
    void aHostAndPortThatAnotherCanHaveIsNot(String regex) {
        assertEquals(1, LooseServerRules.ofIgnoredHosts(List.of(regex)).size(), regex);
    }

    @ParameterizedTest
    @ValueSource(strings = {"^https://bank\\.test/", "^https?://bank\\.test/login$", "^https:\\/\\/bank\\.test\\/", "^https://bank\\.test:8443/a.*b",
        "^http(s)?://(www|api)\\.bank\\.test(:\\d+)?/", "^https://[^/?#.]+\\.bank\\.test/", "^https://bank\\.test$"})
    void aWholeUrlHostIsFine(String regex) {
        assertTrue(ServerNames.wholeUrlHost(regex), regex);
    }

    @ParameterizedTest
    @ValueSource(strings = {"bank\\.test", "https://bank\\.test/", "^https://bank\\.test", "^https://bank.test/", "^https://.*\\.bank\\.test/",
        "^https://[^/]+\\.bank\\.test/", "^https://bank\\.test/?", "^https://bank\\.test/|x", "^.*://bank\\.test/", "^https://bank\\.test(/|x)", "/login",
        "^https://[^.]+\\.bank\\.test/", "^https://bank\\.com?/", "^https://bank\\.[a-z]+/", "^https://bank\\.[a-z]+(:\\d+)?/"})
    void aUrlThatAnotherCanHaveIsNot(String regex) {
        assertFalse(ServerNames.wholeUrlHost(regex), regex);
        assertEquals(1, FlowFilter.parse("~u \"" + regex.replace("\\", "\\\\") + "\"").looseParts().size(), regex);
    }

    @ParameterizedTest
    @CsvSource(delimiter = ';', textBlock = """
            ~all;0
            ~m POST;0
            ~d bank.test & ~u /login;0
            ~d bank.test | ~u /login;1
            !~u /public;0
            !(~d bank.test & !~u /login);1
            ~hq "^Host: bank\\\\.test$";0
            ~hq "Host: bank";1
            ~h ^x-tenant;0
            """)
    void onlyPartsThatDecideAreNamed(String expression, int parts) {
        assertEquals(parts, FlowFilter.parse(expression).looseParts().size(), expression);
    }

    @Test
    void theProxySaysWhichRulesAndNoValue() {
        List<LooseServerRules.Loose> said = LooseServerRules.of(HttpFiltersChain.of(
                ModifyHeaders.of("|~d ^bank|Authorization|SECRET", "|~d ^bank|X-Gone|", "|~d bank.test|X-Fine|SECRET"),
                ModifyBody.of("|~u bank|a|SECRET"), MapRemote.of("|~d bank$|a|SECRET"), StickyCookie.of("~d .bank"),
                BlockList.of("|~d ^bank|403"), RewriteRules.builder()
                        .add(RewriteRules.Rule.matching("https://bank.test/.*").setRequestHeader("a", "SECRET"))
                        .add(RewriteRules.Rule.matching("https://bank.test/.*").setResponseHeader("a", "SECRET"))
                        .add(RewriteRules.Rule.matching("https://bank\\.test/.*").setRequestHeader("a", "SECRET"))
                        .add(RewriteRules.Rule.prefix("https://bank.test").setRequestHeader("a", "SECRET"))
                        .add(RewriteRules.Rule.prefix("https://bank.test/").setRequestHeader("a", "SECRET")).build()));
        assertEquals(6, said.size(), said.toString());
        assertFalse(said.toString().contains("SECRET"), said.toString());
        assertEquals("modify_headers", said.getFirst().setting());
        assertTrue(said.getFirst().allows().startsWith("the header Authorization"), said.toString());
    }
}
