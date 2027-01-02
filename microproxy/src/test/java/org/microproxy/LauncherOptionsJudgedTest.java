package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.impl.BootstrapView;

/**
 * Every option of the launcher was judged: whether it takes a protection away, and is then warned of at
 * start, or not. A new option fails here until it is put into one of the lists.
 */
class LauncherOptionsJudgedTest {

    @TempDir
    Path dir;

    /** Options that can weaken a protection: how they do, and the setting that is then warned of. */
    private Map<String, List<String>> weakening() throws Exception {
        String tokens = Files.writeString(dir.resolve("tokens"), "docs=t0ken\n").toString();
        String store = dir.resolve("ca.p12").toString();
        Map<String, List<String>> m = new LinkedHashMap<>();
        m.put("--allow-all-destinations", List.of("allow_all_destinations"));
        m.put("--allow-open-proxy --server", List.of("allow_open_proxy"));
        m.put("--allow-internal 0.0.0.0/0", List.of("allow_internal"));
        m.put("--connect-any-port", List.of("connect_any_port"));
        m.put("--connect-port 1-65535", List.of("connect_any_port"));
        m.put("--connect-udp-any-port --masque", List.of("connect_udp_any_port"));
        m.put("--connect-udp-port 1-65535 --masque", List.of("connect_udp_any_port"));
        m.put("--connect-ip-literals", List.of("connect_ip_literals"));
        m.put("--mitm-trust-all --mitm --mitm-ca " + store, List.of("mitm_trust_all"));
        m.put("--keep-alt-svc-h3 --transparent", List.of("strip_alt_svc_h3"));
        m.put("--allow-chunked-length", List.of("allow_chunked_length"));
        m.put("--http1-policy allow_chunked_length=true", List.of("allow_chunked_length"));
        m.put("--allow-trace", List.of("allow_trace"));
        m.put("--admin-insecure --admin-address 0.0.0.0:0", List.of("admin_insecure"));
        m.put("--stats-address 0.0.0.0:0", List.of("stats_address"));
        m.put("--http3-0rtt --transparent --transparent-quic-port 0 --mitm --mitm-ca " + store, List.of("http3_0rtt"));
        m.put("--tunnel-allow-plaintext --mode relay --tunnel-port 0 --tunnel-backend-access docs=public --tunnel-tokens " + tokens,
                List.of("tunnel_allow_plaintext"));
        m.put("--tunnel-tokens " + tokens + " --mode relay --tunnel-port 0 --tunnel-allow-plaintext",
                List.of("tunnel_allow_plaintext", "tunnel_user_auth"));
        m.put("--ext-authz-failure-mode-allow --ext-authz http://127.0.0.1:9", List.of("ext_authz_failure_mode_allow"));
        m.put("--fault-header-control", List.of("fault_header_control"));
        m.put("--local-rate-limit-shadow --local-rate-limit 1/1s", List.of("local_rate_limit_shadow"));
        m.put("--decompress-requests-max-ratio 0 --decompress-requests", List.of("decompress_requests_max_ratio"));
        m.put("--cache-single-user --cache-memory 1", List.of("cache_single_user"));
        m.put("--hook-failure-mode-allow", List.of("hook_failure_mode_allow"));
        m.put("--global-downstream-max-connections 0", List.of("global_downstream_max_connections"));
        m.put("--max-connections-per-client 0", List.of("max_connections_per_client"));
        m.put("--max-held-body-bytes 0", List.of("max_held_body_bytes"));
        m.put("--shared-client-addresses 0.0.0.0/0", List.of("shared_client_addresses"));
        String users = Files.writeString(dir.resolve("users"), "alice:a\n").toString();
        String token = Files.writeString(dir.resolve("token"), "t0ken\n").toString();
        m.put("--proxy-auth-file " + users + " --server", List.of("proxy_auth_file"));
        m.put("--tunnel-user-auth " + users + " --server --mode relay --tunnel-port 0 --tunnel-allow-plaintext --tunnel-tokens " + tokens,
                List.of("tunnel_user_auth", "tunnel_allow_plaintext"));
        m.put("--admin-token-file " + token + " --admin-address 0.0.0.0:0", List.of("admin_token"));
        m.put("--admin-token t0ken --admin-address 0.0.0.0:0", List.of("admin_token"));
        m.put("--shared-pool", List.of("use_shared_server_connection_pool"));
        m.put("--half-closed-clients", List.of("half_closed_clients"));
        m.put("--stream-idle-timeout 0 --http2-cleartext", List.of("stream_idle_timeout"));
        m.put("--connect-timeout 0", List.of("connect_timeout"));
        m.put("--max-request-headers-kb 8192", List.of("max_request_headers_kb"));
        m.put("--http2-max-streams 1000000 --http2-cleartext", List.of("http2_max_concurrent_streams"));
        m.put("--http3-max-streams 1000000 --transparent --transparent-quic-port 0 --mitm --mitm-ca " + store, List.of("http3_max_concurrent_streams"));
        m.put("--masque-max-udp-flows 1000000 --masque", List.of("masque_max_udp_flows"));
        m.put("--circuit-breakers max_requests=unlimited", List.of("circuit_breakers"));
        m.put("--circuit-breakers-for a.test:80=max_requests=unlimited", List.of("circuit_breakers"));
        m.put("--decompress-requests-max-bytes 1000000000000 --decompress-requests", List.of("decompress_requests_max_bytes"));
        m.put("--stickycookie-shared --stickycookie ~all", List.of("stickycookie_shared"));
        m.put("--quic-without-proxy-protocol --accept-proxy-protocol --proxy-protocol-trusted-sources 10.0.0.0/8 --transparent"
                + " --transparent-quic-port 0", List.of("quic_without_proxy_protocol"));
        m.put("--tls-protocols TLSv1.2,TLSv1", List.of("tls_protocols"));
        m.put("--tls-handshake-timeout 0 --mitm --mitm-ca " + store, List.of("tls_handshake_timeout"));
        m.put("--idle-timeout 0", List.of("idle_connection_timeout"));
        m.put("--reload-login-timeout 60001 --proxy-auth-file " + users, List.of("reload_login_timeout"));
        m.put("--request-head-timeout 0", List.of("request_head_timeout"));
        m.put("--max-headers-count 0", List.of("max_headers_count"));
        m.put("--policy max_headers_count=0", List.of("max_headers_count"));
        m.put("--http2-policy max_headers_count=0 --http2-cleartext", List.of("max_headers_count"));
        m.put("--http3-policy max_headers_count=0 --transparent --transparent-quic-port 0 --mitm --mitm-ca " + store, List.of("max_headers_count"));
        m.put("--littleproxy-compat", List.of("max_headers_count", "filter_connect_answer"));
        m.put("--littleproxy-compat --mitm --mitm-ca " + store,
                List.of("max_headers_count", "serve_plain_http_after_connect", "filter_connect_answer"));
        m.put("--headers-with-underscores allow --reverse http://origin.test", List.of("headers_with_underscores_action"));
        m.put("--forwarded-headers keep --reverse http://origin.test", List.of("forwarded_headers"));
        m.put("--no-normalize-path --reverse http://origin.test", List.of("normalize_path"));
        m.put("--no-merge-slashes --reverse http://origin.test", List.of("merge_slashes"));
        m.put("--path-with-escaped-slashes keep --reverse http://origin.test", List.of("path_with_escaped_slashes_action"));
        m.put("--proxy-protocol-trusted-sources any --accept-proxy-protocol", List.of("proxy_protocol_trusted_sources"));
        m.put("--trusted-proxies 0.0.0.0/0", List.of("trusted_proxies"));
        m.put("--log-query-values", List.of("log_query_values"));
        m.put("--chained-proxy-health-check target=probe.test:443,to_direct=true --upstream-proxy http://a.test:3128",
                List.of("chained_proxy_health_check"));
        // (A space that is part of a value is a no-break one here.)
        String keys = Files.writeString(dir.resolve("keys.json"), new JwtTestSupport.Signer("k", "ES256").jwks()).toString();
        String provider = "corp=issuer:https://id.test\u00a0audiences:api\u00a0local_jwks:" + keys;
        String routes = " --reverse-cluster api=http://127.0.0.1:9 --reverse-route any\u00a0->\u00a0api\u00a0jwt:corp";
        m.put("--jwt-provider " + provider + "\u00a0require_expiration:false" + routes, List.of("jwt_provider.corp"));
        m.put("--jwt-bypass-cors-preflight --jwt-provider " + provider + routes, List.of("jwt_bypass_cors_preflight"));
        m.put("--reverse-route header:X-Internal=1\u00a0->\u00a0api\u00a0jwt:none\u00a0jwt_client_chooses:true --jwt-provider " + provider + routes,
                List.of("jwt_client_chooses"));
        return m;
    }

    /** Options that open, record or pass on something by their very purpose, which their documentation says. */
    private static final Set<String> BY_PURPOSE = Set.of("--server", "--address", "--admin-address", "--mitm",
            "--log-http", "--save-har", "--warc-dir", "--qlog-dir", "--mirror", "--http2-coalesce",
            // (On the command line, where others of the machine read it; there is an option that takes a file.)
            "--mitm-ca-password", "--listener-keystore-password", "--tunnel-token", "--tunnel-client-key-password",
            // (Plain text, on a listener of the operator's choosing.)
            "--http2-cleartext", "--http2-cleartext-only", "--allow-requests-to-origin-server", "--retry-non-idempotent",
            // (The proxy cannot see whether the load balancer writes over the client's, which the guide says.)
            "--cache-harmless-headers",
            // (The client chooses the name, as with --keep-host-header.)
            "--forwarded-host",
            "--ignore-hosts", "--allow-hosts", "--tcp-hosts", "--quic-hosts", "--map-local", "--tunnel-backend-access", "--tunnel-tcp-ports",
            "--tunnel-forward-user", "--chained-proxy-health-check-for", "--statsd", "--dogstatsd", "--upstream-proxy", "--upstream-https-proxy", "--tunnel-via");

    /** Options that take no protection away: they add one, or change what no attacker gains by. */
    private static final Set<String> HARMLESS = Set.of("--check-ready", "--fit-memory-limit", "--happy-eyeballs-delay", "--no-happy-eyeballs",
            // (Who can write the file decides at the next start anyway; one that others can write is not read again.)
            "--config-watch",
            // (With fewer at once, more logins are not confirmed in time, and what they have open ends.)
            "--reload-max-login-checks",
            "--accept-proxy-protocol", "--access-log", "--access-log-filter", "--access-log-format",
            "--access-log-json", "--activity-log-format", "--admin-port", "--anticache",
            "--block-list", "--cache-dir", "--cache-memory", "--cache-size", "--chained-proxy-backoff",
            "--chained-proxy-backoff-deterministic",
            "--circuit-breakers-for-cluster", "--circuit-breakers-for-proxy", "--client-replay",
            "--client-replay-concurrency", "--compress-responses", "--compress-responses-codings", "--config",
            "--decompress-requests", "--decompress-requests-ignore-no-transform",
            "--deny-destination", "--dnssec", "--dnssec-resolver",
            "--drain-strategy", "--drain-time", "--drain-timeout", "--env-proxy", "--ext-authz",
            "--ext-authz-allowed-headers", "--ext-authz-allowed-upstream-headers", "--ext-authz-cache-key-headers",
            "--ext-authz-cache-max-entries", "--ext-authz-cache-ttl", "--ext-authz-timeout", "--fault-abort",
            "--fault-delay",
            "--health-check-pass-through", "--health-check-path", "--help", "--http2",
            "--http2-upstream", "--http3", "--http3-retry", "--http3-upstream",
            "--http3-upstream-hosts", "--keep-host-header", "--keepserving", "--listener-keystore",
            "--listener-cert", "--listener-key", "--listener-client-ca", "--listener-require-sni-match",
            "--listener-keystore-password-file", "--local-rate-limit", "--log-http-json", "--log-http-view",
            "--map-remote", "--masque", "--masque-intercept-quic",
            "--masque-max-udp-flows-per-connection", "--masque-quic-ports", "--masque-release-wait",
            "--masque-udp-idle-timeout", "--masque-udp-template", "--max-concurrent-per-client",
            "--max-connection-duration",
            "--max-requests-per-connection", "--max-stream-duration", "--merge-slashes", "--metrics", "--mitm-ca",
            "--mitm-ca-password-file", "--mode", "--modify-body", "--modify-headers", "--name", "--no-alt-svc-h3",
            "--no-http2", "--no-http2-upstream", "--no-http3-alt-svc", "--no-http3-upstream-0rtt",
            "--no-originate-tls", "--no-proxy", "--no-tls-retry-without-sni", "--normalize-path", "--num-retries",
            "--offline", "--outlier-detection", "--overload-action", "--overload-connections",
            "--overload-fail-readiness", "--overload-heap-max", "--overload-max-active-requests",
            "--overload-refresh-interval", "--overload-timer-minimum", "--per-try-timeout", "--port",
            "--protected-headers", "--proto-descriptors", "--proxy-alias",
            "--proxy-protocol-mode", "--qlog-max-files", "--quic-congestion", "--quic-framing",
            "--quic-max-message-size", "--quic-message-error-code", "--request-timeout", "--retriable-status-codes",
            "--retry-backoff", "--retry-budget", "--retry-max-replay-bytes", "--retry-on", "--reverse",
            "--reverse-cluster", "--save-har-filter", "--save-har-max-body", "--save-har-stream",
            "--send-proxy-protocol", "--server-replay", "--server-replay-extra", "--server-replay-ignore-content",
            "--server-replay-ignore-host", "--server-replay-ignore-params", "--server-replay-ignore-payload-params",
            "--server-replay-ignore-port", "--server-replay-kill-extra", "--server-replay-no-refresh",
            "--server-replay-reuse", "--server-replay-use-headers", "--socket-client-receive-buffer",
            "--socket-client-send-buffer", "--socket-upstream-receive-buffer", "--socket-upstream-send-buffer",
            "--socks", "--stats-cluster-lru", "--stats-max-clusters", "--stats-paths", "--stats-per-host",
            "--stats-port", "--stats-prefix", "--stickycookie", "--strip-request-headers",
            "--strip-tracing-headers", "--throttle", "--tls-retry-without-sni", "--transparent",
            "--transparent-quic-port", "--transparent-quic-relay-idle-timeout", "--transparent-tls-port",
            "--trusted-proxy-header", "--tunnel-agent-ca", "--tunnel-backend", "--tunnel-backends",
            "--tunnel-client-cert", "--tunnel-client-key", "--tunnel-client-key-password-file",
            "--tunnel-connections", "--tunnel-default-backend", "--tunnel-hash-policy", "--tunnel-health-check",
            "--tunnel-http2", "--tunnel-instance", "--tunnel-inverting-proxy-backends",
            "--tunnel-inverting-proxy-path", "--tunnel-inverting-proxy-port", "--tunnel-max-tunnels",
            "--tunnel-max-tunnels-per-agent", "--tunnel-no-proxy", "--tunnel-path", "--tunnel-port",
            "--tunnel-routes", "--tunnel-same-listener", "--tunnel-strip-authorization", "--tunnel-to",
            "--tunnel-token-env", "--tunnel-token-file", "--upstream-drain-timeout",
            "--upstream-max-connection-duration", "--upstream-max-requests-per-connection");

    private Set<String> options() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertNull(Launcher.parse(new String[] {"--help"}, new PrintStream(out, true)));
        Set<String> options = new TreeSet<>();
        Matcher m = Pattern.compile("(?m)^ {2}(--[a-z0-9-]+)").matcher(out.toString(StandardCharsets.UTF_8));
        while (m.find()) options.add(m.group(1));
        assertTrue(options.size() > 200, options.toString());
        return options;
    }

    @Test
    void everyOptionWasJudged() throws Exception {
        Set<String> judged = new TreeSet<>(HARMLESS);
        judged.addAll(BY_PURPOSE);
        for (String args : weakening().keySet()) judged.add(args.split(" ")[0]);
        Set<String> options = options();
        Set<String> missing = new TreeSet<>(options);
        missing.removeAll(judged);
        assertTrue(missing.isEmpty(), () -> "new options that nobody has judged: " + missing + ". Put each into one list of this test:\n"
                + "- weakening(), if some value of it takes a protection away, such as a check, a limit or a login. SecurityWarnings"
                + " has to warn of that value; give the arguments and the setting it names\n"
                + "- BY_PURPOSE, if what it opens, records or passes on is what it is for, and its documentation says so\n"
                + "- HARMLESS, if it adds a protection, or changes nothing that an attacker gains by");
        judged.removeAll(options);
        assertEquals(Set.of(), judged, "no such option any more");
    }

    @Test
    void thoseThatWeakenAProtectionAreWarnedOf() throws Exception {
        for (Map.Entry<String, List<String>> e : weakening().entrySet()) {
            String[] args = ("--port 0 " + e.getKey()).split(" ");
            for (int i = 0; i < args.length; i++) args[i] = args[i].replace('\u00a0', ' ');
            Launcher.Parsed parsed = Launcher.parse(args, new PrintStream(new ByteArrayOutputStream()));
            assertEquals(e.getValue(), BootstrapView.securityWarnings(parsed.bootstrap()), e.getKey());
            for (AutoCloseable c : parsed.resources()) c.close();
        }
    }
}
