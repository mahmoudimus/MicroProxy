package org.microproxy;

import java.io.IOException;
import java.nio.file.Path;

/**
 * Bootstraps for tests that proxy to servers on the loopback interface, which the proxy's default
 * {@linkplain DestinationPolicy destination policy} denies, on ephemeral ports and by IP literal,
 * which its default {@code CONNECT} policy refuses (443 only, no IP literal): they opt out of both
 * explicitly, with {@link DestinationPolicy#permitAll()} and any {@code CONNECT} port and IP
 * literals. Tests of the policy itself start from {@link MicroProxy#bootstrap()}.
 */
public final class TestBootstrap {

    private TestBootstrap() {}

    /** {@return the policy of a test proxy: it may connect anywhere, to any port, by name or by IP literal} */
    public static DestinationPolicy policy() {
        return DestinationPolicy.permitAll().toBuilder().connectAnyPort(true).connectUdpAnyPort(true)
                .connectIpLiterals(true).build();
    }

    /** {@return a bootstrap that may connect anywhere, as proxies did before destinations were judged} */
    public static HttpProxyServerBootstrap bootstrap() {
        return MicroProxy.bootstrap().withDestinationPolicy(policy());
    }

    /** {@return {@code args} for the launcher, with the flags that let the proxy it starts connect anywhere} */
    public static String[] permissive(String... args) {
        String[] all = new String[args.length + 3];
        all[0] = "--allow-all-destinations";
        all[1] = "--connect-any-port";
        all[2] = "--connect-ip-literals";
        System.arraycopy(args, 0, all, 3, args.length);
        return all;
    }

    /** {@return a bootstrap read from a properties file, that may connect anywhere} */
    public static HttpProxyServerBootstrap bootstrapFromFile(Path path) throws IOException {
        return MicroProxy.bootstrapFromFile(path).withDestinationPolicy(policy());
    }
}
