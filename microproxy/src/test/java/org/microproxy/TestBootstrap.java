package org.microproxy;

import java.io.IOException;
import java.nio.file.Path;

/**
 * Bootstraps for tests that proxy to servers on the loopback interface, which the proxy's default
 * {@linkplain DestinationPolicy destination policy} denies: they opt out of it explicitly, with
 * {@link DestinationPolicy#permitAll()}. Tests of the policy itself start from {@link
 * MicroProxy#bootstrap()}.
 */
public final class TestBootstrap {

    private TestBootstrap() {}

    /** {@return a bootstrap that may connect anywhere, as proxies did before destinations were judged} */
    public static HttpProxyServerBootstrap bootstrap() {
        return MicroProxy.bootstrap().withDestinationPolicy(DestinationPolicy.permitAll());
    }

    /** {@return {@code args} for the launcher, with the flag that lets the proxy it starts connect anywhere} */
    public static String[] permissive(String... args) {
        String[] all = new String[args.length + 1];
        all[0] = "--allow-all-destinations";
        System.arraycopy(args, 0, all, 1, args.length);
        return all;
    }

    /** {@return a bootstrap read from a properties file, that may connect anywhere} */
    public static HttpProxyServerBootstrap bootstrapFromFile(Path path) throws IOException {
        return MicroProxy.bootstrapFromFile(path).withDestinationPolicy(DestinationPolicy.permitAll());
    }
}
