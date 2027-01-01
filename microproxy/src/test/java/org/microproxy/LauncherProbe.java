package org.microproxy;

import java.io.IOException;
import java.io.PrintStream;

/** The launcher, for tests of other packages. */
public final class LauncherProbe {

    private LauncherProbe() {}

    public static HttpProxyServer start(String[] args, PrintStream console) throws IOException {
        return Launcher.start(args, console);
    }
}
