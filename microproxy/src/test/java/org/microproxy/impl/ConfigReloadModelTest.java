package org.microproxy.impl;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.microproxy.extras.BasicCredentials;

/** {@link ReloadModel} of the configuration file and the one with the logins, which links lead to. */
class ConfigReloadModelTest extends ReloadModel {

    private int number;

    private void configuration(String name, boolean good) throws IOException {
        String ms = "" + (1000 + ++number);
        // (Sometimes another file with logins, which may come later than this.)
        String logins = random.nextInt(4) > 0 ? "users.logins" : "new.logins";
        write(name, "port=0\nproxy_auth_file=" + dir.resolve(logins) + "\nconnect_timeout=" + (good ? ms : "x") + "\n");
    }

    @Override
    void begin() throws Exception {
        number = 0;
        Files.createDirectory(dir.resolve("real"));
        for (String f : new String[] {"a", "b"}) {
            Files.writeString(dir.resolve("real/" + f + ".logins"), (f.equals("a") ? "ann" : "bob") + ":pw-" + f + "\n");
            mode(dir.resolve("real/" + f + ".logins"), "rw-------");
            Files.writeString(dir.resolve(f + ".properties"), "port=0\nproxy_auth_file=" + dir.resolve("users.logins")
                    + "\nconnect_timeout=" + (1000 + ++number) + "\n");
            mode(dir.resolve(f + ".properties"), "rw-r--r--");
        }
        link("users.logins", "real/a.logins");
        link("config.properties", "a.properties");
        log.append('\n');
    }

    @Override
    String link() {
        return "users.logins";
    }

    @Override
    int kinds() {
        return 20;
    }

    @Override
    void change(int kind) throws IOException {
        String f = random.nextBoolean() ? "a" : "b";
        switch (kind) {
            case 0, 1 -> link("users.logins", "real/" + f + ".logins");
            case 2, 3 -> link("config.properties", f + ".properties");
            case 4 -> configuration(f + ".properties", random.nextInt(3) > 0);
            case 5 -> write("real/" + f + ".logins", logins(f));
            case 6 -> everybodys(f + ".properties");
            case 7 -> write("new.logins", logins(f));
            case 8 -> everybodys("real/" + f + ".logins");
            case 9 -> failOnce();
            case 10 -> {
                // (As it is read for this change.)
                configuration(Files.readSymbolicLink(dir.resolve("config.properties")).toString(), true);
                linkForAMoment("users.logins");
            }
            case 11 -> {
                write("real/" + f + ".logins", logins(f));
                linkForAMoment("config.properties");
            }
            case 12, 13 -> askForAMoment("users.logins");
            case 14 -> askForAMoment("config.properties");
            case 15, 16 -> everybodysFolder(random.nextBoolean() ? "real" : ".");
            case 17 -> nobodys("real");
            case 18 -> nobodys(random.nextBoolean() ? "real/" + f + ".logins" : f + ".properties");
            default -> away("real/" + f + ".logins");
        }
    }

    private static String settings(String timeout, BasicCredentials logins) {
        return "connect_timeout " + timeout + ", " + who((u, p) -> "" + logins.authenticate(u, p));
    }

    @Override
    String inUse() {
        return settings("" + server.getConnectTimeout(), (BasicCredentials) ((DefaultHttpProxyServer) server).live().proxyAuthenticator);
    }

    @Override
    String valid() {
        try {
            Path config = dir.resolve("config.properties");
            var lines = Files.readAllLines(config);
            String timeout = lines.get(2).substring("connect_timeout=".length());
            Path logins = Path.of(lines.get(1).substring("proxy_auth_file=".length()));
            if (timeout.equals("x") || everybodyWrites(config) || everybodyWrites(logins)
                    || everybodyReplaces(config) || everybodyReplaces(logins)) return null;
            return settings(timeout, BasicCredentials.load(logins));
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }
}
