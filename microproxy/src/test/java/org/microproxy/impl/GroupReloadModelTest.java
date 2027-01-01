package org.microproxy.impl;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;
import org.microproxy.tls.CertificateAuthority;

/** {@link ReloadModel} of a proxy with groups: their files, folders and logins. */
class GroupReloadModelTest extends ReloadModel {

    private static final List<String> GROUPS = List.of("red", "blue");

    private GroupDir files;
    private int number;
    /** The destinations of what the groups' files said whenever they were valid. */
    private final TreeSet<String> valid = new TreeSet<>();

    @Override
    void hooks() {
        GroupFiles.fileRead = f -> maybe(2, "read " + f.getFileName());
        GroupFiles.filesRead = () -> maybe(1, "read all");
    }

    @Override
    void noHooks() {
        GroupFiles.fileRead = null;
        GroupFiles.filesRead = null;
    }

    @Override
    int reads() {
        return 5;
    }

    @Override
    String link() {
        return "red.logins";
    }

    @Override
    void end() {
        if (files != null) files.close();
    }

    private void configuration(String more) throws IOException {
        write("config.properties", "port=0\nlistener_keystore=" + dir.resolve("listener.p12") + "\nlistener_keystore_password=ks-pa55\n"
                + "groups=" + dir.resolve("groups.properties") + "\ngroups_direction=outbound\n" + more);
    }

    /** (All keys each time: one that is gone is asked about, which a start does not do.) */
    private void operators(boolean first) throws IOException {
        StringBuilder b = new StringBuilder("directory=").append(first || random.nextInt(5) > 0 ? "groups" : "others").append('\n');
        for (String g : GROUPS) {
            b.append("group.").append(g).append(".server_names=").append(g).append(".test");
            if (first || random.nextBoolean()) b.append(", www.").append(g).append(".test");
            b.append("\ngroup.").append(g).append(".servers=").append(g).append("-app.test:80");
            if (first || random.nextBoolean()) b.append(", ").append(g).append("-more.test:80");
            b.append("\ngroup.").append(g).append(".state=").append(first || random.nextInt(4) > 0 ? "active" : "sealed").append('\n');
        }
        b.append("group.red.login_file=").append(first ? "red.logins" : List.of("red.logins", "a.logins", "new.logins").get(random.nextInt(3)));
        b.append('\n');
        if (!first && random.nextInt(6) == 0) b.append("group.red.state=sealed\n"); // (given twice: a mistake)
        write("groups.properties", b.toString());
    }

    private void group(String folder, String g, boolean first) throws IOException {
        String tag = "v" + ++number + "." + g + ".test";
        String text = "destinations=" + tag + "\nreverse_cluster.app=http://" + g + "-app.test:80\n"
                + "reverse_cluster.more=http://" + g + "-more.test:80\n";
        boolean other = first || random.nextBoolean();
        if (other) text += "reverse_route.1=host:www." + g + ".test -> app\n";
        text += "reverse_route.2=host:" + g + ".test path:/more -> " + (first || random.nextBoolean() ? "more" : "app")
                + "\nreverse_route.3=any -> " + (random.nextBoolean() ? "more" : "app") + "\n";
        if (!first && random.nextInt(5) == 0) text += "port=1\n";
        else valid.add(tag);
        write(folder + "/" + g + "/group.properties", text);
    }

    @Override
    void begin() throws Exception {
        files = new GroupDir(dir);
        GroupRules.startsForTests = true;
        GroupFiles.pauseNanos = 0;
        number = 0;
        valid.clear();
        Path keys = temp.resolve("listener.p12");
        if (!Files.exists(keys)) CertificateAuthority.generate("listener").save(keys, "ks-pa55".toCharArray());
        Files.copy(keys, dir.resolve("listener.p12"));
        for (String folder : List.of("groups", "others")) {
            for (String g : GROUPS) files.write(folder + "/" + g + "/group.properties", "");
        }
        for (String g : GROUPS) {
            group("groups", g, true);
            group("others", g, true);
        }
        files.write("a.logins", "ann:pw-a\n");
        files.write("b.logins", "bob:pw-b\n");
        link("red.logins", "a.logins");
        operators(true);
        configuration("connect_timeout=1000\n");
        GroupDir.mode(dir.resolve("config.properties"), "rw-r--r--");
        GroupDir.mode(dir.resolve("groups.properties"), "rw-r--r--");
        log.append('\n');
    }

    @Override
    int kinds() {
        return 16;
    }

    @Override
    void change(int kind) throws IOException {
        String g = GROUPS.get(random.nextInt(2));
        String folder = random.nextInt(4) > 0 ? "groups" : "others";
        switch (kind) {
            case 0, 1, 2 -> operators(false);
            case 3, 4 -> group(folder, g, false);
            case 5 -> link("red.logins", random.nextBoolean() ? "a.logins" : "b.logins");
            case 6 -> {
                String f = random.nextBoolean() ? "a" : "b";
                write(f + ".logins", logins(f));
            }
            case 7 -> everybodys(List.of(folder + "/" + g, folder + "/" + g + "/group.properties", "a.logins", "groups.properties",
                    "config.properties").get(random.nextInt(5)));
            case 8 -> away(List.of(folder + "/" + g, "others", "b.logins").get(random.nextInt(3)));
            case 9 -> {
                if (Files.exists(dir.resolve("new.logins"))) away("new.logins");
                else write("new.logins", logins("a"));
            }
            case 10 -> {
                boolean good = random.nextInt(3) > 0;
                String ms = "" + (1000 + ++number);
                configuration("connect_timeout=" + (good ? ms : "x") + "\n");
            }
            case 11 -> failOnce();
            case 12, 13 -> {
                group(folder, g, false);
                linkForAMoment("red.logins");
            }
            case 14, 15 -> askForAMoment("red.logins");
            default -> throw new IllegalStateException();
        }
    }

    private String routes(GroupSettings g) {
        return g.routes().map(all -> all.routes().stream().map(r -> r.host().orElse("") + r.path().orElse("") + "->"
                + r.directResponse().map(d -> "" + d.status()).orElseGet(() -> r.clusters().get(0).cluster().endpoints().toString()))
                .collect(Collectors.joining(" "))).orElse("none") + " " + g.destinations().map(d -> d.upstreams().toString()).orElse("");
    }

    private String operators(GroupSettings g) {
        return g.serverNames() + " " + g.serverRanges();
    }

    private Groups groups() {
        return ((DefaultHttpProxyServer) server).live().config.groups;
    }

    private String all(Groups of) {
        StringBuilder b = new StringBuilder();
        for (String name : GROUPS) {
            GroupSettings g = of.current(new Group(name)).orElseThrow();
            b.append(name).append(' ').append(g.state()).append(' ').append(operators(g)).append(' ').append(routes(g)).append('\n');
        }
        return b + who((u, p) -> of.byLogin(u, p).map(l -> l.group().name()).orElse("-"));
    }

    /** What the groups are, and after a tab the setting of the configuration file. */
    @Override
    String inUse() {
        return all(groups()) + "\t" + server.getConnectTimeout();
    }

    /** What the configuration file has for it; null for nothing valid. */
    @Override
    String valid() {
        Path config = dir.resolve("config.properties");
        try {
            String timeout = Files.readAllLines(config).getLast().substring("connect_timeout=".length());
            return timeout.equals("x") || KeyFiles.othersCanChange(config.toRealPath(), new java.util.HashSet<>()) != null ? null : timeout;
        } catch (IOException e) {
            return null;
        }
    }

    @Override
    String wrong() {
        ConfigReloader.Result last = ConfigReloadProbe.of(server).last();
        boolean refused = last != null && last.outcome() == ConfigReloader.Outcome.REFUSED;
        Groups now = groups();
        String[] before = taken.split("\t");
        GroupTable fresh;
        try {
            fresh = GroupFiles.load(dir.resolve("groups.properties"), null);
        } catch (IllegalArgumentException e) {
            if (!refused) return "refused at a start, but not now: " + e.getMessage();
            return all(now).equals(before[0]) ? null : "after a refusal: " + all(now) + ", not " + before[0];
        }
        for (String name : GROUPS) {
            Group group = new Group(name);
            GroupSettings its = now.current(group).orElseThrow();
            GroupSettings should = fresh.current(group).orElseThrow();
            if (!operators(its).equals(operators(should))) return name + " has " + operators(its) + ", not " + operators(should);
            if (!fresh.problems().containsKey(group)) {
                String a = its.state() + " " + routes(its);
                String b = should.state() + " " + routes(should);
                if (!a.equals(b)) return name + " is " + a + ", not " + b;
            } else if (its.state() == GroupSettings.State.ACTIVE || its.routes().isPresent()) {
                // (It keeps what its file said when it last was valid.)
                String r = routes(its);
                if (r.contains("503") || valid.stream().noneMatch(v -> r.contains("[" + v + "]"))) return name + " has " + r;
            }
        }
        String logins = who((u, p) -> now.byLogin(u, p).map(l -> l.group().name()).orElse("-"));
        String should = who((u, p) -> fresh.byLogin(u, p).map(l -> l.group().name()).orElse("-"));
        if (!logins.equals(should)) return "logins: " + logins + ", not " + should;
        String timeout = valid();
        if (refused != (timeout == null)) return refused ? "refused, though valid" : "not valid, and not refused";
        if (timeout == null) timeout = before[1];
        return timeout.equals("" + server.getConnectTimeout()) ? null : "connect_timeout " + server.getConnectTimeout() + ", not " + timeout;
    }
}
