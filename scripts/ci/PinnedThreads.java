import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.spi.ToolProvider;
import java.util.stream.Stream;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordedFrame;
import jdk.jfr.consumer.RecordingFile;

/**
 * Checks what the tests recorded of virtual threads that waited without letting their carrier go, as one that holds a
 * monitor does before JDK 24: fails if MicroProxy's own code held a monitor meanwhile, whatever it was that waited.
 *
 * <pre>java scripts/ci/PinnedThreads.java [repository]</pre>
 *
 * The tests of each module, run on JDK 21 to 23, leave their recordings in {@code target/pins-<pid>.jfr} (see the
 * pom's {@code pinned.threads} profile). A recording has the stack, not who holds the monitor: that is read from the
 * class files, a frame holding one if its method is synchronized or it is at an instruction inside a synchronized
 * block. The threads pinned by a class of the JDK or of the tests alone are listed only. {@code Object.wait()} is not
 * recorded, and so not checked. Recordings of classes compiled again since are of earlier runs, and are left out,
 * which in CI ({@code CI} is set) fails the check.
 */
public final class PinnedThreads {

    private static final String EVENT = "jdk.VirtualThreadPinned";

    /** The repository's classes by name, the tests' and the others'. */
    private final Map<String, Path> main = new HashMap<>();
    private final Map<String, Path> test = new HashMap<>();
    /** The bytecode ranges, by class, of each method's synchronized blocks. */
    private final Map<String, Map<String, List<int[]>>> held = new HashMap<>();

    private PinnedThreads() {}

    public static void main(String[] args) throws IOException {
        System.exit(new PinnedThreads().check(Path.of(args.length > 0 ? args[0] : ".")));
    }

    private int check(Path root) throws IOException {
        List<Path> recordings = new ArrayList<>();
        try (Stream<Path> modules = Files.list(root)) {
            for (Path target : modules.map(m -> m.resolve("target")).filter(Files::isDirectory).sorted().toList()) {
                classes(target.resolve("classes"), main);
                classes(target.resolve("test-classes"), test);
                try (Stream<Path> files = Files.list(target)) {
                    files.filter(f -> f.getFileName().toString().matches("pins-\\d+\\.jfr")).sorted().forEach(recordings::add);
                }
            }
        }
        int events = 0;
        int stale = 0;
        Map<String, Seen> ours = new TreeMap<>();
        Map<String, Seen> unknown = new TreeMap<>();
        Map<String, Seen> others = new TreeMap<>();
        for (Path recording : recordings) {
            // (Empty: of a JVM that was killed.)
            if (Files.size(recording) == 0) continue;
            List<RecordedEvent> pinned = new ArrayList<>();
            for (RecordedEvent event : RecordingFile.readAllEvents(recording)) {
                if (event.getEventType().getName().equals(EVENT)) pinned.add(event);
            }
            if (stale(recording, pinned)) {
                stale++;
                continue;
            }
            for (RecordedEvent event : pinned) {
                events++;
                if (event.getStackTrace() == null) {
                    unknown.computeIfAbsent("    (no stack)\n", s -> new Seen()).add(event.getDuration());
                    continue;
                }
                List<RecordedFrame> frames = event.getStackTrace().getFrames();
                Map<String, Seen> into = oursHolds(frames) ? ours : event.getStackTrace().isTruncated() ? unknown : others;
                into.computeIfAbsent(describe(frames), s -> new Seen()).add(event.getDuration());
            }
        }
        System.out.printf("%d pinned waits in %d recordings", events, recordings.size() - stale);
        System.out.println(stale > 0 ? ", and " + stale + " recordings of earlier classes left out" : "");
        print("A monitor held by the tests or by the JDK only:", others);
        // Some tests hold every carrier on purpose: with nothing recorded, the recording does not work.
        if (events == 0) {
            System.err.println("No pinned thread was recorded, not even those the tests pin on purpose."
                    + " Were all tests run, on JDK 21 to 23?");
            return 2;
        }
        print("No stack, or one too deep, to tell who holds the monitor (raise stackdepth in the pom):", unknown);
        print("MicroProxy's code holds a monitor meanwhile (use a ReentrantLock):", ours);
        if (!ours.isEmpty()) return 1;
        if (!unknown.isEmpty()) return 3;
        if (stale > 0 && System.getenv("CI") != null) {
            System.err.println("In CI every recording is of this run, and none may be left out.");
            return 4;
        }
        return 0;
    }

    /** Whether a class on one of the stacks was compiled after the recording ended: its lines and instructions may differ. */
    private boolean stale(Path recording, List<RecordedEvent> events) throws IOException {
        FileTime ended = Files.getLastModifiedTime(recording);
        for (RecordedEvent event : events) {
            if (event.getStackTrace() == null) continue;
            for (RecordedFrame frame : event.getStackTrace().getFrames()) {
                Path file = file(frame);
                if (file != null && Files.getLastModifiedTime(file).compareTo(ended) > 0) return true;
            }
        }
        return false;
    }

    /** The class file of a frame's method; null if it is not one of the repository's. */
    private Path file(RecordedFrame frame) {
        String type = frame.getMethod().getType().getName();
        return main.getOrDefault(type, test.get(type));
    }

    private static final class Seen {
        int times;
        Duration longest = Duration.ZERO;

        void add(Duration d) {
            times++;
            if (d.compareTo(longest) > 0) longest = d;
        }
    }

    private static void print(String title, Map<String, Seen> stacks) {
        if (stacks.isEmpty()) return;
        System.out.println("\n" + title);
        stacks.forEach((stack, seen) -> System.out.printf("%n%d times, at most %.1f ms%n%s", seen.times,
                seen.longest.toNanos() / 1e6, stack));
    }

    /** Whether a frame of the repository's main code holds a monitor, be what waits its own or code it called back. */
    private boolean oursHolds(List<RecordedFrame> frames) {
        return frames.stream().anyMatch(f -> main.containsKey(f.getMethod().getType().getName()) && holds(f));
    }

    /** The first frames of the repository's code, with what they called; the holders of a monitor are marked. */
    private String describe(List<RecordedFrame> frames) {
        StringBuilder out = new StringBuilder();
        int known = 0;
        String called = null;
        for (RecordedFrame frame : frames) {
            String type = frame.getMethod().getType().getName();
            String line = "    " + type + "." + frame.getMethod().getName() + ":" + frame.getLineNumber();
            if (main.containsKey(type) || test.containsKey(type)) {
                if (known == 0 && called != null) out.append(called).append('\n');
                out.append(line).append(holds(frame) ? "  <== holds a monitor" : "").append('\n');
                if (++known == 12) break;
            }
            called = line;
        }
        return known > 0 ? out.toString() : called + "\n";
    }

    private boolean holds(RecordedFrame frame) {
        var method = frame.getMethod();
        if (java.lang.reflect.Modifier.isSynchronized(method.getModifiers())) return true;
        Path file = file(frame);
        if (file == null) return false;
        int at = frame.getBytecodeIndex();
        for (int[] range : held.computeIfAbsent(method.getType().getName(), t -> synchronizedBlocks(file))
                .getOrDefault(method.getName() + method.getDescriptor(), List.of())) {
            if (at >= range[0] && at < range[1]) return true;
        }
        return false;
    }

    private static final Pattern DESCRIPTOR = Pattern.compile("    descriptor: (\\S+)");
    /** (Its name starts with a letter: a {@code switch}'s cases look like instructions otherwise.) */
    private static final Pattern INSTRUCTION = Pattern.compile("\\s+(\\d+): ([a-z]\\w*).*");
    private static final Pattern HANDLER = Pattern.compile("\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)\\s+any");

    /**
     * The ranges of instructions at which each method of a class holds a monitor. The compiler covers a synchronized
     * block with a handler for any exception that lets the monitor go first of all, by its third instruction.
     */
    private static Map<String, List<int[]>> synchronizedBlocks(Path file) {
        StringWriter text = new StringWriter();
        PrintWriter out = new PrintWriter(text);
        int failed = ToolProvider.findFirst("javap").orElseThrow().run(out, out, "-c", "-p", "-s", file.toString());
        if (failed != 0) throw new IllegalStateException("javap " + file + ": " + text);
        String simple = file.getFileName().toString().replaceFirst("\\.class$", "");
        Map<String, List<int[]>> ranges = new HashMap<>();
        String declaration = "";
        String method = null;
        List<Integer> offsets = new ArrayList<>();
        Set<Integer> exits = new HashSet<>();
        for (String line : text.toString().lines().toList()) {
            Matcher m;
            if ((m = DESCRIPTOR.matcher(line)).matches()) {
                // (A field's has no parentheses.)
                if (!m.group(1).startsWith("(")) continue;
                method = name(declaration, simple) + m.group(1);
                offsets.clear();
                exits.clear();
            } else if (line.startsWith("  ") && !line.startsWith("   ") && line.endsWith(";")) {
                declaration = line;
            } else if ((m = HANDLER.matcher(line)).matches()) {
                int first = offsets.indexOf(Integer.parseInt(m.group(3)));
                if (offsets.subList(first, Math.min(first + 3, offsets.size())).stream().anyMatch(exits::contains)) {
                    ranges.computeIfAbsent(method, k -> new ArrayList<>())
                            .add(new int[] {Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2))});
                }
            } else if ((m = INSTRUCTION.matcher(line)).matches()) {
                offsets.add(Integer.parseInt(m.group(1)));
                if (m.group(2).equals("monitorexit")) exits.add(offsets.getLast());
            }
        }
        return ranges;
    }

    private static String name(String declaration, String simple) {
        if (declaration.strip().equals("static {};")) return "<clinit>";
        String before = declaration.substring(0, declaration.indexOf('('));
        String name = before.substring(before.lastIndexOf(' ') + 1);
        // A constructor is declared with the name of its class.
        return name.contains(".") || name.equals(simple) ? "<init>" : name;
    }

    private static void classes(Path directory, Map<String, Path> into) {
        if (!Files.isDirectory(directory)) return;
        try (Stream<Path> files = Files.walk(directory)) {
            files.filter(f -> f.toString().endsWith(".class")).forEach(f -> {
                String name = directory.relativize(f).toString();
                into.put(name.substring(0, name.length() - ".class".length()).replace(f.getFileSystem().getSeparator(), "."), f);
            });
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
