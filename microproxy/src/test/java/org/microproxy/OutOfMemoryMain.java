package org.microproxy;

/** A process of its own for {@link LauncherOutOfMemoryTest}: one of its threads takes all memory, and ends of it. */
final class OutOfMemoryMain {

    private OutOfMemoryMain() {}

    private static Object[] taken;

    /** As in {@link Launcher#main}, and nothing of the handler has run before memory is gone. */
    public static void main(String[] args) throws InterruptedException {
        Launcher.LastResort.install();
        Thread takesAll = new Thread(() -> {
            // (Smaller and smaller, until not even the smallest object fits.)
            for (int size = 1 << 20; size > 0; size /= 2) {
                try {
                    while (true) {
                        Object[] more = new Object[size];
                        more[0] = taken;
                        taken = more;
                    }
                } catch (OutOfMemoryError e) {
                    if (size == 1) throw e;
                }
            }
        }, args[0]);
        takesAll.start();
        takesAll.join();
        Runtime.getRuntime().halt(0); // the process would have gone on without the thread
    }
}
