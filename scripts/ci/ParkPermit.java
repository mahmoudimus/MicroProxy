import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

/**
 * Whether a native image wakes its threads: an unpark that comes while its thread waits for a monitor, or for a class that
 * another thread initializes, must still end the park that comes after. GraalVM up to 25.6.5.1 loses it
 * (https://github.com/oracle/graal/issues/15051), and with it a connection of the proxy stalls now and then. Exits with 1
 * if one of four cases does. scripts/ci/native_image.py builds and runs this before it builds the launcher.
 */
public class ParkPermit {
    static class ForVirtual {
        static int used;

        static {
            hold();
        }
    }

    static class ForPlatform {
        static int used;

        static {
            hold();
        }
    }

    static void hold() {
        try {
            Thread.sleep(600);
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    /** {@code holder} holds something for a while; {@code waiter} waits for it, is unparked meanwhile, and then parks. */
    static boolean woken(String name, Thread.Builder thread, Runnable holder, Runnable waiter) throws InterruptedException {
        CountDownLatch near = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(1);
        Thread holding = Thread.ofPlatform().start(holder);
        Thread.sleep(100);
        Thread waiting = thread.start(() -> {
            near.countDown();
            waiter.run();
            LockSupport.park();
            done.countDown();
        });
        near.await();
        Thread.sleep(200);
        LockSupport.unpark(waiting);
        holding.join();
        boolean woken = done.await(5, TimeUnit.SECONDS);
        System.out.println(name + ": " + (woken ? "ok" : "the wake-up was lost"));
        return woken;
    }

    public static void main(String[] args) throws InterruptedException {
        Object first = new Object();
        Object second = new Object();
        boolean ok = woken("monitor, virtual thread", Thread.ofVirtual(), () -> {
            synchronized (first) {
                hold();
            }
        }, () -> {
            synchronized (first) {
                first.notifyAll();
            }
        });
        ok &= woken("monitor, platform thread", Thread.ofPlatform().daemon(), () -> {
            synchronized (second) {
                hold();
            }
        }, () -> {
            synchronized (second) {
                second.notifyAll();
            }
        });
        ok &= woken("class initialization, virtual thread", Thread.ofVirtual(), () -> ForVirtual.used++, () -> ForVirtual.used++);
        ok &= woken("class initialization, platform thread", Thread.ofPlatform().daemon(), () -> ForPlatform.used++, () -> ForPlatform.used++);
        Runtime.getRuntime().halt(ok ? 0 : 1);
    }
}
