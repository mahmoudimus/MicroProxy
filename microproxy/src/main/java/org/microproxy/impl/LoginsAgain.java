package org.microproxy.impl;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import org.microproxy.AuthResult;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/**
 * Asks an authenticator that has replaced another about the clients the other one let in. It may ask a remote
 * service, and there may be thousands of open tunnels, so each login is asked about once, however much it has
 * open, so many at a time, and none is waited for longer than the time given: a client whose login is not confirmed by
 * then is not let in. A list of our own ({@link BasicCredentials}) is asked at once, without a turn.
 */
final class LoginsAgain {

    private static final System.Logger LOG = System.getLogger(LoginsAgain.class.getName());

    /** The target of the request an authenticator is asked with: the client's own is over, or was never one. */
    private static final String NO_TARGET = "0.0.0.0:0";

    /** What the answer may depend on: what was presented, whose it was, and from which address. */
    private record Login(String presented, String user, InetAddress client) {}

    /** Thrown to one who waits for an answer, or asks, as other settings have replaced these. */
    static final class ReplacedException extends RuntimeException {
        private static final long serialVersionUID = 1;

        ReplacedException() {
            super("the settings changed again", null, false, false);
        }
    }

    private final ProxyAuthenticator authenticator;
    private final int atOnce;
    /** How long an answer is waited for, its turn included. */
    final long withinNanos;
    private volatile boolean replaced;
    private final Map<Login, Question> answers = new ConcurrentHashMap<>();
    /**
     * Threads of the platform, not virtual ones: an authenticator that blocks its carrier, or does not stop when
     * interrupted, must not take the carriers from all the proxy serves. The same for all settings one after another, so
     * that those which an authenticator does not give back are never more than {@link #atOnce}: a question that finds no
     * thread in time counts as not confirmed.
     */
    private final ThreadPoolExecutor asking;
    private final AtomicInteger asked = new AtomicInteger();

    /** One login asked about. */
    private final class Question extends FutureTask<Boolean> {
        Question(java.util.concurrent.Callable<Boolean> asks) {
            super(asks);
        }

        LoginsAgain of() {
            return LoginsAgain.this;
        }
    }

    /** @param before those of the settings that these replace, whose threads ask on; null for none */
    LoginsAgain(ProxyAuthenticator authenticator, int atOnce, Duration within, LoginsAgain before) {
        this.authenticator = authenticator;
        this.atOnce = atOnce;
        this.withinNanos = within.toNanos();
        if (before != null) {
            this.asking = before.asking;
        } else {
            this.asking = new ThreadPoolExecutor(atOnce, atOnce, 1, TimeUnit.SECONDS, new LinkedBlockingQueue<>(),
                    Thread.ofPlatform().daemon().name("microproxy-login-again-", 0).factory());
            asking.allowCoreThreadTimeOut(true);
        }
    }

    /** These are in use now, and have as many threads as they say. */
    void begin() {
        // (The core is never more than the most.)
        if (atOnce > asking.getMaximumPoolSize()) asking.setMaximumPoolSize(atOnce);
        asking.setCorePoolSize(atOnce);
        asking.setMaximumPoolSize(atOnce);
    }

    /** How many threads ask, or have not come back from an authenticator (for tests). */
    int threads() {
        return asking.getPoolSize();
    }

    /** Asks nothing any more, as other settings have replaced these: who waits for an answer asks those. */
    void replace() {
        replaced = true;
        answers.values().forEach(a -> a.cancel(true));
    }

    /**
     * What to log if some logins were not confirmed in time: how many of how many, and what to raise; null if all
     * were answered.
     */
    String unconfirmed() {
        int all = answers.size();
        long late = answers.values().stream().filter(FutureTask::isCancelled).count();
        if (late == 0) return null;
        long millis = TimeUnit.NANOSECONDS.toMillis(withinNanos);
        String what = late + " of " + all + " logins were not confirmed by the new proxy authenticator within " + millis
                + " ms, and what they had open was ended: ";
        // (Those it was asked about and has not answered are no more than were asked at a time.)
        if (asked.get() == 0) {
            return what + "it was not asked, as all " + asking.getPoolSize() + " threads for it are still with an authenticator"
                    + " that was in use before and does not return";
        }
        if (late == all) return what + "it has answered none";
        return what + (asked.get() < all
                ? "raise reload_max_login_checks (" + atOnce + ") if it can answer more at a time, else reload_login_timeout"
                : "raise reload_login_timeout");
    }

    /** How many questions the authenticator has been asked (for tests). */
    int asked() {
        return asked.get();
    }

    /**
     * Whether the authenticator lets the client in that presented {@code presented} (its {@code
     * Proxy-Authorization}; null for none) and was let in as {@code user}, and as the same user.
     *
     * @throws TimeoutException if it has not said so in time
     */
    boolean letsIn(String presented, String user, ClientFlowContext flow) throws TimeoutException {
        if (replaced) throw new ReplacedException();
        if (authenticator instanceof BasicCredentials) return ask(presented, user, flow);
        InetSocketAddress address = flow.getClientAddress();
        Login login = new Login(presented, user, address == null ? null : address.getAddress());
        Question mine = new Question(() -> ask(presented, user, flow));
        Question answer = answers.putIfAbsent(login, mine);
        if (answer == null) {
            answer = mine;
            asking.execute(mine);
            if (replaced) mine.cancel(true);
        }
        try {
            return answer.get(withinNanos, TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (ExecutionException e) {
            LOG.log(System.Logger.Level.WARNING, "the new proxy authenticator threw; a client it was asked about is not let in", e.getCause());
            return false;
        } catch (CancellationException e) {
            if (replaced) throw new ReplacedException();
            throw new TimeoutException();
        } catch (TimeoutException e) {
            // Those that wait for a turn first: ending the question that has it would have the next one asked, and so
            // all of them within a moment. (Not those of other settings, which have the same threads.)
            if (replaced) throw new ReplacedException();
            List<Question> waiting = new ArrayList<>();
            asking.getQueue().removeIf(q -> q instanceof Question w && w.of() == this && waiting.add(w));
            for (Question w : waiting) w.cancel(false);
            // (For all who wait for it, now and later: they do not wait as long again.)
            answer.cancel(true);
            throw e;
        }
    }

    private boolean ask(String presented, String user, ClientFlowContext flow) {
        HttpRequest again = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, NO_TARGET);
        again.headers().set(HttpHeaderNames.HOST, NO_TARGET);
        if (presented != null) again.headers().set(HttpHeaderNames.PROXY_AUTHORIZATION, presented);
        asked.incrementAndGet();
        return authenticator.authenticate(again, flow) instanceof AuthResult.Accepted as
                && Objects.equals(as.userName(), user);
    }
}
