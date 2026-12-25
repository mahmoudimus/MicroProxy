package org.microproxy.impl;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import org.microproxy.FlowContext;
import org.microproxy.HookFailedException;
import org.microproxy.ResponseFlag;

/**
 * What becomes of traffic that a hook was to judge and did not. A hook that may change or drop what
 * it is given is a judgement, and one that fails means no: the traffic is not passed on, and its
 * connection, stream or flow ends. With {@code hook_failure_mode_allow} ({@link
 * org.microproxy.HttpProxyServerBootstrap#withHookFailureModeAllow}) it is passed on as it came.
 */
final class HookFailures {

    /** Never lets anything pass, for what runs outside a proxy. */
    static final HookFailures CLOSED = new HookFailures(false);

    final boolean allow;
    private final FailureLog failures = new FailureLog();

    HookFailures(boolean allow) {
        this.allow = allow;
    }

    /**
     * A hook failed: logs it, and marks the exchange unless what it was given is passed on.
     *
     * @param prefix starts the line, naming the connection
     * @param hook the hook, for the line and the details: {@code "TCP"}, {@code "WebSocket message"}
     * @param closing what is ended if nothing is passed on
     * @param flow the exchange, or null
     * @return whether to pass on what the hook was given, as it came
     */
    boolean passes(Logger log, String prefix, String hook, String closing, FlowContext flow, Throwable e) {
        String source = e instanceof HookFailedException named ? named.source() : "";
        boolean passes = allow && !fatal(e);
        String outcome = passes ? "passing on what it was to judge (hook_failure_mode_allow)" : closing;
        failures.warn(log, hook + "|" + source, prefix + "the " + hook + " hook failed; " + outcome, e);
        if (!passes) mark(flow, hook);
        return passes;
    }

    /** Whether {@code e} is the JVM's own trouble, memory running out say, rather than a hook's: nothing passes then. */
    private static boolean fatal(Throwable e) {
        return e instanceof VirtualMachineError && !(e instanceof StackOverflowError);
    }

    /** A hook failed on what it may only watch, or cannot stop: that goes on. */
    void watched(Logger log, String prefix, String hook, Throwable e) {
        String source = e instanceof HookFailedException named ? named.source() : "";
        failures.warn(log, hook + "|" + source, prefix + "the " + hook + " hook failed on a frame it cannot stop", e);
    }

    /** The access log's record of a connection that the proxy ended because {@code hook} could not judge it. */
    static void mark(FlowContext flow, String hook) {
        if (flow == null) return;
        flow.addResponseFlag(ResponseFlag.LOCAL_RESET);
        flow.setResponseCodeDetails(hook.toLowerCase(java.util.Locale.ROOT).replace("/", "").replace(' ', '_') + "_hook_failed");
    }

    /** {@code e}, marked as what a failed hook caused ({@link #causedBy}). */
    static <T extends Throwable> T caused(T e) {
        e.initCause(new HookFailedException("", "a hook failed"));
        return e;
    }

    /**
     * Whether a failed hook caused {@code e}: the server has done nothing wrong, and is neither asked
     * again nor held to have failed, or one client could have it ejected for all.
     */
    static boolean causedBy(Throwable e) {
        for (int i = 0; e != null && i < 10; i++, e = e.getCause()) {
            if (e instanceof HookFailedException) return true;
        }
        return false;
    }

    /** What an operator who chose {@code hook_failure_mode_allow} is told as the proxy starts, or null. */
    String warning() {
        return !allow ? null : "hook_failure_mode_allow is on: WebSocket frames and messages, HTTP/2 and HTTP/3 frames, and"
                + " the bytes of TCP, UDP and QUIC flows pass unjudged when the hook that is to judge them fails, runs out"
                + " of its time or cannot read them, and HTTPS is tunnelled unseen when the decision to intercept it"
                + " fails. A client can make most hooks fail";
    }
}
