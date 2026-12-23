package org.microproxy.impl;

import java.time.Duration;

/** Shorter times for the clients of listeners started from now on, for tests that wait until they are over. */
public final class AdminTimesProbe implements AutoCloseable {

    private final Duration head = AdminServer.headTime;
    private final Duration answer = AdminServer.answerTime;

    public AdminTimesProbe(Duration head, Duration answer) {
        AdminServer.headTime = head;
        AdminServer.answerTime = answer;
    }

    /** Sets the times as they were. */
    @Override
    public void close() {
        AdminServer.headTime = head;
        AdminServer.answerTime = answer;
    }
}
