package org.microproxy.impl;

/** What the operator keeps from servers ({@code withStrippedRequestHeaders}), for what sends copies of requests. */
public interface Withheld {

    /** Whether no server gets a request header {@code name}, in any case. */
    boolean withheld(String name);
}
