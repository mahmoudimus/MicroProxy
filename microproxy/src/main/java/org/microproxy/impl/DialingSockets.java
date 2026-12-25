package org.microproxy.impl;

import java.net.Socket;
import java.util.Collection;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Consumer;

/**
 * The sockets of one dial, among those of all dials that a stop closes. Addresses are tried on threads of their
 * own, and one may bring its socket when the dial is over: that one is closed, and kept nowhere.
 */
final class DialingSockets {

    private final Collection<Socket> all;
    // Guarded by this.
    private final Set<Socket> own = new HashSet<>();
    private boolean over;

    /** @param all where the sockets are until the dial is {@link #over}; thread-safe */
    DialingSockets(Collection<Socket> all) {
        this.all = all;
    }

    void add(Socket socket) {
        synchronized (this) {
            if (!over) {
                own.add(socket);
                all.add(socket);
                return;
            }
        }
        Tls.closeQuietly(socket);
    }

    void forEach(Consumer<Socket> action) {
        Set<Socket> now;
        synchronized (this) {
            now = Set.copyOf(own);
        }
        now.forEach(action);
    }

    /** The dial is over: a stop does not close its sockets any more. */
    synchronized void over() {
        over = true;
        all.removeAll(own);
    }
}
