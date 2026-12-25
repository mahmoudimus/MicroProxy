package org.microproxy.impl;

import java.io.IOException;
import java.net.Proxy;
import java.net.Socket;

/**
 * A socket to a server that counts among the file descriptors for clients ({@link DownstreamConnectionLimits.Server}) from
 * before it is connected until it is closed. So whoever closes the socket gives that back, and nobody else has to.
 */
final class CountedSocket extends Socket {

    final DownstreamConnectionLimits.Server file;

    CountedSocket(DownstreamConnectionLimits.Server file) {
        super(Proxy.NO_PROXY);
        this.file = file;
        file.socket(this);
    }

    @Override
    public void close() throws IOException {
        try {
            super.close();
        } finally {
            file.release();
        }
    }
}
