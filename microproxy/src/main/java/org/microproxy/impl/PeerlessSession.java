package org.microproxy.impl;

import java.security.Principal;
import java.security.cert.Certificate;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;

/**
 * A TLS session as an agent's upgrade on a relay's user listener is given it ({@link
 * org.microproxy.RelayOptions#sameListener()}): the listener's session, but with no peer: {@link
 * #getPeerCertificates()} and {@link #getPeerPrincipal()} throw {@link SSLPeerUnverifiedException},
 * as for a client that presented no certificate. A user listener that asks for client
 * certificates ({@code withAuthenticateSslClients}) verifies them against its own trust, the
 * users', never the relay's {@link org.microproxy.RelayOptions#agentTrust()}, so the certificate
 * it got is no agent's credential: a {@link org.microproxy.CertificateTunnelAuthenticator}, which
 * checks no chain itself, or an embedder's authenticator, must not take it for one. Everything else
 * is the listener's session's.
 */
final class PeerlessSession implements SSLSession {

    private final SSLSession session;

    private PeerlessSession(SSLSession session) {
        this.session = session;
    }

    /**
     * {@return {@code session} without its peer, or null for null (a plaintext listener)}
     *
     * @param session the listener's TLS session with the client, or null without TLS
     */
    static SSLSession of(SSLSession session) {
        return session == null || session instanceof PeerlessSession ? session : new PeerlessSession(session);
    }

    /** Always throws: the listener's peer is no verified agent. */
    @Override
    public Certificate[] getPeerCertificates() throws SSLPeerUnverifiedException {
        throw new SSLPeerUnverifiedException("an agent on the user listener presents no certificate the relay checked");
    }

    /** Always throws: the listener's peer is no verified agent. */
    @Override
    public Principal getPeerPrincipal() throws SSLPeerUnverifiedException {
        throw new SSLPeerUnverifiedException("an agent on the user listener presents no certificate the relay checked");
    }

    @Override
    public byte[] getId() {
        return session.getId();
    }

    @Override
    public SSLSessionContext getSessionContext() {
        return session.getSessionContext();
    }

    @Override
    public long getCreationTime() {
        return session.getCreationTime();
    }

    @Override
    public long getLastAccessedTime() {
        return session.getLastAccessedTime();
    }

    @Override
    public void invalidate() {
        session.invalidate();
    }

    @Override
    public boolean isValid() {
        return session.isValid();
    }

    @Override
    public void putValue(String name, Object value) {
        session.putValue(name, value);
    }

    @Override
    public Object getValue(String name) {
        return session.getValue(name);
    }

    @Override
    public void removeValue(String name) {
        session.removeValue(name);
    }

    @Override
    public String[] getValueNames() {
        return session.getValueNames();
    }

    @Override
    public Certificate[] getLocalCertificates() {
        return session.getLocalCertificates();
    }

    @Override
    public Principal getLocalPrincipal() {
        return session.getLocalPrincipal();
    }

    @Override
    public String getCipherSuite() {
        return session.getCipherSuite();
    }

    @Override
    public String getProtocol() {
        return session.getProtocol();
    }

    @Override
    public String getPeerHost() {
        return session.getPeerHost();
    }

    @Override
    public int getPeerPort() {
        return session.getPeerPort();
    }

    @Override
    public int getPacketBufferSize() {
        return session.getPacketBufferSize();
    }

    @Override
    public int getApplicationBufferSize() {
        return session.getApplicationBufferSize();
    }

    @Override
    public String toString() {
        return "PeerlessSession[" + session.getProtocol() + ", " + session.getCipherSuite() + "]";
    }
}
