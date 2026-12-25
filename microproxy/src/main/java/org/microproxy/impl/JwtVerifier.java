package org.microproxy.impl;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;
import org.microproxy.JwtProvider;
import org.microproxy.VerifiedIdentity;
import org.microproxy.impl.JwtToken.Refused;
import org.microproxy.impl.JwtToken.Status;

/**
 * Says whether tokens are a provider's, with its keys and the tokens it has verified lately, which
 * belong to it and go with it. A verified token is known again by its SHA-256 while its key is one
 * of the provider's: only its times and audience are checked again then.
 *
 * <p>Thread-safe.
 */
final class JwtVerifier implements AutoCloseable {

    /** How many verified tokens are kept, the ones used last. */
    static final int MAX_CACHED = 1000;
    /** How many keys a token is tried against, one without a {@code kid} say: each takes time, for a forged one all of them. */
    static final int MAX_TRIED = 8;

    /** What was verified. */
    record Verified(VerifiedIdentity identity, JwtToken token) {}

    /** Lets signatures be checked, which takes time that a client can waste. */
    interface Gate {
        /** Whether one may be checked now, on this client's account; {@link #leave} follows if so. */
        boolean enter();

        /** It has been checked. */
        void leave(boolean genuine);
    }

    private record Known(Verified verified, JwtKeys.Key key) {}

    final JwtProvider provider;
    final JwksSource keys;
    private final LongSupplier millis;
    private final Runnable hit;
    private final Runnable miss;
    private final Map<ByteBuffer, Known> known = new LinkedHashMap<>(64, 0.75f, true) {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<ByteBuffer, Known> eldest) {
            return size() > MAX_CACHED;
        }
    };

    /**
     * @param millis the time, in milliseconds since 1970
     * @param hit told of each token known already
     * @param miss told of each other one
     */
    JwtVerifier(JwtProvider provider, JwksSource keys, LongSupplier millis, Runnable hit, Runnable miss) {
        this.provider = provider;
        this.keys = keys;
        this.millis = millis;
        this.hit = hit;
        this.miss = miss;
    }

    /**
     * Verifies {@code token}.
     *
     * @param gate asked before its signature is checked
     * @throws Refused if it does not count
     */
    Verified verify(String token, Gate gate) throws Refused {
        if (token.length() > JwtToken.MAX_LENGTH) throw new Refused(Status.BAD_FORMAT);
        ByteBuffer digest = digest(token);
        Known before;
        synchronized (known) {
            before = known.get(digest);
        }
        JwtKeys now = keys.keys();
        if (before != null && now != null && now.contains(before.key)) {
            hit.run();
            before.verified.token.checkTimes(millis.getAsLong() / 1000.0, provider.clockSkew(), provider.requireExpiration());
            return forUs(before.verified);
        }
        if (before != null) {
            synchronized (known) {
                known.remove(digest, before);
            }
        }
        miss.run();
        JwtToken t = JwtToken.parse(token);
        if (!provider.algorithms().contains(t.alg())) throw new Refused(Status.BAD_ALG);
        // (What costs nothing first. None of it tells a client more than its token does.)
        if (!provider.issuer().equals(t.issuer())) throw new Refused(Status.UNKNOWN_ISSUER);
        t.checkTimes(millis.getAsLong() / 1000.0, provider.clockSkew(), provider.requireExpiration());
        List<JwtKeys.Key> fitting = now == null ? List.of() : now.fitting(t.kid(), t.alg());
        if (fitting.isEmpty()) {
            now = keys.onDemand();
            if (now == null) throw new Refused(Status.NO_KEYS);
            fitting = now.fitting(t.kid(), t.alg());
            if (fitting.isEmpty()) throw new Refused(Status.NO_KEY);
        }
        if (fitting.size() > MAX_TRIED) throw new Refused(Status.NO_KEY);
        JwtKeys.Key signer = signer(t, fitting, gate);
        // (Without what was signed, which is not needed again.)
        JwtToken kept = new JwtToken(t.alg(), t.kid(), t.claims(), t.payload(), null, null);
        Verified verified = new Verified(new VerifiedIdentity(provider.name(), t.subject(), t.claims()), kept);
        synchronized (known) {
            known.put(digest, new Known(verified, signer));
        }
        return forUs(verified);
    }

    /** The one of {@code keys} that signed {@code t}. */
    private static JwtKeys.Key signer(JwtToken t, List<JwtKeys.Key> keys, Gate gate) throws Refused {
        if (!gate.enter()) throw new Refused(Status.TOO_MANY);
        JwtKeys.Key signer = null;
        try {
            for (JwtKeys.Key key : keys) {
                if (key.verifies(t.alg(), t.signed(), t.signature())) {
                    signer = key;
                    break;
                }
            }
        } finally {
            gate.leave(signer != null);
        }
        if (signer == null) throw new Refused(Status.NOT_GENUINE);
        return signer;
    }

    /** {@code verified}, if the token is for one of the provider's audiences: only a genuine one learns that it is not. */
    private Verified forUs(Verified verified) throws Refused {
        if (!verified.token.isFor(provider.audiences())) throw new Refused(Status.AUDIENCE);
        return verified;
    }

    private static ByteBuffer digest(String token) {
        try {
            return ByteBuffer.wrap(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java platform has SHA-256", e);
        }
    }

    /** How many verified tokens are kept. */
    int cached() {
        synchronized (known) {
            return known.size();
        }
    }

    /** As {@link #close}, but waits for no fetch. */
    void end() {
        keys.stop();
        synchronized (known) {
            known.clear();
        }
    }

    @Override
    public void close() {
        keys.close();
        synchronized (known) {
            known.clear();
        }
    }
}
