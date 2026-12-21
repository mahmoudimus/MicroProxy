"""Key updates for the aioquic peers of MicroProxy's QUIC interoperability tests (echo_client.py and
echo_server.py): aioquic starts one whenever it is asked, and leaves the rules of RFC 9001 section 6
to its caller."""

import asyncio
import time

from aioquic.quic.crypto import CryptoError
from aioquic.tls import Epoch


class KeyPhases:
    """Counts the updates of a connection's 1-RTT keys and follows the packets sent since the last one.

    aioquic's request_key_update starts an update at once, even when the peer has acknowledged no
    packet of the current phase. RFC 9001 section 6.1 forbids that: a peer that has not confirmed
    the last update closes with KEY_UPDATE_ERROR (section 6.2), or, when the last update was its
    own, takes the packets of the next phase for late ones of the phase before, whose key phase bit
    they share, and drops them all. An update is counted where aioquic changes its keys, whoever
    started it: one the peer started changes them on receipt, before aioquic sends any packet with
    the new ones."""

    def __init__(self, quic):
        self._quic = quic
        self.updates = 0
        self.local = 0  # those this side started
        self.first = None  # the first packet number sent since the last update, None before it
        self.undecryptable = 0
        self._pair = pair = quic._cryptos[Epoch.ONE_RTT]
        update, encrypt, decrypt = pair._update_key, pair.encrypt_packet, pair.decrypt_packet

        def updated(trigger):
            update(trigger)
            self.updates += 1
            self.local += trigger == "local_update"
            self.first = None

        def encrypted(plain_header, plain_payload, packet_number):
            protected = encrypt(plain_header, plain_payload, packet_number)
            if self.first is None:
                self.first = packet_number
            return protected

        def decrypted(*args):
            try:
                return decrypt(*args)
            except CryptoError:
                self.undecryptable += 1
                raise

        pair._update_key, pair.encrypt_packet, pair.decrypt_packet = updated, encrypted, decrypted

    def may_update(self):
        """True once the handshake is confirmed and the peer has acknowledged a packet sent with
        the current keys."""
        return (self._quic._handshake_confirmed and self.first is not None
                and self._quic._spaces[Epoch.ONE_RTT].largest_acked_packet >= self.first)

    def closed(self):
        return self._quic._close_event is not None

    def __str__(self):
        quic, close = self._quic, self._quic._close_event
        return ("%d updates, %d started here, key phase %d, first packet sent in it %s, largest acknowledged %d, "
                "next packet %d, update requested %s, handshake confirmed %s, %d of %d bytes in flight, "
                "%d packets undecryptable, %s" % (
                    self.updates, self.local, self._pair.send.key_phase, self.first,
                    quic._spaces[Epoch.ONE_RTT].largest_acked_packet, quic._packet_number,
                    self._pair._update_key_requested, quic._handshake_confirmed, quic._loss.bytes_in_flight,
                    quic._loss.congestion_window, self.undecryptable,
                    "closed: %s %r" % (close.error_code, close.reason_phrase) if close else "open"))


async def update_keys(protocol, phases, timeout=20):
    """Has this side start one key update, once RFC 9001 allows it, and waits for it. An update the
    peer starts after the request, before a packet leaves, cancels the request in aioquic: another
    follows it. A PING goes out with each set of keys: there may be nothing else to send, and the
    peer acknowledges no packet that only carries an ACK."""
    deadline = time.monotonic() + timeout

    async def ping_until(condition, failure):
        pinged = None
        while not condition():
            if phases.closed() or time.monotonic() > deadline:
                raise AssertionError("%s: %s" % (failure, phases))
            if pinged != phases.updates:
                pinged = phases.updates
                protocol._quic.send_ping(1)
                protocol.transmit()
            await asyncio.sleep(0.005)

    started = phases.local
    while phases.local == started:
        await ping_until(phases.may_update, "the current keys were not acknowledged")
        before = phases.updates
        protocol.request_key_update()
        await ping_until(lambda: phases.updates > before, "the key update did not start")
