--------------------------- MODULE VersionSelection ---------------------------
(***************************************************************************)
(* Bounded model of QUIC version selection: incompatible negotiation with  *)
(* Version Negotiation packets (RFC 9000 section 6, RFC 9368 section 2.1), *)
(* compatible negotiation (RFC 9368 section 2.3), the version rules for    *)
(* Retry (RFC 9369 section 4.1), and the authenticated Version Information *)
(* checks that prevent downgrade (RFC 9368 section 4).                     *)
(*                                                                         *)
(* It models the intended design, not the Java code: see README.md for    *)
(* the mapping, the attacker, and what is abstracted away.                 *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    CheckChosenVersion,  \* client: server's Chosen Version = Negotiated Version (RFC 9368 s4, last paragraph)
    CheckVnDowngrade,    \* client: Available Versions validation after acting on VN (RFC 9368 s4)
    MaxForgeries         \* attacker budget: injected or rewritten packets per behavior

ASSUME CheckChosenVersion \in BOOLEAN /\ CheckVnDowngrade \in BOOLEAN /\ MaxForgeries \in Nat

\* 1 = QUIC v1 and 2 = QUIC v2, compatible both ways (RFC 9369 section 4);
\* 3 = a version compatible with neither, so incompatible negotiation is reachable.
Versions == {1, 2, 3}
Compat(a, b) == a = b \/ {a, b} = {1, 2}
NoVersion == 0
\* An ordinary Version Negotiation causes at most one new attempt (RFC 9368 section 4).
Attempts == 1..2

Perms(S) == {f \in [S -> 1..Cardinality(S)] : \A x, y \in S : x # y => f[x] # f[y]}
\* Rank 1 is the most preferred version.
Best(S, rank) == CHOOSE v \in S : \A w \in S : rank[v] <= rank[w]

Kinds == {"first", "vn", "retry", "init", "tp"}
\* One record shape for every packet: ver is the long header Version field; for a client
\* first flight chosen/vs are its Version Information (Chosen, Available) and flag says it
\* answers a Retry; for "vn" vs lists the versions; for "tp" chosen/vs are the server's
\* authenticated Version Information. att stands for the attempt's connection IDs.
Msg(kind, ver, chosen, vs, flag, a) ==
    [kind |-> kind, ver |-> ver, chosen |-> chosen, vs |-> vs, flag |-> flag, att |-> a]

VARIABLES
    original, cSupported, cRank,  \* client configuration, fixed by Init
    deployed, sRank,              \* server configuration (Acceptable = Offered = Fully Deployed)
    att,         \* the client's current attempt
    cChosen,     \* client's Chosen Version: the version of this attempt's first flight
    cActive,     \* the version the client's packet protection now uses
    cOffer,      \* client's Available Versions for this attempt
    cActedOnVn,  \* this attempt was started by a Version Negotiation packet
    cGotPacket,  \* the client processed a server Retry or Initial in this attempt
    cGotInit,    \* the client processed a server Initial in its active version
    cRetried,    \* the client accepted a Retry in this attempt
    cRetryVer,   \* history: the version of the Retry the client accepted in this attempt
    cSwitched,   \* the client followed a compatible switch in this attempt
    cState,      \* "handshake" | "connected" | "closed" (version error) | "aborted"
    cAuth,       \* the authenticated server Chosen Version the client completed with
    sConn,       \* per attempt: "none" | "retry" | "negotiated" | "closed"
    sIn,         \* per attempt: the client Chosen Version the server parsed
    sOffer,      \* per attempt: the client Available Versions the server parsed
    sNeg,        \* per attempt: the server's Negotiated Version
    sRetryVer,   \* history, per attempt: the version of the first flight the server sent a Retry for
    net,         \* every packet ever sent: the network may drop, delay, reorder, duplicate
    forged,      \* number of attacker packets
    earlyVn      \* history: the attacker injected a VN before the client processed another
                 \* server packet in its current attempt

config == <<original, cSupported, cRank, deployed, sRank>>
client == <<att, cChosen, cActive, cOffer, cActedOnVn, cGotPacket, cGotInit, cRetried, cRetryVer,
            cSwitched, cState, cAuth>>
server == <<sConn, sIn, sOffer, sNeg, sRetryVer>>
attacker == <<forged, earlyVn>>
vars == <<config, client, server, net, attacker>>

OfferOf(v) == {w \in cSupported : Compat(v, w)}
ClientBest(S) == Best(S, cRank)
\* The server's compatible selection (RFC 9368 section 2.3) from an offer it can parse in version v.
ServerSelect(v, offer) == Best({w \in offer \cap deployed : Compat(v, w)}, sRank)

\* What incompatible negotiation leads to: the client's most preferred version among the
\* server's versions, then the server's compatible selection from that attempt's offer.
VnOutcome ==
    IF deployed \cap cSupported = {} THEN NoVersion
    ELSE LET v == ClientBest(deployed \cap cSupported) IN ServerSelect(v, OfferOf(v))

\* The outcome of the same client and server with no attacker and no loss; NoVersion when the
\* client would abort (no common version).
Honest ==
    IF original \in deployed THEN ServerSelect(original, OfferOf(original)) ELSE VnOutcome

FirstFlight(v, retried, a) == Msg("first", v, v, OfferOf(v), retried, a)

Init ==
    \* Every client and server configuration, up to symmetry: swapping versions 1 and 2 maps
    \* the model and its properties onto themselves, so original = 2 adds nothing to
    \* original = 1. The server's rank of version 3 never matters (it competes with no
    \* compatible version), so it is fixed last.
    /\ original \in {1, 3}
    /\ cSupported \in {S \in SUBSET Versions : original \in S}
    /\ cRank \in Perms(cSupported)
    /\ deployed \in (SUBSET Versions) \ {{}}
    /\ sRank \in {r \in Perms(deployed) : 3 \in deployed => r[3] = Cardinality(deployed)}
    /\ att = 1
    /\ cChosen = original
    /\ cActive = original
    /\ cOffer = OfferOf(original)
    /\ cActedOnVn = FALSE
    /\ cGotPacket = FALSE
    /\ cGotInit = FALSE
    /\ cRetried = FALSE
    /\ cRetryVer = NoVersion
    /\ cSwitched = FALSE
    /\ cState = "handshake"
    /\ cAuth = NoVersion
    /\ sConn = [a \in Attempts |-> "none"]
    /\ sIn = [a \in Attempts |-> NoVersion]
    /\ sOffer = [a \in Attempts |-> {}]
    /\ sNeg = [a \in Attempts |-> NoVersion]
    /\ sRetryVer = [a \in Attempts |-> NoVersion]
    /\ net = {FirstFlight(original, FALSE, 1)}
    /\ forged = 0
    /\ earlyVn = FALSE

-----------------------------------------------------------------------------
(* Server: one connection per attempt, stateless Version Negotiation.      *)

\* A first flight in a version the server cannot parse: Version Negotiation listing its versions.
ServerVersionNegotiation(m) ==
    /\ m.kind = "first" /\ m.ver \notin deployed /\ sConn[m.att] = "none"
    /\ net' = net \cup {Msg("vn", NoVersion, NoVersion, deployed, FALSE, m.att)}
    /\ UNCHANGED <<config, client, server, attacker>>

\* A Retry uses the version of the first flight it answers (RFC 9369 section 4.1).
ServerRetry(m) ==
    /\ m.kind = "first" /\ m.ver \in deployed /\ sConn[m.att] = "none" /\ ~m.flag
    /\ sConn' = [sConn EXCEPT ![m.att] = "retry"]
    /\ sRetryVer' = [sRetryVer EXCEPT ![m.att] = m.ver]
    /\ net' = net \cup {Msg("retry", m.ver, NoVersion, {}, FALSE, m.att)}
    /\ UNCHANGED <<config, client, sIn, sOffer, sNeg, attacker>>

\* The server validates the client's Chosen Version against the version in use (RFC 9368
\* section 4) and then selects a compatible offered version it supports (section 2.3). Its
\* Initial is in the Negotiated Version; its Version Information is authenticated by TLS.
ServerAccept(m) ==
    /\ m.kind = "first" /\ m.ver \in deployed
    /\ \/ sConn[m.att] = "none"
       \/ sConn[m.att] = "retry" /\ m.flag
    /\ sIn' = [sIn EXCEPT ![m.att] = m.chosen]
    /\ sOffer' = [sOffer EXCEPT ![m.att] = m.vs]
    /\ IF m.chosen # m.ver
       THEN /\ sConn' = [sConn EXCEPT ![m.att] = "closed"]
            /\ UNCHANGED <<sNeg, net>>
       ELSE LET n == ServerSelect(m.ver, m.vs) IN
            /\ sConn' = [sConn EXCEPT ![m.att] = "negotiated"]
            /\ sNeg' = [sNeg EXCEPT ![m.att] = n]
            /\ net' = net \cup {Msg("init", n, NoVersion, {}, FALSE, m.att),
                                Msg("tp", NoVersion, n, deployed, TRUE, m.att)}
    /\ UNCHANGED <<config, client, sRetryVer, attacker>>

-----------------------------------------------------------------------------
(* Client.                                                                 *)

ForThisAttempt(m) == cState = "handshake" /\ m.att = att

\* RFC 9000 section 6.2 / RFC 9368 section 4: ignore a VN after any other server packet,
\* one listing the Original Version, and any VN in an attempt a VN started. Otherwise pick
\* the most preferred common version and start a new attempt, or abort if there is none.
ClientVersionNegotiation(m) ==
    /\ m.kind = "vn" /\ ForThisAttempt(m)
    /\ ~cGotPacket /\ ~cActedOnVn /\ original \notin m.vs
    /\ LET common == m.vs \cap cSupported IN
       IF common = {}
       THEN /\ cState' = "aborted"
            /\ UNCHANGED <<att, cChosen, cActive, cOffer, cActedOnVn, cGotPacket, cGotInit, cRetried,
                           cRetryVer, cSwitched, cAuth, net>>
       ELSE LET v == ClientBest(common) IN
            /\ att' = att + 1
            /\ cChosen' = v
            /\ cActive' = v
            /\ cOffer' = OfferOf(v)
            /\ cActedOnVn' = TRUE
            /\ cGotPacket' = FALSE
            /\ cGotInit' = FALSE
            /\ cRetried' = FALSE
            /\ cRetryVer' = NoVersion
            /\ cSwitched' = FALSE
            /\ net' = net \cup {FirstFlight(v, FALSE, att + 1)}
            /\ UNCHANGED <<cState, cAuth>>
    /\ UNCHANGED <<config, server, attacker>>

\* A Retry is accepted once, before any other server packet, only in the client's Chosen
\* Version; the answering first flight keeps that version (RFC 9369 section 4.1).
ClientRetry(m) ==
    /\ m.kind = "retry" /\ ForThisAttempt(m)
    /\ ~cGotPacket /\ m.ver = cChosen
    /\ cGotPacket' = TRUE
    /\ cRetried' = TRUE
    /\ cRetryVer' = m.ver
    /\ net' = net \cup {FirstFlight(cChosen, TRUE, att)}
    /\ UNCHANGED <<config, server, attacker, att, cChosen, cActive, cOffer, cActedOnVn, cGotInit,
                   cSwitched, cState, cAuth>>

\* A server Initial in the active version, or a single compatible switch to an offered version
\* (Connection.followVersion). The long header Version field is not authenticated.
ClientInitial(m) ==
    /\ m.kind = "init" /\ ForThisAttempt(m)
    /\ \/ /\ m.ver = cActive
          /\ UNCHANGED <<cActive, cSwitched>>
       \/ /\ m.ver # cActive /\ ~cSwitched /\ m.ver \in cOffer /\ Compat(cChosen, m.ver)
          /\ cActive' = m.ver
          /\ cSwitched' = TRUE
    /\ ~(cGotInit /\ m.ver = cActive)
    /\ cGotPacket' = TRUE
    /\ cGotInit' = TRUE
    /\ UNCHANGED <<config, server, net, attacker, att, cChosen, cOffer, cActedOnVn, cRetried,
                   cRetryVer, cState, cAuth>>

\* The server's authenticated Version Information completes or closes the handshake.
ClientTransportParameters(m) ==
    /\ m.kind = "tp" /\ ForThisAttempt(m) /\ cGotInit
    /\ LET notOffered == m.chosen \notin cOffer
           wrongChosen == CheckChosenVersion /\ m.chosen # cActive
           \* the client would have selected the same version from a VN listing the
           \* server's Available Versions plus the Negotiated Version
           listed == (m.vs \cup {m.chosen}) \cap cSupported
           downgraded == CheckVnDowngrade /\ cActedOnVn
                         /\ (listed = {} \/ ClientBest(listed) # cChosen)
       IN IF notOffered \/ wrongChosen \/ downgraded
          THEN /\ cState' = "closed"
               /\ UNCHANGED cAuth
          ELSE /\ cState' = "connected"
               /\ cAuth' = m.chosen
    /\ UNCHANGED <<config, server, net, attacker, att, cChosen, cActive, cOffer, cActedOnVn,
                   cGotPacket, cGotInit, cRetried, cRetryVer, cSwitched>>

\* Idle timeout or giving up; keeps stuck handshakes from being deadlocks.
ClientTimeout ==
    /\ cState = "handshake"
    /\ cState' = "aborted"
    /\ UNCHANGED <<config, server, net, attacker, att, cChosen, cActive, cOffer, cActedOnVn,
                   cGotPacket, cGotInit, cRetried, cRetryVer, cSwitched, cAuth>>

-----------------------------------------------------------------------------
(* On-path attacker: it can read every packet, derive Initial keys (they   *)
(* are public), compute Retry integrity tags, and inject or rewrite        *)
(* unauthenticated packets. It cannot forge or modify TLS-authenticated    *)
(* data: either side's Version Information.                                *)

Forge(m) ==
    /\ forged < MaxForgeries /\ m \notin net
    /\ net' = net \cup {m}
    /\ forged' = forged + 1
    \* Only a VN injected before the client processes another server packet can win the race;
    \* the network may still deliver it after that packet.
    /\ earlyVn' = (earlyVn \/ (m.kind = "vn" /\ ~cGotPacket))
    /\ UNCHANGED <<config, client, server>>

AttackerNext ==
    \/ \E vs \in (SUBSET Versions) \ {{}} : Forge(Msg("vn", NoVersion, NoVersion, vs, FALSE, att))
    \/ \E v \in Versions : Forge(Msg("init", v, NoVersion, {}, FALSE, att))
    \/ \E v \in Versions : Forge(Msg("retry", v, NoVersion, {}, FALSE, att))
    \* Rewrite the long header Version of a client first flight; its Version Information stays.
    \/ \E m \in net, v \in Versions :
        m.kind = "first" /\ v # m.ver /\ Forge([m EXCEPT !.ver = v])

Done ==
    /\ cState # "handshake"
    /\ UNCHANGED vars

Next ==
    \/ \E m \in net :
        \/ ServerVersionNegotiation(m) \/ ServerRetry(m) \/ ServerAccept(m)
        \/ ClientVersionNegotiation(m) \/ ClientRetry(m) \/ ClientInitial(m)
        \/ ClientTransportParameters(m)
    \/ ClientTimeout
    \/ AttackerNext
    \/ Done

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Properties.                                                             *)

TypeOK ==
    /\ original \in Versions /\ cSupported \subseteq Versions /\ deployed \subseteq Versions
    /\ att \in Attempts
    /\ {cChosen, cActive} \subseteq cSupported
    /\ cOffer \subseteq cSupported
    /\ {cActedOnVn, cGotPacket, cGotInit, cRetried, cSwitched, earlyVn} \subseteq BOOLEAN
    /\ cRetryVer \in Versions \cup {NoVersion}
    /\ cState \in {"handshake", "connected", "closed", "aborted"}
    /\ cAuth \in Versions \cup {NoVersion}
    /\ sConn \in [Attempts -> {"none", "retry", "negotiated", "closed"}]
    /\ sIn \in [Attempts -> Versions \cup {NoVersion}]
    /\ sOffer \in [Attempts -> SUBSET Versions]
    /\ sNeg \in [Attempts -> Versions \cup {NoVersion}]
    /\ sRetryVer \in [Attempts -> Versions \cup {NoVersion}]
    /\ \A m \in net : m.kind \in Kinds /\ m.att \in Attempts
    /\ forged \in 0..MaxForgeries

\* The server negotiates only a version it supports that the client offered and its parsed
\* Chosen Version is compatible with.
ServerSelectsOffered ==
    \A a \in Attempts : sConn[a] = "negotiated" =>
        /\ sNeg[a] \in deployed \cap sOffer[a]
        /\ Compat(sIn[a], sNeg[a])

\* A completed client uses the version the genuine server negotiated for this attempt, and that
\* is the Chosen Version the server authenticated.
ChosenIsAuthenticated ==
    cState = "connected" =>
        /\ sConn[att] = "negotiated"
        /\ cActive = sNeg[att]
        /\ cAuth = cActive

\* After acting on a Version Negotiation packet, a completed client is on the version it would
\* have chosen from the server's authenticated versions (RFC 9368 section 4).
VnChoiceAuthentic ==
    cState = "connected" /\ cActedOnVn => cChosen = ClientBest(deployed \cap cSupported)

\* A completed connection has the attack-free outcome or, when the attacker forced an incompatible
\* negotiation the server did not need, the outcome of that negotiation done genuinely. RFC 9368
\* cannot detect a forged VN that omits the Original Version when the server could have parsed
\* it: see StrictNoDowngrade and README.md.
NoDowngrade ==
    cState = "connected" => cActive \in {Honest, VnOutcome} \ {NoVersion}

\* The attack-free outcome exactly. It holds for a client whose versions are all mutually
\* compatible (MicroProxy's client: v1 and v2), checked as SingleFamilyNoDowngrade.
StrictNoDowngrade ==
    cState = "connected" => cActive = Honest

SingleFamilyNoDowngrade ==
    cSupported \subseteq {1, 2} => StrictNoDowngrade

\* Only a VN the attacker injects before the client has processed any other server packet in
\* that attempt can move a connected client off the attack-free outcome. Rewriting the long
\* header Version of a first flight (which makes the server send a genuine VN listing the
\* Original Version) or injecting a VN after the server's Retry or Initial is not enough. This
\* depends on the RFC 9000 section 6.2 rules that RFC 9368's validation does not subsume:
\* ignore a VN listing the Original Version, and one after any other server packet.
VnNeedsEarlyForgery ==
    cState = "connected" /\ ~earlyVn => cActive = Honest

\* A Retry the client accepts was sent for a first flight in the client's Chosen Version: the
\* client never completes a Retry exchange the server started for a first flight whose long
\* header Version the attacker rewrote (RFC 9369 section 4.1). A forged Retry identical to the
\* server's is the server's Retry.
RetryAnswersOwnFlight ==
    cRetried /\ cRetryVer = sRetryVer[att] => sRetryVer[att] = cChosen

\* The active version is always one the client offered, so the client's notOffered check is
\* implied by wrongChosen whenever CheckChosenVersion holds.
ActiveOffered ==
    cActive \in cOffer

\* The client never ends on a version it ranks below the attack-free outcome. Expected to be
\* violated (VersionSelection-forced-vn.cfg): a forced incompatible negotiation passes every
\* RFC 9368 check, then the server's compatible selection picks by the server's preference.
ClientRankNoDowngrade ==
    cState = "connected" => Honest # NoVersion /\ cRank[cActive] <= cRank[Honest]

\* Expected to be violated (reachability witness, not a safety property): one connection with
\* no attacker packet that completes after a genuine incompatible negotiation (so the Available
\* Versions validation ran and passed), a Retry and a compatible switch.
NoCoverageWitness ==
    ~(cState = "connected" /\ forged = 0 /\ cActedOnVn /\ cRetried /\ cSwitched)
=============================================================================
