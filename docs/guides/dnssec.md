# DNSSEC

Check DNS answers for forgery before the proxy connects. MicroProxy brings its own validating resolver, which works over
UDP, TCP and DNS over HTTPS.

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --dnssec
java -jar microproxy.jar --dnssec --dnssec-resolver https://cloudflare-dns.com/dns-query
```

**Java**

```java
MicroProxy.bootstrap().withUseDnsSec(true).start();

MicroProxy.bootstrap()
        .withServerResolver(DnssecHostResolver.builder()
                .resolver("https://cloudflare-dns.com/dns-query")
                .build())
        .start();
```

</div>

By default it asks the resolvers in `/etc/resolv.conf`, which must pass DNSSEC records on. Use DNS over HTTPS where port 53
is blocked or intercepted.

## What resolves and what fails

| The name | By default | With `Policy.REQUIRE_SECURE` |
|---|---|---|
| is in a signed zone, with valid signatures | resolves | resolves |
| is in a zone proven to be unsigned | resolves | fails |
| has a bad or missing signature, or no proof | fails | fails |
| cannot be looked up, as DNS does not answer | fails | fails |

- **It never falls back to unvalidated DNS.** Removing the signatures does not make a signed zone pass as unsigned.
- **IPv4 and IPv6 addresses are both looked up**, so that the proxy can
  [try them all](upstream-resilience.md#names-with-several-addresses). If the IPv6 answer is bogus or missing, the IPv4
  addresses are used. With `--no-happy-eyeballs`, IPv6 is asked for only when there is no IPv4 address.
- **An unsigned zone is as open to forgery as before.** `builder().policy(Policy.REQUIRE_SECURE)` refuses those names, and
  many sites are not signed.
- **It does not say who may be reached.** The owner of a signed zone can point a name at an internal address. The
  [destination policy](../security.md#which-servers-clients-can-reach-ssrf) guards against that.

<details markdown>
<summary>How an answer is checked</summary>

- The recursive resolver is asked with the DO and CD bits set. Each answer is then validated here, from the IANA root keys
  (KSK-2017 and KSK-2024) down through DS records.
- Algorithms: RSA/SHA-1, RSA/SHA-256, RSA/SHA-512, ECDSA P-256 and P-384, Ed25519, Ed448.
- An unsigned zone needs a validated NSEC or NSEC3 proof, opt-out included. A signed wildcard needs its denial proof.
- Everything else is *bogus* and fails with `DnssecValidationException`.
- LittleProxy's dnssec4j checked signatures where there were any, never tied them to the root key, and fell back to plain
  DNS on network errors.

</details>

## Resource limits

A hostile zone cannot make the proxy validate without end. A lookup that goes over a limit fails, and does not pass as
unsigned. The limits count operations, not time, so a slow cryptographic provider may take longer.

```java
DnssecHostResolver resolver = DnssecHostResolver.builder()
        .maxValidationWork(8192)
        .cacheCapacity(1024)   // for each cache; zero keeps nothing
        .build();
```

<details markdown>
<summary>What the limits count</summary>

- One lookup has 8192 units of work, shared by aliases, the chain of keys and the change from IPv4 to IPv6. A signature
  costs 128, a DS digest 8, an NSEC3 SHA-1 round 1.
- An NSEC3 record with more than 150 extra iterations is refused.
- There are four caches, for answers, zone keys, unsigned delegations and names that are no delegation. Each holds 1024
  entries at most, for their TTL, answers for up to an hour. What was dropped is validated again.
- Expired entries leave when the cache is next used, so an idle cache may keep them.

</details>
