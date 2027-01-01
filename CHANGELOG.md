# Changelog

## [0.13.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.12.0...v0.13.0) (2027-01-01)


### ⚠ BREAKING CHANGES

* a user name that a filter sets with ClientDetails.setUserName holds for that request, not for the client's connection. A filter that named the user once for a connection must do so for each request. A CONNECT's name still holds for the requests in its session.
* a reverse proxy and a relay replace the client's X-Forwarded-*, Forwarded and X-Real-IP with their own X-Forwarded-For and X-Forwarded-Proto. Every server of a route, and a mirror, gets the client's address. Name load balancers in front with --trusted-proxies; X-Real-IP is removed from them, too. Servers that read X-Real-IP need a filter that sets it, or --forwarded-headers keep.
* a connection hook that throws ends the request. No other chained proxy, address or protocol is tried after it. A filter that threw to have the next chained proxy tried should leave the first one out in the chained proxy manager instead. A hook that only watches must not throw: its NullPointerException ends the request too, also where another way was tried before.
* logs and traces have ██ for the values in a URL's query, and no fragment or user information. Use --log-query-values, or showQueryValues(true) on a logger in Java, to have the values.
* a reverse proxy and a relay drop request headers whose names have an underscore. Use --headers-with-underscores allow for servers that need them.
* an HTTP/1 client that ends its output after its request counts as gone after a pause of a second or two in the response, unless half_closed_clients is set. ChainedProxy.connectionFailed is not called for an attempt that fails when the client is gone. The details of a malformed HTTP/1 body are downstream_local_disconnect, which were downstream_remote_disconnect.
* --stats-port and stats_port listen on 127.0.0.1. For Prometheus or probes from another machine, use --stats-address, such as --stats-address 0.0.0.0:9902.
* outlier detection no longer passes over a chained proxy that answers but does not get through to servers: with a 5xx, a SOCKS refusal, or silence. Have the ChainedProxyManager act on connectionFailed for that; a shorter idle timeout shortens the wait.
* with an idle timeout over 70 seconds, or none, a chained proxy that needs longer than 70 seconds to answer fails. Raise --connect-timeout (connect_timeout, withConnectTimeout) for it.
* a request no longer waits without limit for a busy HTTP/3 server. If the server has no TCP and gives a new connection no stream within --connect-timeout, the request fails.
* an ordinary proxy no longer sends on an Upgrade to anything but websocket. The server answers the request as a plain one. Use CONNECT, or a transparent proxy without filters, a login or TCP hooks, for other protocols.
* --stickycookie keeps the cookies of each user apart, and needs a login on a proxy that listens beyond loopback. Use --stickycookie-shared for one jar that all clients share.
* --mitm does not start with a CA key store that others can read, which earlier versions created: chmod 600 it. From Java, CertificateAuthority.load and loadOrCreate throw an IOException for it.
* --server, and an --address that is not loopback, need a login or --allow-open-proxy on a forward proxy.
* a client that half-closes its connection after its request gets no answer that takes longer than a second or two, unless half-closed clients are allowed.

### Features

* add --check-ready, a health check without curl ([#537](https://github.com/mahmoudimus/MicroProxy/issues/537)) ([97c190e](https://github.com/mahmoudimus/MicroProxy/commit/97c190ecd0c37df61f839358e2833e011e54b73c))
* add a container image of the proxy ([#494](https://github.com/mahmoudimus/MicroProxy/issues/494)) ([af39988](https://github.com/mahmoudimus/MicroProxy/commit/af39988be01d2fa15ecb951f18144681ab88eb6b))
* ask a gRPC external authorization service ([#310](https://github.com/mahmoudimus/MicroProxy/issues/310)) ([6dd223f](https://github.com/mahmoudimus/MicroProxy/commit/6dd223f2829dd43de732a2f49fe06ebfb77c50af))
* balance clusters by hash with ring hash and Maglev ([#359](https://github.com/mahmoudimus/MicroProxy/issues/359)) ([c43f1a8](https://github.com/mahmoudimus/MicroProxy/commit/c43f1a80c6306a58877292ae5fa1dfeba42f9412))
* bound QUIC handshakes, and time them as TLS over TCP ([#521](https://github.com/mahmoudimus/MicroProxy/issues/521)) ([869942d](https://github.com/mahmoudimus/MicroProxy/commit/869942dd4d91f6b6fab1844dde8ba5bde287c3c7))
* change settings while the proxy runs ([#566](https://github.com/mahmoudimus/MicroProxy/issues/566)) ([48c625a](https://github.com/mahmoudimus/MicroProxy/commit/48c625a80ed95d0962944453a49133dc3bb1f359))
* check a cluster's members with gRPC health checks ([#361](https://github.com/mahmoudimus/MicroProxy/issues/361)) ([34d4881](https://github.com/mahmoudimus/MicroProxy/commit/34d48814d4d74ccfd022b301c858fcd93e4b0403))
* check a cluster's members' health (active health checks) ([#354](https://github.com/mahmoudimus/MicroProxy/issues/354)) ([d7fa64a](https://github.com/mahmoudimus/MicroProxy/commit/d7fa64abf6547116fddd29f5b336a08d150e1219))
* check JSON Web Tokens by route in a reverse proxy ([#548](https://github.com/mahmoudimus/MicroProxy/issues/548)) ([69368d2](https://github.com/mahmoudimus/MicroProxy/commit/69368d2e6e0e4b00110db6028acf09948ef6188f))
* compress responses with zstd, from a new zstd-encoder module ([#344](https://github.com/mahmoudimus/MicroProxy/issues/344)) ([db191a2](https://github.com/mahmoudimus/MicroProxy/commit/db191a22f369d7519a2eb01a65c0f3c5e59ff607))
* count stats by reverse proxy cluster, and limit a cluster as a whole ([#341](https://github.com/mahmoudimus/MicroProxy/issues/341)) ([de0c027](https://github.com/mahmoudimus/MicroProxy/commit/de0c027ebdb8475d8067bba4714b37d6337d9824))
* decompress request bodies ([#311](https://github.com/mahmoudimus/MicroProxy/issues/311)) ([916c2aa](https://github.com/mahmoudimus/MicroProxy/commit/916c2aa416ee41fab0999afe99810e24b8e9d907))
* eject an upstream by its group's success rate or failure percentage ([#343](https://github.com/mahmoudimus/MicroProxy/issues/343)) ([11c6caf](https://github.com/mahmoudimus/MicroProxy/commit/11c6cafc972e0d814d139798817f74777490e3c9))
* end an HTTP/1.1 request when its client leaves ([#390](https://github.com/mahmoudimus/MicroProxy/issues/390)) ([5f4d6fe](https://github.com/mahmoudimus/MicroProxy/commit/5f4d6fe1656a524e8ba14f4c91ef866014704d34))
* fail a script's hook that reads what it does not have ([#505](https://github.com/mahmoudimus/MicroProxy/issues/505)) ([1fcdc53](https://github.com/mahmoudimus/MicroProxy/commit/1fcdc534c0a99b54fdf607bf26c74b841585102a))
* give each client a share of the connections to servers ([#552](https://github.com/mahmoudimus/MicroProxy/issues/552)) ([a92200f](https://github.com/mahmoudimus/MicroProxy/commit/a92200faec38c426cd43c312fb92a6f0ad663c94))
* give the extras filters per-route configs from a script's filter_config ([#360](https://github.com/mahmoudimus/MicroProxy/issues/360)) ([054809c](https://github.com/mahmoudimus/MicroProxy/commit/054809ccd0616ec57059331690f16af819eb8402))
* have a reverse proxy read names and paths one way ([#534](https://github.com/mahmoudimus/MicroProxy/issues/534)) ([c8b4d0b](https://github.com/mahmoudimus/MicroProxy/commit/c8b4d0b80697d29c31b3f7736d5037ae8192216e))
* keep a relay's sessions on one agent instance with hash policies ([#367](https://github.com/mahmoudimus/MicroProxy/issues/367)) ([7a93e81](https://github.com/mahmoudimus/MicroProxy/commit/7a93e815e4c28f87a39206c6b2480330c57433a2))
* let a filter or script pick a relay's backend with a flow route ([#340](https://github.com/mahmoudimus/MicroProxy/issues/340)) ([fdfb82b](https://github.com/mahmoudimus/MicroProxy/commit/fdfb82b40974c824eb317f77fe2abb2656b3f876))
* let google/inverting-proxy agents serve a relay's backends ([#397](https://github.com/mahmoudimus/MicroProxy/issues/397)) ([b545a7a](https://github.com/mahmoudimus/MicroProxy/commit/b545a7afea9460bdc6f0803c698759263e25a6ed))
* let nothing pass when a hook that judges it fails ([#499](https://github.com/mahmoudimus/MicroProxy/issues/499)) ([854840a](https://github.com/mahmoudimus/MicroProxy/commit/854840a1fc28885664981a5449dc1780dbcbd18a))
* let traces leave out query strings and the User-Agent ([#443](https://github.com/mahmoudimus/MicroProxy/issues/443)) ([105589d](https://github.com/mahmoudimus/MicroProxy/commit/105589d3cfd3431a65351dac9c62c80d18f7f27f))
* limit client connections and their memory by default ([#510](https://github.com/mahmoudimus/MicroProxy/issues/510)) ([1e072b6](https://github.com/mahmoudimus/MicroProxy/commit/1e072b6209ff0efcda14ef58fd7cf31875beabb2))
* one budget for all bodies held whole ([#544](https://github.com/mahmoudimus/MicroProxy/issues/544)) ([ae414f9](https://github.com/mahmoudimus/MicroProxy/commit/ae414f9d8ce34e6dce729601f9a583fb926c1d70))
* open reverse tunnels over HTTP/2 with extended CONNECT ([#370](https://github.com/mahmoudimus/MicroProxy/issues/370)) ([5d3f92a](https://github.com/mahmoudimus/MicroProxy/commit/5d3f92a54bc975299e30035369aab6b7c3efe75f))
* read key store passwords from files ([#463](https://github.com/mahmoudimus/MicroProxy/issues/463)) ([e154f79](https://github.com/mahmoudimus/MicroProxy/commit/e154f79d33752bd45e55a8a158ff07f8d9385231))
* reduce_timeouts shortens idle HTTP/3 connections too ([#314](https://github.com/mahmoudimus/MicroProxy/issues/314)) ([1583cb9](https://github.com/mahmoudimus/MicroProxy/commit/1583cb9c8d1d65c622b7bf15e7b926e0e11a8989))
* refuse to start an open proxy by accident ([#488](https://github.com/mahmoudimus/MicroProxy/issues/488)) ([843c617](https://github.com/mahmoudimus/MicroProxy/commit/843c617f97b2ad1f504952026fed14e98f7220c3))
* rewrite, redirect and answer requests by route ([#495](https://github.com/mahmoudimus/MicroProxy/issues/495)) ([510a4b1](https://github.com/mahmoudimus/MicroProxy/commit/510a4b1d12a69f861085ef1845f5e4ef795e97c6))
* route retries and duration limits, cluster connect timeouts ([#342](https://github.com/mahmoudimus/MicroProxy/issues/342)) ([1ced4a0](https://github.com/mahmoudimus/MicroProxy/commit/1ced4a0627bc739a919e676701afb9a4ac06d912))
* say what is open to others, and open less by default ([#525](https://github.com/mahmoudimus/MicroProxy/issues/525)) ([6ef1371](https://github.com/mahmoudimus/MicroProxy/commit/6ef13711bd0fe48d94e4fa896fb9ab1847479d9b))
* serve listener certificates from files that may change ([#497](https://github.com/mahmoudimus/MicroProxy/issues/497)) ([57e08c2](https://github.com/mahmoudimus/MicroProxy/commit/57e08c2c8caac0a48bd1993101689d476e482123))
* set reverse proxy routes and clusters by flag and property ([#309](https://github.com/mahmoudimus/MicroProxy/issues/309)) ([6a594b6](https://github.com/mahmoudimus/MicroProxy/commit/6a594b68ff4e29010aad740583c07f2e65d91f6d))
* show no values of URLs' queries in logs and traces ([#539](https://github.com/mahmoudimus/MicroProxy/issues/539)) ([cf9d6e6](https://github.com/mahmoudimus/MicroProxy/commit/cf9d6e6710d63cc2b3b9955989991209985878ee))
* take a cluster's members from DNS (strict_dns) ([#345](https://github.com/mahmoudimus/MicroProxy/issues/345)) ([d57506d](https://github.com/mahmoudimus/MicroProxy/commit/d57506d9e6584a52fc2076fd160a435c481fb726))
* tell scripts and logs the server that a request reached ([#540](https://github.com/mahmoudimus/MicroProxy/issues/540)) ([68d6bcc](https://github.com/mahmoudimus/MicroProxy/commit/68d6bcce6dded373971baab046c162a20a8fb886))
* tell servers who the client is, and not what it says of itself ([#551](https://github.com/mahmoudimus/MicroProxy/issues/551)) ([767bc30](https://github.com/mahmoudimus/MicroProxy/commit/767bc3050c127b96d70729e84b245da296e92623))
* try every address of a name until one connects ([#531](https://github.com/mahmoudimus/MicroProxy/issues/531)) ([c37f6f2](https://github.com/mahmoudimus/MicroProxy/commit/c37f6f2f29e5800cf8fcdeefb29a4370768fd232))
* warn when PROXY protocol headers count from every peer ([#434](https://github.com/mahmoudimus/MicroProxy/issues/434)) ([bebb744](https://github.com/mahmoudimus/MicroProxy/commit/bebb7448fc8b344afbd47357482fe509a11acbbf))
* warn where a memory limit counts sockets without a bound ([#563](https://github.com/mahmoudimus/MicroProxy/issues/563)) ([20ed9dd](https://github.com/mahmoudimus/MicroProxy/commit/20ed9ddbfdaec796da09853db508cfd99233ef0c))


### Bug Fixes

* a stream over its maximum duration always gets its 408 ([#313](https://github.com/mahmoudimus/MicroProxy/issues/313)) ([b6d5fd8](https://github.com/mahmoudimus/MicroProxy/commit/b6d5fd8a25eff02da5e04428c283c23f97fce57f))
* allow each request a few PRIORITY, RST_STREAM and unknown frames ([#413](https://github.com/mahmoudimus/MicroProxy/issues/413)) ([2545268](https://github.com/mahmoudimus/MicroProxy/commit/2545268efcc309883013f87a9e8ca0b822b09287))
* allow the jar's native calls in its manifest ([#550](https://github.com/mahmoudimus/MicroProxy/issues/550)) ([4432fa5](https://github.com/mahmoudimus/MicroProxy/commit/4432fa5b235427437e829cf07f14f46c8d21eca6))
* allow the WINDOW_UPDATEs and PINGs that answer the proxy's DATA ([#386](https://github.com/mahmoudimus/MicroProxy/issues/386)) ([e394a42](https://github.com/mahmoudimus/MicroProxy/commit/e394a42db30a3d4aadad6acb1abfdee010aa7bbd))
* always give up on a chained proxy that opens no tunnel ([#519](https://github.com/mahmoudimus/MicroProxy/issues/519)) ([e38ffe0](https://github.com/mahmoudimus/MicroProxy/commit/e38ffe010e03db3b716846116414c80030de9d07))
* apply Connection tokens before anything is added to a message ([#485](https://github.com/mahmoudimus/MicroProxy/issues/485)) ([e9fdfd5](https://github.com/mahmoudimus/MicroProxy/commit/e9fdfd55f3eee82cf667f61312796378639f2b43))
* ask the chained proxy manager on every request ([#337](https://github.com/mahmoudimus/MicroProxy/issues/337)) ([bc04094](https://github.com/mahmoudimus/MicroProxy/commit/bc0409432495b045c89ee1543bf180a992034357))
* attribute HTTP/2 and HTTP/3 client bytes to each stream's user ([#339](https://github.com/mahmoudimus/MicroProxy/issues/339)) ([649acb3](https://github.com/mahmoudimus/MicroProxy/commit/649acb3c6bec4ad89b0426dd10f6cd05ef8234fc)), closes [#325](https://github.com/mahmoudimus/MicroProxy/issues/325)
* believe a client's HTTP/3 once, and set Secure behind a hop ([#560](https://github.com/mahmoudimus/MicroProxy/issues/560)) ([d708232](https://github.com/mahmoudimus/MicroProxy/commit/d7082322779c8110cfc32fa04f111b7626a6ce30))
* bound health check name lookups by the check's timeout ([#393](https://github.com/mahmoudimus/MicroProxy/issues/393)) ([be127ab](https://github.com/mahmoudimus/MicroProxy/commit/be127ab5d1995dabb2a898891e8638df971a7946)), closes [#366](https://github.com/mahmoudimus/MicroProxy/issues/366)
* bound the time stats requests take and keep health checks apart ([#442](https://github.com/mahmoudimus/MicroProxy/issues/442)) ([ccc6e7c](https://github.com/mahmoudimus/MicroProxy/commit/ccc6e7ca24a74691ab6cdf5e8e5bbbd23d40a2c3))
* charge a request for no body once its end shows there is none ([#570](https://github.com/mahmoudimus/MicroProxy/issues/570)) ([0eb3186](https://github.com/mahmoudimus/MicroProxy/commit/0eb3186fdfeb5b1f65f28fd9c3609c04319e71a8))
* check servers behind an HTTP/2 chained proxy as requests go ([#542](https://github.com/mahmoudimus/MicroProxy/issues/542)) ([5f5cd11](https://github.com/mahmoudimus/MicroProxy/commit/5f5cd11a961b205044645bd23b9afd158a431704))
* close a WARC recording's files when its exchange is cut ([#561](https://github.com/mahmoudimus/MicroProxy/issues/561)) ([65b710c](https://github.com/mahmoudimus/MicroProxy/commit/65b710c3be1752d1c87417e4f74197e0f5619817))
* close everything when a stop() is interrupted or joined ([#453](https://github.com/mahmoudimus/MicroProxy/issues/453)) ([4b691b9](https://github.com/mahmoudimus/MicroProxy/commit/4b691b9b99d7b3667c6af06d0b3fbfa361da5aed))
* count a client's cancel as no result in outlier detection ([#429](https://github.com/mahmoudimus/MicroProxy/issues/429)) ([a80ebab](https://github.com/mahmoudimus/MicroProxy/commit/a80ebaba795dd49a99172790791affe2cf4f93a2))
* count a drain timeout's cut against the proxy, not the server ([#330](https://github.com/mahmoudimus/MicroProxy/issues/330)) ([bd374fd](https://github.com/mahmoudimus/MicroProxy/commit/bd374fd805e5c47062aeef6c96ad2b13c298dad9))
* count a stream its client reset as no server failure ([#476](https://github.com/mahmoudimus/MicroProxy/issues/476)) ([d5c06b1](https://github.com/mahmoudimus/MicroProxy/commit/d5c06b194197b03d9b0b15da3b93fe88f2b7d36a))
* count and match a host however its name is written ([#461](https://github.com/mahmoudimus/MicroProxy/issues/461)) ([7d883dc](https://github.com/mahmoudimus/MicroProxy/commit/7d883dce6c117cf63077b58c22bda346e7563987))
* cut a connection at its deadline though its thread cannot run ([#329](https://github.com/mahmoudimus/MicroProxy/issues/329)) ([ba25733](https://github.com/mahmoudimus/MicroProxy/commit/ba257338be199b6dd31c8322816850b9ebc49a6a))
* cut a stream at its handshake deadline without the writer ([#335](https://github.com/mahmoudimus/MicroProxy/issues/335)) ([fc00c2b](https://github.com/mahmoudimus/MicroProxy/commit/fc00c2b4571ec180a817db3854875db10325fb0d))
* cut off clients that stall the stats or the admin listener ([#444](https://github.com/mahmoudimus/MicroProxy/issues/444)) ([f0a88f5](https://github.com/mahmoudimus/MicroProxy/commit/f0a88f5ab14769f529131fc51be8ac2ee167fead))
* do not hold a server to a request its client left unfinished ([#514](https://github.com/mahmoudimus/MicroProxy/issues/514)) ([a2b3acf](https://github.com/mahmoudimus/MicroProxy/commit/a2b3acfcf680639a2d334fd755198e2c8b959e09))
* end a CONNECT at max_stream_duration until it is answered ([#479](https://github.com/mahmoudimus/MicroProxy/issues/479)) ([71a48bd](https://github.com/mahmoudimus/MicroProxy/commit/71a48bd28193b1df7f30a521b5e0aefae0500552))
* end a CONNECT whose chained proxy answers 1xx without end ([#406](https://github.com/mahmoudimus/MicroProxy/issues/406)) ([d5d5fd0](https://github.com/mahmoudimus/MicroProxy/commit/d5d5fd0098c168eb71ce486dce92357b2dda2fa2)), closes [#402](https://github.com/mahmoudimus/MicroProxy/issues/402)
* end a QUIC handshake whose time is up before that is noted ([#572](https://github.com/mahmoudimus/MicroProxy/issues/572)) ([8a52ece](https://github.com/mahmoudimus/MicroProxy/commit/8a52ecea455ea0bc4bfbdba74e001ff495162196))
* end a request at its max_stream_duration while it is being sent ([#473](https://github.com/mahmoudimus/MicroProxy/issues/473)) ([8ba0eee](https://github.com/mahmoudimus/MicroProxy/commit/8ba0eee1fd8c7d12d839b3ac701c59f260ab12d1))
* end a request at max_stream_duration while it is connecting ([#454](https://github.com/mahmoudimus/MicroProxy/issues/454)) ([267e3fa](https://github.com/mahmoudimus/MicroProxy/commit/267e3faba70841727af2ee1f0fbebb7ee5c92ef8))
* end an HTTP/3 request its client only stops ([#475](https://github.com/mahmoudimus/MicroProxy/issues/475)) ([ff245c0](https://github.com/mahmoudimus/MicroProxy/commit/ff245c00aa62e37e3c9047a876a653a93bc61692))
* end an unread client's request when the proxy ends its stream ([#414](https://github.com/mahmoudimus/MicroProxy/issues/414)) ([b2b0623](https://github.com/mahmoudimus/MicroProxy/commit/b2b0623e210feb540a017fde82d7fabb1cc92deb))
* end responses that an HTTP/3 or HTTP/1 client does not take ([#556](https://github.com/mahmoudimus/MicroProxy/issues/556)) ([57c8d74](https://github.com/mahmoudimus/MicroProxy/commit/57c8d745831b33559eae97d26c84118666b3e6e7))
* end the exchange of a client that left, and say who ended it ([#517](https://github.com/mahmoudimus/MicroProxy/issues/517)) ([b1da809](https://github.com/mahmoudimus/MicroProxy/commit/b1da809b8853eab630fb848cd6bac11feeccbba1))
* fail over from an HTTP/2 chained proxy that leaves streams unsent ([#332](https://github.com/mahmoudimus/MicroProxy/issues/332)) ([23875fa](https://github.com/mahmoudimus/MicroProxy/commit/23875fadee5c8d153136322df9fed730a0c69111))
* give a cached page only to those it is for ([#493](https://github.com/mahmoudimus/MicroProxy/issues/493)) ([b28d8f7](https://github.com/mahmoudimus/MicroProxy/commit/b28d8f76283bbe2ec1e78b9f8cafdd6dea357840))
* give back every upstream connection a failed exchange held ([#336](https://github.com/mahmoudimus/MicroProxy/issues/336)) ([ffa7f55](https://github.com/mahmoudimus/MicroProxy/commit/ffa7f55bfb1ddb62b155c8fe53c243d9767d604e))
* give filters and logs the Host of an absolute-form request's URI ([#437](https://github.com/mahmoudimus/MicroProxy/issues/437)) ([b71333a](https://github.com/mahmoudimus/MicroProxy/commit/b71333a4700b3027b396d971addb5fcf1ba6ecca))
* give no agent a tunnel on a stream that a drain timeout ends ([#535](https://github.com/mahmoudimus/MicroProxy/issues/535)) ([d6d202d](https://github.com/mahmoudimus/MicroProxy/commit/d6d202d9f8649cb4931e8b879ee257966b9cddb9))
* give scripts host names in one spelling, to compare ([#458](https://github.com/mahmoudimus/MicroProxy/issues/458)) ([76df09d](https://github.com/mahmoudimus/MicroProxy/commit/76df09d5ce26dd451eabfdd10d43aec897c23391))
* give up a server that sends interim responses without end ([#546](https://github.com/mahmoudimus/MicroProxy/issues/546)) ([fa0adde](https://github.com/mahmoudimus/MicroProxy/commit/fa0addee65e149df09c0ff948e183edd7aaff537))
* give up on servers that let a request have no stream ([#516](https://github.com/mahmoudimus/MicroProxy/issues/516)) ([7939cc4](https://github.com/mahmoudimus/MicroProxy/commit/7939cc4ccf1b75dfb7210641e94dae97b809fbf0))
* go by the server that a request reaches, not the one it names ([#513](https://github.com/mahmoudimus/MicroProxy/issues/513)) ([885e5c5](https://github.com/mahmoudimus/MicroProxy/commit/885e5c506b343cc4a798d7a028a7b353c11e2e71))
* go on with health checks after a resolver's CancellationException ([#404](https://github.com/mahmoudimus/MicroProxy/issues/404)) ([91a831d](https://github.com/mahmoudimus/MicroProxy/commit/91a831d39927a40a43379f80052226f3c14addc6))
* have stop() wait for HTTP/2 server connections to close ([#447](https://github.com/mahmoudimus/MicroProxy/issues/447)) ([aee0697](https://github.com/mahmoudimus/MicroProxy/commit/aee0697c9d75b33011041ea47ef31f2ae0e9dc06))
* hold a client's read deadlines inside a TLS record too ([#391](https://github.com/mahmoudimus/MicroProxy/issues/391)) ([4f6adf1](https://github.com/mahmoudimus/MicroProxy/commit/4f6adf13f24b28e54f3746248a32fcd30da70741)), closes [#398](https://github.com/mahmoudimus/MicroProxy/issues/398) [#365](https://github.com/mahmoudimus/MicroProxy/issues/365)
* hold deadlines for servers' answers that come in pieces ([#401](https://github.com/mahmoudimus/MicroProxy/issues/401)) ([ec062bd](https://github.com/mahmoudimus/MicroProxy/commit/ec062bdb677bb423cd3c3c64bb59b98b096c2f0f)), closes [#399](https://github.com/mahmoudimus/MicroProxy/issues/399)
* hold no buffer for a body while none of it comes ([#549](https://github.com/mahmoudimus/MicroProxy/issues/549)) ([82936ad](https://github.com/mahmoudimus/MicroProxy/commit/82936ad3eab06352e24366ca2ec6e617aac0073f))
* hold no monitor while a request waits for the clients' limits ([#562](https://github.com/mahmoudimus/MicroProxy/issues/562)) ([5a851db](https://github.com/mahmoudimus/MicroProxy/commit/5a851dbe7958cc037d0730c32bdfa9e6d2aa921d))
* hold nothing against a chained proxy that a server caused ([#522](https://github.com/mahmoudimus/MicroProxy/issues/522)) ([6944c8a](https://github.com/mahmoudimus/MicroProxy/commit/6944c8afa90267877110c2e83589ff38ee0f2d4c))
* hold the HTTP cache to its size limit for the variants of a URL ([#507](https://github.com/mahmoudimus/MicroProxy/issues/507)) ([e30acfc](https://github.com/mahmoudimus/MicroProxy/commit/e30acfca7165a493f697a085ebaa366b6d307990))
* ignore late frames of every HTTP/2 stream the proxy closed ([#387](https://github.com/mahmoudimus/MicroProxy/issues/387)) ([a42b90e](https://github.com/mahmoudimus/MicroProxy/commit/a42b90e8f16159e1917875155922cdb71242c587))
* judge and count pooled upstreams by what was recorded ([#350](https://github.com/mahmoudimus/MicroProxy/issues/350)) ([9a37bc4](https://github.com/mahmoudimus/MicroProxy/commit/9a37bc4b230ad26907613a50c8e7092dbba18b4d))
* keep a cached response's weak ETag through a 304 ([#392](https://github.com/mahmoudimus/MicroProxy/issues/392)) ([3cd2084](https://github.com/mahmoudimus/MicroProxy/commit/3cd20846a52825c08d68c61cd01ca233b4f32143)), closes [#362](https://github.com/mahmoudimus/MicroProxy/issues/362)
* keep a malformed request's host and path out of the log ([#478](https://github.com/mahmoudimus/MicroProxy/issues/478)) ([3362f08](https://github.com/mahmoudimus/MicroProxy/commit/3362f0852127dfc32212e57853557473090591f7))
* keep accepting after accept fails, and say so in /ready ([#491](https://github.com/mahmoudimus/MicroProxy/issues/491)) ([8927f83](https://github.com/mahmoudimus/MicroProxy/commit/8927f83641c56cd40f75910db90828a1efc512f8))
* keep an agent's tunnel open when its users cancel requests ([#382](https://github.com/mahmoudimus/MicroProxy/issues/382)) ([780f5f0](https://github.com/mahmoudimus/MicroProxy/commit/780f5f08d2a87b138c4a9af622223d2dd4bc6ad2))
* keep checks, lookups and timers in step with a reload ([#573](https://github.com/mahmoudimus/MicroProxy/issues/573)) ([1d7e949](https://github.com/mahmoudimus/MicroProxy/commit/1d7e949d1a6bc8109fbba86651de2e57937aa6d3))
* keep connections of address-bound credentials to themselves ([#481](https://github.com/mahmoudimus/MicroProxy/issues/481)) ([2120279](https://github.com/mahmoudimus/MicroProxy/commit/2120279231d5b386f80856c2e18184f5fa50f737))
* keep credentials in URLs out of the proxy's own log lines ([#438](https://github.com/mahmoudimus/MicroProxy/issues/438)) ([552f4ff](https://github.com/mahmoudimus/MicroProxy/commit/552f4ffb40aa9446447eefe46a475525c98e83e8))
* keep failures and interrupts when closing and stopping go wrong ([#355](https://github.com/mahmoudimus/MicroProxy/issues/355)) ([474e17d](https://github.com/mahmoudimus/MicroProxy/commit/474e17d0485869290ea27f68fbff73fefd2ca893))
* keep no more for a silent QUIC peer than it is charged ([#533](https://github.com/mahmoudimus/MicroProxy/issues/533)) ([aca37c2](https://github.com/mahmoudimus/MicroProxy/commit/aca37c2ac38e22856dfbf85d9acb757709ef358a))
* keep one feature from undoing what another promises ([#555](https://github.com/mahmoudimus/MicroProxy/issues/555)) ([7517870](https://github.com/mahmoudimus/MicroProxy/commit/751787030fbcdf64bb5a07906dbb68e2d8137e66))
* keep only what a server says for all in the HTTP cache ([#504](https://github.com/mahmoudimus/MicroProxy/issues/504)) ([c7d04a6](https://github.com/mahmoudimus/MicroProxy/commit/c7d04a67ae723b6d734cac2b081f33aff819dcc5))
* keep pages apart by the headers that filters set ([#547](https://github.com/mahmoudimus/MicroProxy/issues/547)) ([0b16a78](https://github.com/mahmoudimus/MicroProxy/commit/0b16a786e8d9458b88f27264bff60e36103e73f7))
* keep passwords and tokens out of errors about the configuration ([#470](https://github.com/mahmoudimus/MicroProxy/issues/470)) ([c7752c5](https://github.com/mahmoudimus/MicroProxy/commit/c7752c56586f3b6337722833fa81dc2c184bd68f))
* keep queries and credentials out of more of the proxy's log lines ([#467](https://github.com/mahmoudimus/MicroProxy/issues/467)) ([9cef2ba](https://github.com/mahmoudimus/MicroProxy/commit/9cef2ba4b0a19ef4a2526864d1552a87913faee4))
* keep sticky cookies per user, not in one jar for all clients ([#498](https://github.com/mahmoudimus/MicroProxy/issues/498)) ([b25f5b2](https://github.com/mahmoudimus/MicroProxy/commit/b25f5b25de75ef38dad0ad9b0e209fa39bdf50a5))
* keep the interception CA's key to the user who runs the proxy ([#489](https://github.com/mahmoudimus/MicroProxy/issues/489)) ([5a60a9e](https://github.com/mahmoudimus/MicroProxy/commit/5a60a9ea296e367238b615765f475d48c351bd16))
* keep unanswered name lookups from stopping the proxy ([#496](https://github.com/mahmoudimus/MicroProxy/issues/496)) ([922496d](https://github.com/mahmoudimus/MicroProxy/commit/922496db311fe2ba0b6b38b0319aee15ca6e30cb))
* leave more room beside the heap where memory is limited ([#569](https://github.com/mahmoudimus/MicroProxy/issues/569)) ([1a75477](https://github.com/mahmoudimus/MicroProxy/commit/1a75477d93a89750bc6b7229cb0cf5c2683c996c))
* let a browser profile's TLS wait for the server without a carrier ([#380](https://github.com/mahmoudimus/MicroProxy/issues/380)) ([d9c2194](https://github.com/mahmoudimus/MicroProxy/commit/d9c2194a015236ad5e20441a58d6b022fbf6a330))
* let a proxy be cloned while a reload logs what it takes away ([#571](https://github.com/mahmoudimus/MicroProxy/issues/571)) ([eabc519](https://github.com/mahmoudimus/MicroProxy/commit/eabc51987a3eec63984a0c4463ac342c9476b6fe))
* let no name of a client's choice end the inspection ([#515](https://github.com/mahmoudimus/MicroProxy/issues/515)) ([7a90489](https://github.com/mahmoudimus/MicroProxy/commit/7a90489bbc2954278e521ba7e7302127b8a20a1b))
* let no security warning get in the way of a start ([#529](https://github.com/mahmoudimus/MicroProxy/issues/529)) ([0d93a24](https://github.com/mahmoudimus/MicroProxy/commit/0d93a24be1724dd726402fbcbe1fae6aef8a5967))
* let SslContexts.systemDefaultPlus() work without certificates ([#418](https://github.com/mahmoudimus/MicroProxy/issues/418)) ([4c61d00](https://github.com/mahmoudimus/MicroProxy/commit/4c61d0005a86840c65c68fd76472936f5eeec2ef))
* let the largest header limits refuse nothing ([#503](https://github.com/mahmoudimus/MicroProxy/issues/503)) ([e94327c](https://github.com/mahmoudimus/MicroProxy/commit/e94327cae8dac7eb4faa8ffe8fa88194dbffc2a8))
* look at a kept connection however late the thread gets to it ([#568](https://github.com/mahmoudimus/MicroProxy/issues/568)) ([49d1bc6](https://github.com/mahmoudimus/MicroProxy/commit/49d1bc660168a499cf14966950406ef3c9c512d1))
* look up the authorization service's name within the timeout ([#523](https://github.com/mahmoudimus/MicroProxy/issues/523)) ([7418f96](https://github.com/mahmoudimus/MicroProxy/commit/7418f96e1c31c80cc56fc2120d5a63c06bb27137))
* match ignore and allow hosts without a name's final dot ([#440](https://github.com/mahmoudimus/MicroProxy/issues/440)) ([8bec079](https://github.com/mahmoudimus/MicroProxy/commit/8bec0793c68125cf4f1ceb1b1befab7bda62ad63))
* move off an HTTP/3 connection with many cancels ([#477](https://github.com/mahmoudimus/MicroProxy/issues/477)) ([629a502](https://github.com/mahmoudimus/MicroProxy/commit/629a5024625a4f0c9498b6a3fdd48c427078974b))
* name the target when a client rejects the certificate ([#455](https://github.com/mahmoudimus/MicroProxy/issues/455)) ([d50195f](https://github.com/mahmoudimus/MicroProxy/commit/d50195f99a4e05a0719b53a279825060af84a8b7))
* never have an HTTP/2 connection's reader wait to write ([#389](https://github.com/mahmoudimus/MicroProxy/issues/389)) ([319ff72](https://github.com/mahmoudimus/MicroProxy/commit/319ff72af72eb13c342449a391320c9d64463a8e))
* never put back older settings over a newer reload ([ff5918a](https://github.com/mahmoudimus/MicroProxy/commit/ff5918ad00f396601b7d8801fe26c41f029d8262))
* pause an agent's tunnels together and keep to a lowered window ([#405](https://github.com/mahmoudimus/MicroProxy/issues/405)) ([889af76](https://github.com/mahmoudimus/MicroProxy/commit/889af76b95df8430567cd889bfa8c5af41eacecf))
* **quic:** keep receiving after an error in taking a datagram ([#492](https://github.com/mahmoudimus/MicroProxy/issues/492)) ([fa1b6f4](https://github.com/mahmoudimus/MicroProxy/commit/fa1b6f448df0403d21ad88f8ee689e3c0a6f97d2))
* reach a server that connects slower than every request's limit ([#480](https://github.com/mahmoudimus/MicroProxy/issues/480)) ([f87432f](https://github.com/mahmoudimus/MicroProxy/commit/f87432fadb1578a97644c567ed0c7c509d2c8b25))
* read what a trusted hop appends to Forwarded, whatever comes before ([#543](https://github.com/mahmoudimus/MicroProxy/issues/543)) ([4343608](https://github.com/mahmoudimus/MicroProxy/commit/43436083280bb6d456ae2790a83647f8aa45244e))
* record a request refused before authentication as no one's ([#333](https://github.com/mahmoudimus/MicroProxy/issues/333)) ([e52ce9f](https://github.com/mahmoudimus/MicroProxy/commit/e52ce9fbf83accac038efaa6fb5a9e539b75654a))
* refuse a CONNECT without a valid port ([#439](https://github.com/mahmoudimus/MicroProxy/issues/439)) ([b152bf4](https://github.com/mahmoudimus/MicroProxy/commit/b152bf4d7b1787981448ff63e6101138666217ce))
* refuse a host whose text is not the name connected to ([#460](https://github.com/mahmoudimus/MicroProxy/issues/460)) ([8fdeb92](https://github.com/mahmoudimus/MicroProxy/commit/8fdeb92e06d105dd3b4937220acba5192c1da950))
* refuse a protocol switch that the request did not ask for ([#508](https://github.com/mahmoudimus/MicroProxy/issues/508)) ([4496942](https://github.com/mahmoudimus/MicroProxy/commit/44969424a41124bdc4b73e7335cdd4de14c27419))
* refuse a request whose URL or Host has an invalid port with 400 ([#464](https://github.com/mahmoudimus/MicroProxy/issues/464)) ([20d9982](https://github.com/mahmoudimus/MicroProxy/commit/20d9982bccf9bc68adbbc531eacaee79fe9c33f5))
* refuse a response too large for the script that asked for it ([#459](https://github.com/mahmoudimus/MicroProxy/issues/459)) ([6010c26](https://github.com/mahmoudimus/MicroProxy/commit/6010c262f03cf7374ab093e2fe0a29cbbbdacf4d))
* refuse a reverse proxy's server that is no host and port ([#471](https://github.com/mahmoudimus/MicroProxy/issues/471)) ([853fe95](https://github.com/mahmoudimus/MicroProxy/commit/853fe95adb8bbcfedbe66ae50be456af5b1bebd9))
* refuse a second --config file ([#487](https://github.com/mahmoudimus/MicroProxy/issues/487)) ([e4c88bf](https://github.com/mahmoudimus/MicroProxy/commit/e4c88bf8286c5bc455b581120edfe8aed9b56df2))
* refuse an HTTP/1 request with more than one Host with 400 ([#322](https://github.com/mahmoudimus/MicroProxy/issues/322)) ([62a5531](https://github.com/mahmoudimus/MicroProxy/commit/62a5531ebd9944c9fda12a2e0fac551ce46eccdd))
* refuse QUIC next to a required PROXY header ([#490](https://github.com/mahmoudimus/MicroProxy/issues/490)) ([c7060d5](https://github.com/mahmoudimus/MicroProxy/commit/c7060d519dd74ffa327396bf2e0d3a1eaba676b4))
* report a stream's sent bytes before the answer to them ([#394](https://github.com/mahmoudimus/MicroProxy/issues/394)) ([75409ec](https://github.com/mahmoudimus/MicroProxy/commit/75409ecb43fd7a629c5d78c1d4ae580cfdc70564)), closes [#364](https://github.com/mahmoudimus/MicroProxy/issues/364)
* report stream bytes in order, on time, and to their owner ([#351](https://github.com/mahmoudimus/MicroProxy/issues/351)) ([60da86f](https://github.com/mahmoudimus/MicroProxy/commit/60da86fe73253ef7bc55199a8b76a84d29e0032d))
* report tracker bytes with the right user on relays and multiplexed connections ([#347](https://github.com/mahmoudimus/MicroProxy/issues/347)) ([01af719](https://github.com/mahmoudimus/MicroProxy/commit/01af7195f86c5e159e9a0b459153050349224d8e))
* require client certificates over HTTP/3 as over TCP ([#483](https://github.com/mahmoudimus/MicroProxy/issues/483)) ([8b26e71](https://github.com/mahmoudimus/MicroProxy/commit/8b26e71cde4292c44e0350f21b07bb869c486f11))
* resend only what is safe when a kept connection closes ([#436](https://github.com/mahmoudimus/MicroProxy/issues/436)) ([8f5d19f](https://github.com/mahmoudimus/MicroProxy/commit/8f5d19fa190228e90ab2eee9419858f2acf2505b))
* reuse connections and sessions to servers only where they belong ([#518](https://github.com/mahmoudimus/MicroProxy/issues/518)) ([f53cb44](https://github.com/mahmoudimus/MicroProxy/commit/f53cb44e78e7a4d06af1e64f59e5bb5c1729f613))
* route chained-proxy requests by their real target and authority ([#328](https://github.com/mahmoudimus/MicroProxy/issues/328)) ([5d1b19d](https://github.com/mahmoudimus/MicroProxy/commit/5d1b19d34585f5ec053869a19035ea79a2569e5e))
* run no chained proxy getter while a connection or stream is held ([#338](https://github.com/mahmoudimus/MicroProxy/issues/338)) ([4ce2a5d](https://github.com/mahmoudimus/MicroProxy/commit/4ce2a5db46063d67097b948e458ea7402658de75)), closes [#334](https://github.com/mahmoudimus/MicroProxy/issues/334)
* send the DATA that uses up an HTTP/2 window at once ([#384](https://github.com/mahmoudimus/MicroProxy/issues/384)) ([f3408d0](https://github.com/mahmoudimus/MicroProxy/commit/f3408d0b9d96fd6e8a64a9be5d5f54be4a4db24d))
* serve the request a slow upstream connection was made for ([#506](https://github.com/mahmoudimus/MicroProxy/issues/506)) ([2a84b02](https://github.com/mahmoudimus/MicroProxy/commit/2a84b0266c263818ea3aaf264160069b69a5cab1))
* share no HTTP/2 connection where TLS may go by the name ([#511](https://github.com/mahmoudimus/MicroProxy/issues/511)) ([4cdb287](https://github.com/mahmoudimus/MicroProxy/commit/4cdb2870dac5698c52218df2e0b90713d3af2ef2))
* show later filters the Host of the server a filter chose ([#468](https://github.com/mahmoudimus/MicroProxy/issues/468)) ([b4a90ac](https://github.com/mahmoudimus/MicroProxy/commit/b4a90ac0bee02ed7d59554785f8f3932110c7505))
* small zstd and relay follow-ups ([#349](https://github.com/mahmoudimus/MicroProxy/issues/349)) ([ba51c5b](https://github.com/mahmoudimus/MicroProxy/commit/ba51c5b9813aa4cfc84c53486d500f0ae2052c73))
* spread requests off an HTTP/2 connection with many resets ([#431](https://github.com/mahmoudimus/MicroProxy/issues/431)) ([8b004cb](https://github.com/mahmoudimus/MicroProxy/commit/8b004cb89aca6ae6f680f63eb5ad7896bcacaa73))
* time out a server that stops reading a filtered request body ([#400](https://github.com/mahmoudimus/MicroProxy/issues/400)) ([e172927](https://github.com/mahmoudimus/MicroProxy/commit/e172927c702b0e0d9b3d7cb3bb40606be004fcc0)), closes [#395](https://github.com/mahmoudimus/MicroProxy/issues/395)
* try the route's other candidates past a refused kept connection, and see a client leave during a pipelined backoff ([#358](https://github.com/mahmoudimus/MicroProxy/issues/358)) ([be6a564](https://github.com/mahmoudimus/MicroProxy/commit/be6a564f756bb9bc757ee26ae0ea5194d102e3e0))
* use no server connection that a hook refused ([#545](https://github.com/mahmoudimus/MicroProxy/issues/545)) ([9277970](https://github.com/mahmoudimus/MicroProxy/commit/9277970cae4c371398ab318bb667a84e32ec38c5))


### Performance Improvements

* let the streams of an agent's tunnel take turns to write ([#409](https://github.com/mahmoudimus/MicroProxy/issues/409)) ([45681c8](https://github.com/mahmoudimus/MicroProxy/commit/45681c8c6868cae0b78fff1a0b707dd050a31ac7))


### Documentation

* a site to scan, search and use ([#419](https://github.com/mahmoudimus/MicroProxy/issues/419)) ([49a1bbb](https://github.com/mahmoudimus/MicroProxy/commit/49a1bbbe886cae1d09637fa15abcec8e22785fb4))
* correct what --help says of the destination options ([#465](https://github.com/mahmoudimus/MicroProxy/issues/465)) ([3a4595a](https://github.com/mahmoudimus/MicroProxy/commit/3a4595a9d578788db2cc150e09053c33615ea863))
* describe tunnels on slow and lossy links ([#408](https://github.com/mahmoudimus/MicroProxy/issues/408)) ([647e2f9](https://github.com/mahmoudimus/MicroProxy/commit/647e2f904c559d364d1395a2cbc99ce11826d8a2))
* give each kind of proxy its steps before others use it ([#554](https://github.com/mahmoudimus/MicroProxy/issues/554)) ([1b0ebc0](https://github.com/mahmoudimus/MicroProxy/commit/1b0ebc01a71589e24bf2cdbf7dd4c4535fbecc9f))
* have the first guides say what the defaults do now ([#557](https://github.com/mahmoudimus/MicroProxy/issues/557)) ([159df93](https://github.com/mahmoudimus/MicroProxy/commit/159df93e326bc49dc3b4bc1b8683f9e30f29743e))
* link the crypto proofs on main, not on an old branch ([#412](https://github.com/mahmoudimus/MicroProxy/issues/412)) ([b07e461](https://github.com/mahmoudimus/MicroProxy/commit/b07e4610d7c33fe57272bfe5cf04cc76b224a107))
* **quic:** give the cause of the interop matrix's nine failures ([#466](https://github.com/mahmoudimus/MicroProxy/issues/466)) ([190437d](https://github.com/mahmoudimus/MicroProxy/commit/190437d6f3867dd7e987df94dfb81501bb5bdf69))
* **quic:** record the interop image built from 3a4595a9 ([#474](https://github.com/mahmoudimus/MicroProxy/issues/474)) ([0f709db](https://github.com/mahmoudimus/MicroProxy/commit/0f709db2126f66ac7aae05c381f74777b0844635))
* say how to keep clients' TLS sessions to servers apart ([#435](https://github.com/mahmoudimus/MicroProxy/issues/435)) ([62bd03e](https://github.com/mahmoudimus/MicroProxy/commit/62bd03ed7233660b8282e06cbd34b1ddf32b890f))
* say when the 500 of a failed buffer_request comes ([#472](https://github.com/mahmoudimus/MicroProxy/issues/472)) ([fbafe75](https://github.com/mahmoudimus/MicroProxy/commit/fbafe7509d61e75dd2250c76d279dbd9e9ef228f))

## [0.12.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.11.2...v0.12.0) (2026-12-18)


### Features

* reverse proxy routes to weighted clusters, with load balancing ([#307](https://github.com/mahmoudimus/MicroProxy/issues/307)) ([2c3552e](https://github.com/mahmoudimus/MicroProxy/commit/2c3552eb753d4b5aa9106a618d69557499784a7e))


### Bug Fixes

* keep a chained proxy's credentials and changes to its own hop ([#316](https://github.com/mahmoudimus/MicroProxy/issues/316)) ([3ba75d6](https://github.com/mahmoudimus/MicroProxy/commit/3ba75d63af1c895ae7de9d62ac802398c2c09d8f))
* refuse request targets in no valid form, and keep a reverse proxy's path rewrites with the upstream ([#319](https://github.com/mahmoudimus/MicroProxy/issues/319)) ([ef8b10d](https://github.com/mahmoudimus/MicroProxy/commit/ef8b10d08978952815b4ab7fb7944e357fe5bc32))

## [0.11.2](https://github.com/mahmoudimus/MicroProxy/compare/v0.11.1...v0.11.2) (2026-12-17)


### Bug Fixes

* name the reverse proxy's upstream to a chained HTTP proxy ([#306](https://github.com/mahmoudimus/MicroProxy/issues/306)) ([241ab29](https://github.com/mahmoudimus/MicroProxy/commit/241ab29868a4f50b639683bca9a2c9bed164289e))

## [0.11.1](https://github.com/mahmoudimus/MicroProxy/compare/v0.11.0...v0.11.1) (2026-12-17)


### Bug Fixes

* a leaving HTTP/2 client no longer closes connections it gave back ([#292](https://github.com/mahmoudimus/MicroProxy/issues/292)) ([293458a](https://github.com/mahmoudimus/MicroProxy/commit/293458a8677ee764c8269a06332fe69557944287))
* a mirror copy whose body is never read still sends its head ([#301](https://github.com/mahmoudimus/MicroProxy/issues/301)) ([270cf09](https://github.com/mahmoudimus/MicroProxy/commit/270cf0931642034d82fc76084322a1cc9623bed7))
* an idle connection no longer blocks other requests to its host ([#298](https://github.com/mahmoudimus/MicroProxy/issues/298)) ([64ba28e](https://github.com/mahmoudimus/MicroProxy/commit/64ba28e02c89bf68844cb1772025d7d5f98b939a))
* keep responses fetched under a destination allowance out of the cache ([#297](https://github.com/mahmoudimus/MicroProxy/issues/297)) ([1953b12](https://github.com/mahmoudimus/MicroProxy/commit/1953b1208ed52dddc7d5f4eeff2d645241e75d62))
* log each connection a per-exchange allowance opens ([#300](https://github.com/mahmoudimus/MicroProxy/issues/300)) ([5a54ac3](https://github.com/mahmoudimus/MicroProxy/commit/5a54ac39c3abcc2c05565cd5ed533116a3d003b9))


### Documentation

* how to deploy a proxy others can use ([#290](https://github.com/mahmoudimus/MicroProxy/issues/290)) ([76187f1](https://github.com/mahmoudimus/MicroProxy/commit/76187f18db51f605cb4a68ae845fc3933e24c10f))

## [0.11.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.10.0...v0.11.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* denial and host-mismatch lines now come from the org.microproxy.impl.DecisionLog logger in the "policy decision=..." format. With bindings or a trusted proxy, a request without Proxy-Authorization on an already authenticated connection gets 407 instead of being served as the earlier credential. PROXY v1 headers with non-canonical addresses or ports, or a family mismatch, are refused.
* TRACE is refused with 405 unless --allow-trace. The default Via pseudonym is a per-instance random name rather than the host name. Connection tokens no longer remove protected headers. Requests with chunked twice, Transfer-Encoding on HTTP/1.0 or an empty Content-Length list get 400.
* inside an intercepted CONNECT or SOCKS session or on the transparent TLS listener, a request whose Host names a different origin than the session's target gets 421 instead of being forwarded.
* CONNECT reaches port 443 only and refuses IP literals by default. Use --connect-port, --connect-any-port or --connect-ip-literals (and the matching bootstrap and properties settings) to open them. Command-line destination flags now add to the --config file's destination policy rather than replace it.
* an admin listener on an address that is not loopback needs --admin-token or --admin-token-file, or an explicit --admin-insecure. Without one the proxy does not start.
* the proxy no longer connects to loopback, private, link-local or other internal addresses unless the operator allows them with --allow-internal, the allow_internal property or HttpProxyServerBootstrap.withDestinationPolicy. Destinations the operator configured are allowed, except instance metadata. --allow-all-destinations restores the old behaviour. A name that resolves to a denied address is answered 502, as an unknown name is, and an internal IP literal or reserved name is answered 403.

### Features

* add per-exchange destination allowance ([#291](https://github.com/mahmoudimus/MicroProxy/issues/291)) ([adb0804](https://github.com/mahmoudimus/MicroProxy/commit/adb0804b61a5a8bc7b0e203c826bf875e90fdc37))
* bound socket buffer sizes for client and upstream TCP sockets ([#180](https://github.com/mahmoudimus/MicroProxy/issues/180)) ([1246512](https://github.com/mahmoudimus/MicroProxy/commit/12465123eed57930a958fa643467f29c358e96fd)), closes [#84](https://github.com/mahmoudimus/MicroProxy/issues/84)
* deny internal destinations by default ([#281](https://github.com/mahmoudimus/MicroProxy/issues/281)) ([ef6f936](https://github.com/mahmoudimus/MicroProxy/commit/ef6f936ca306ca1f76134e534fecfe354443d9b6))
* deny the platform's own hosts and limit CONNECT ([#285](https://github.com/mahmoudimus/MicroProxy/issues/285)) ([bd00392](https://github.com/mahmoudimus/MicroProxy/commit/bd00392fb8fd00af854ba05c18ed11d6c9f7b297))
* **flow:** type HTTP/2 chained-proxy stream resets and closes on ConnectFailed ([#184](https://github.com/mahmoudimus/MicroProxy/issues/184)) ([7b77280](https://github.com/mahmoudimus/MicroProxy/commit/7b772800c75e19c42d1b63a2962f8ed7fae5a184)), closes [#165](https://github.com/mahmoudimus/MicroProxy/issues/165)
* **formal:** add keccak-006 parent on the released 0.10.0 delivery base ([cf776d6](https://github.com/mahmoudimus/MicroProxy/commit/cf776d6f1d0b9205e6b0f0a25804c033ae02517d))
* **formal:** keccak-006 epoch on released 0.10.0 for the current-epoch gate ([dcb818f](https://github.com/mahmoudimus/MicroProxy/commit/dcb818f262500da9c29e6c8fe43f46e6b9ca7c7d))
* **formal:** prove NativeCodec source traces public-only ([#186](https://github.com/mahmoudimus/MicroProxy/issues/186)) ([365a55f](https://github.com/mahmoudimus/MicroProxy/commit/365a55fca7f9a2530a6ba81301465ab87ca2394d))
* **formal:** prove NativeShake source traces public-only ([#185](https://github.com/mahmoudimus/MicroProxy/issues/185)) ([5d44021](https://github.com/mahmoudimus/MicroProxy/commit/5d440214c3b25922c19240beb6f85322899d39fa)), closes [#117](https://github.com/mahmoudimus/MicroProxy/issues/117)
* **formal:** retain the keccak-006 qualification of published 0.10.0 ([4aba506](https://github.com/mahmoudimus/MicroProxy/commit/4aba506abc7fed0f8ae4f6a1871286a7fe671d3b))
* **policy:** connection and request limit config, per-request and stats surface without enforcement ([#93](https://github.com/mahmoudimus/MicroProxy/issues/93)) ([#192](https://github.com/mahmoudimus/MicroProxy/issues/192)) ([a5889b1](https://github.com/mahmoudimus/MicroProxy/commit/a5889b12ee852ea0f8f0dd384eea35dd2495080a))
* protect forwarded headers, detect loops, close smuggling gaps ([#287](https://github.com/mahmoudimus/MicroProxy/issues/287)) ([5922329](https://github.com/mahmoudimus/MicroProxy/commit/5922329c2384979a1e7f41a5a2fdefbc1ebb0ac8))
* **quic:** coverage ledger schema and validator ([#116](https://github.com/mahmoudimus/MicroProxy/issues/116) F0a) ([#189](https://github.com/mahmoudimus/MicroProxy/issues/189)) ([368d1b8](https://github.com/mahmoudimus/MicroProxy/commit/368d1b8c01954276afbc086bd5d5fbd85e57b471))
* refuse a Host that names another origin in a session ([#286](https://github.com/mahmoudimus/MicroProxy/issues/286)) ([bf117d2](https://github.com/mahmoudimus/MicroProxy/commit/bf117d2b8ba2c07c5a39d8a0e7f1bfa260762dbd))
* refuse a non-loopback admin listener without a token ([#284](https://github.com/mahmoudimus/MicroProxy/issues/284)) ([342ce24](https://github.com/mahmoudimus/MicroProxy/commit/342ce24571425415ef9d4d7241587e0c36023b52))
* **tls:** put P-256 last in MicroProxy's default groups and sign CA/leaf keys with P-384 ([#182](https://github.com/mahmoudimus/MicroProxy/issues/182)) ([2046e18](https://github.com/mahmoudimus/MicroProxy/commit/2046e18b775e100ce0034b1d839ca298de9ca4ca)), closes [#179](https://github.com/mahmoudimus/MicroProxy/issues/179)
* trace the real client, log every decision, bind credentials ([#288](https://github.com/mahmoudimus/MicroProxy/issues/288)) ([5cb4d1f](https://github.com/mahmoudimus/MicroProxy/commit/5cb4d1fff49a6363f1d3f0f92c240047e7da852c))
* **tunnel:** reverse tunnel public API and server lifecycle hooks ([#94](https://github.com/mahmoudimus/MicroProxy/issues/94)) ([#196](https://github.com/mahmoudimus/MicroProxy/issues/196)) ([e129892](https://github.com/mahmoudimus/MicroProxy/commit/e129892ad759f7b880cf546480eceabc2cfea964))


### Bug Fixes

* **h2:** keep a connection that reached max_requests_per_connection open for the streams after it ([#276](https://github.com/mahmoudimus/MicroProxy/issues/276)) ([a586e46](https://github.com/mahmoudimus/MicroProxy/commit/a586e46c7fd89b1b8d9e568d5fa655792e1e913c))
* **quic:** bundle the Dafny runtime, relocated, so quic has no dependencies ([#272](https://github.com/mahmoudimus/MicroProxy/issues/272)) ([607471e](https://github.com/mahmoudimus/MicroProxy/commit/607471e831bb625edeca56899f5438bc83080433))
* **quic:** derive QUIC v2 key update secrets with "quicv2 ku" ([#275](https://github.com/mahmoudimus/MicroProxy/issues/275)) ([56d19c8](https://github.com/mahmoudimus/MicroProxy/commit/56d19c85365e47db5137e946d7ecf3a1c0e4b95d))
* **quic:** follow a client that rebinds during the handshake ([#279](https://github.com/mahmoudimus/MicroProxy/issues/279)) ([5dd8b6b](https://github.com/mahmoudimus/MicroProxy/commit/5dd8b6bb4eaee4ab17115218e2f529e9a9ba1e03))
* **quic:** send the Finished in both datagrams of a client Handshake PTO ([#278](https://github.com/mahmoudimus/MicroProxy/issues/278)) ([9a0ce04](https://github.com/mahmoudimus/MicroProxy/commit/9a0ce047f4bb2339710ae9bc206390fd2a50fc61))
* **quic:** validate the path from the server's preferred address before moving there ([#203](https://github.com/mahmoudimus/MicroProxy/issues/203)) ([8d7c236](https://github.com/mahmoudimus/MicroProxy/commit/8d7c2361af44747ed2b01fbb59ccaa8cb7185c02))


### Documentation

* document reverse-tunnel/[#93](https://github.com/mahmoudimus/MicroProxy/issues/93) interaction defaults and phase status ([#260](https://github.com/mahmoudimus/MicroProxy/issues/260)) ([bba74f5](https://github.com/mahmoudimus/MicroProxy/commit/bba74f59d7513b222c1f892f8339c9b491effca1))

## [0.10.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.9.0...v0.10.0) (2026-11-26)


### Features

* **formal:** add keccak-005 parent on the released 0.9.0 delivery base ([72ccd24](https://github.com/mahmoudimus/MicroProxy/commit/72ccd2401c3deee5e4e7dc54dca8560c3480248f))
* **formal:** keccak-005 epoch on released 0.9.0 for the current-epoch gate ([6b144c4](https://github.com/mahmoudimus/MicroProxy/commit/6b144c40b8c0c42c576449149c53cc30ca20b99a))
* **formal:** retain the keccak-005 qualification of published 0.9.0 ([6a5945f](https://github.com/mahmoudimus/MicroProxy/commit/6a5945fe75effa7716793231dff8152f5abab37b))


### Bug Fixes

* **filters:** match URL rules against the normalized URL ([ad218b2](https://github.com/mahmoudimus/MicroProxy/commit/ad218b2d3e986d4b503f4090189793769be5a2e4))
* **filters:** match URL rules against the normalized URL ([dac0a4d](https://github.com/mahmoudimus/MicroProxy/commit/dac0a4df4e34bf58100cc9c3b1ff024cecfb59cd))
* **filters:** never let query decoding make a deny match less ([9a1e731](https://github.com/mahmoudimus/MicroProxy/commit/9a1e73104e287cf6594a19e37dc923bd163177d0))
* **filters:** try decoded line breaks with and without DOTALL ([d37897d](https://github.com/mahmoudimus/MicroProxy/commit/d37897dd798d7495319b167ffe5aa6373e40d3f6))
* **filters:** try decoded line breaks with and without DOTALL ([bfb80b7](https://github.com/mahmoudimus/MicroProxy/commit/bfb80b710c3e3bb676875033d6cbf0179141a91f))
* **quic:** check the certificate path, not every certificate the server sends ([082e310](https://github.com/mahmoudimus/MicroProxy/commit/082e3103c92bf0d4c72c8e20d16eac4d2015c2de))
* **quic:** check the certificate path, not every certificate the server sends ([0be6688](https://github.com/mahmoudimus/MicroProxy/commit/0be6688db14acaeb8e56311f827d985f6d5792ec))

## [0.9.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.8.2...v0.9.0) (2026-11-17)


### Features

* **flow:** typed chained-proxy CONNECT failures on ConnectFailed ([f862112](https://github.com/mahmoudimus/MicroProxy/commit/f862112f3127d4da0ac89d1beac983f25a38361c))
* **flow:** typed chained-proxy CONNECT failures on ConnectFailed ([b20a106](https://github.com/mahmoudimus/MicroProxy/commit/b20a106d4ca733bf52911fdf6a18b90014eb42c3))
* **observability:** record the MITM server handshake mode on FlowRecord ([802ba78](https://github.com/mahmoudimus/MicroProxy/commit/802ba7892ef32706721b22a7fa9fa2ec4c3d7dab))
* **observability:** record the MITM server handshake mode on FlowRecord ([5835f17](https://github.com/mahmoudimus/MicroProxy/commit/5835f1730b74d5ddec05720ef4cdcd5a03508756))
* **stats:** count MASQUE datagram drops by direction ([637e91c](https://github.com/mahmoudimus/MicroProxy/commit/637e91c80525ec1e5a1a5b6f5bc7d51a5169f0e9))
* **stats:** count MASQUE datagram drops by direction ([ae80da9](https://github.com/mahmoudimus/MicroProxy/commit/ae80da98997262ad71cec45f2db71ef83c24f732))
* **stats:** keep masque.datagrams_dropped beside the counts by direction ([12e1285](https://github.com/mahmoudimus/MicroProxy/commit/12e12853aff3c522e84395a81a65d1f075b58780))


### Bug Fixes

* **flow:** a chained proxy reset while connecting is CHAINED_PROXY_RESET too ([2ade695](https://github.com/mahmoudimus/MicroProxy/commit/2ade695bfa9e9a9f773d32b40b25216f8fefc819))
* **flow:** a chained proxy that resets as soon as it accepts is always CHAINED_PROXY_RESET ([398d56d](https://github.com/mahmoudimus/MicroProxy/commit/398d56deacf2ac781b6becfca1654e2427596953))
* **flow:** a failed intercepted session has its failure on the tunnel record ([14c6153](https://github.com/mahmoudimus/MicroProxy/commit/14c61530745dac63bbaa8bf537f670540187072b))
* **flow:** a socket the proxy closed itself is no chained-proxy reset ([e68affc](https://github.com/mahmoudimus/MicroProxy/commit/e68affc4505d426e7df5e3818e626aa5c9735442))
* **http1:** close lingering after a final response so the client keeps it ([afc5cde](https://github.com/mahmoudimus/MicroProxy/commit/afc5cdee13c48f21a2a88d60df9d0a893f33cead))
* **http1:** close lingering after a final response so the client keeps it ([6b5f276](https://github.com/mahmoudimus/MicroProxy/commit/6b5f276ce0b021b39da616637655429211495c7e))
* **mitm:** defer the server handshake for browser-profile contexts ([aa4659d](https://github.com/mahmoudimus/MicroProxy/commit/aa4659d69a42aaafdbc8e9700234141fc960d319))
* **mitm:** defer the server handshake for browser-profile contexts ([ed0cff7](https://github.com/mahmoudimus/MicroProxy/commit/ed0cff788a6257b558b132288ab73726c1f375e5))
* **mitm:** let the MITM manager declare the handshake mode ([96163b5](https://github.com/mahmoudimus/MicroProxy/commit/96163b55499263ec5e14e11fb3568dab2901ab16))
* **quic:** include the datagram send-buffer cap in maxDatagramSize() ([51c6519](https://github.com/mahmoudimus/MicroProxy/commit/51c6519fd76c7fcf45c3685ecf661beb9b320db7))
* **quic:** include the datagram send-buffer cap in maxDatagramSize() ([279988a](https://github.com/mahmoudimus/MicroProxy/commit/279988aa1362d8b49b05a410a355508329777799))
* **tls:** a server handshake the peer closes or resets is a TLS failure ([5c7c666](https://github.com/mahmoudimus/MicroProxy/commit/5c7c66603b3483b521fcfbf47604c511aaa0dbc0))
* **tls:** a server handshake the peer closes or resets is a TLS failure ([36919ac](https://github.com/mahmoudimus/MicroProxy/commit/36919acc773ab97b0bceb1e2d6a0274c51f0576c))
* **tls:** a socket the proxy closed itself is no ClientHello that was not sent ([306ca7f](https://github.com/mahmoudimus/MicroProxy/commit/306ca7fcc1d82b6932fbff27475184575ec6e538))
* **tls:** an untrusted certificate through a browser profile is CERTIFICATE_UNTRUSTED ([bf3e0fd](https://github.com/mahmoudimus/MicroProxy/commit/bf3e0fd2c86eca3b4dc849b19ec9085ca7b43993))
* **tls:** an untrusted certificate through a browser profile is CERTIFICATE_UNTRUSTED ([36ef526](https://github.com/mahmoudimus/MicroProxy/commit/36ef526c7e786f4e0b308b6dfbf72879548f35ae))


### Documentation

* **observability:** name the MITM manager's preference among the mode's sources ([44bda07](https://github.com/mahmoudimus/MicroProxy/commit/44bda075cb8f777d1704e912d4c3ecac2752c8f8))

## [0.8.2](https://github.com/mahmoudimus/MicroProxy/compare/v0.8.1...v0.8.2) (2026-11-16)


### Features

* **admin:** a read-only stats listener for Prometheus and probes ([29ac828](https://github.com/mahmoudimus/MicroProxy/commit/29ac8287f96327831a8bc67afa2218956c1b0ad4))
* **admin:** a read-only stats listener for Prometheus and probes ([2002b69](https://github.com/mahmoudimus/MicroProxy/commit/2002b6921374af714f337748e0f33272843305f3))
* **formal:** add isolated Keccak coverage and authenticated source views ([e642dd4](https://github.com/mahmoudimus/MicroProxy/commit/e642dd4e7b3d4175b5abc6cf4b846f3a995e7ab2))
* **formal:** adopt complete Keccak source trace verification ([24f13d6](https://github.com/mahmoudimus/MicroProxy/commit/24f13d64df46ccb65c70fada8be281a0dfe62070))
* **formal:** complete Keccak source traces and qualify production delivery ([461a34b](https://github.com/mahmoudimus/MicroProxy/commit/461a34b5f839bdf69e5d830974ae49241a20d70d))


### Bug Fixes

* **http3:** order received flow cleanup before replacement admission ([a4d3b57](https://github.com/mahmoudimus/MicroProxy/commit/a4d3b5715f99b8dc68e0a68a513b96b17120d37d))


### Documentation

* define full source trace composition gates ([9e2ef9d](https://github.com/mahmoudimus/MicroProxy/commit/9e2ef9d8f10a4d9a17d097c2242fbc1680a8bdc1))
* **formal:** document Keccak observer and reference-pack boundaries ([60d053c](https://github.com/mahmoudimus/MicroProxy/commit/60d053cd829638995b9a9724e0417e1b6322e0e8))
* **formal:** record current Keccak artifact compatibility checks ([87c1e2b](https://github.com/mahmoudimus/MicroProxy/commit/87c1e2b74cfc865eb142f483d6765ff6534786cf))
* **formal:** record Keccak candidate gates and parent adoption boundaries ([e6ae482](https://github.com/mahmoudimus/MicroProxy/commit/e6ae48286ae732df01f490a0354c9dfc83a2b6e2))

## [0.8.1](https://github.com/mahmoudimus/MicroProxy/compare/v0.8.0...v0.8.1) (2026-11-05)


### Bug Fixes

* **h2:** release a stream's server connection before its response ends ([#144](https://github.com/mahmoudimus/MicroProxy/issues/144)) ([e080ee5](https://github.com/mahmoudimus/MicroProxy/commit/e080ee525e8d986eedd0c1728ffd689b35a64f05))

## [0.8.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.7.0...v0.8.0) (2026-11-04)


### Features

* **crypto:** verify executable polynomial source traces ([155bbe1](https://github.com/mahmoudimus/MicroProxy/commit/155bbe14cb9748cf677f4eb223af3dd2331687b0))
* **crypto:** verify native polynomial source traces ([e232501](https://github.com/mahmoudimus/MicroProxy/commit/e232501e1c287bb22717497b70e87f06b7304617)), closes [#117](https://github.com/mahmoudimus/MicroProxy/issues/117)


### Bug Fixes

* **formal:** focus the polynomial mutation counterexample ([b75d420](https://github.com/mahmoudimus/MicroProxy/commit/b75d420a1fea6c130bfaed3b1954bd1b19116786))
* **formal:** focus the polynomial mutation counterexample ([f3f992e](https://github.com/mahmoudimus/MicroProxy/commit/f3f992e538be6d522c5cb318eb84565a756b3621)), closes [#117](https://github.com/mahmoudimus/MicroProxy/issues/117)
* **formal:** focus the polynomial mutation counterexample ([1f0de07](https://github.com/mahmoudimus/MicroProxy/commit/1f0de0789f289eba87347e0a831a78c0e54d8b0d)), closes [#117](https://github.com/mahmoudimus/MicroProxy/issues/117)
* **tls:** name the issuer by its own Subject Key Identifier ([e5b7fe4](https://github.com/mahmoudimus/MicroProxy/commit/e5b7fe4731e6381ae5734bce5ff6524601666500))


### Reverts

* **formal:** restore main pending reviewed CI ([addcb01](https://github.com/mahmoudimus/MicroProxy/commit/addcb01fc96f59b7ef97ffe94083a546986b86f4))


### Documentation

* regenerate navigation index for crypto assurance pages ([9d7a6fd](https://github.com/mahmoudimus/MicroProxy/commit/9d7a6fd874eca054338f02e75b2705a6b9af1a1d))
* **security:** retain timing boundary and prepare crypto review ([be99af3](https://github.com/mahmoudimus/MicroProxy/commit/be99af3fbf10a33a34d60e7d58f4ec0a7e09998e))

## [0.7.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.6.0...v0.7.0) (2026-11-03)


### Features

* add a QUIC Interop Runner endpoint ([f18f94f](https://github.com/mahmoudimus/MicroProxy/commit/f18f94f04ead7b4f1692e64b6333d1eca160b4b0))
* BrowserProfile, a browser's TLS, HTTP/2 and headers as one ([404accf](https://github.com/mahmoudimus/MicroProxy/commit/404accf0c04c4a2bba406a86583249a6fe755413))
* BrowserProfile, a browser's TLS, HTTP/2 and headers as one ([e33a9e8](https://github.com/mahmoudimus/MicroProxy/commit/e33a9e8382dbd1c6e0b3e5c6aa4d494a269642c6))
* **crypto:** generate QUIC packet nonces from verified Dafny ([25dee38](https://github.com/mahmoudimus/MicroProxy/commit/25dee3893903a8842447940cf03acaf7987c68de))
* Firefox 159 browser profile (TLS, HTTP/2, QUIC, HTTP/3), and JA3 tests for Chrome's ([fb1421e](https://github.com/mahmoudimus/MicroProxy/commit/fb1421e0955f0f908238c767281af5a9cf485b62))
* Firefox 159's HTTP/2 connections and BrowserProfile.firefox159() ([af55048](https://github.com/mahmoudimus/MicroProxy/commit/af55048b764e73f467c9fb9fadd03da8f2529c86))
* **formal:** cover field arithmetic and HKDF helper traces ([2b07bd3](https://github.com/mahmoudimus/MicroProxy/commit/2b07bd3cd9afa6e839cf352117710603b7ba1033))
* **formal:** cover field arithmetic and HKDF helper traces ([8f5b551](https://github.com/mahmoudimus/MicroProxy/commit/8f5b5515c0b4e3540a3c9eedbcdd0a59f46ba497))
* **http2:** HTTP/2 client profiles for upstream connections ([d8e22b4](https://github.com/mahmoudimus/MicroProxy/commit/d8e22b4199b5cb5300463dbde60928bc36a27e69))
* **http2:** HTTP/2 client profiles for upstream connections ([8d82427](https://github.com/mahmoudimus/MicroProxy/commit/8d82427fd2b5c60f6d42709286b514181d1a02bd))
* **http3:** browser QUIC and HTTP/3 fingerprints for upstream connections ([d6fe5db](https://github.com/mahmoudimus/MicroProxy/commit/d6fe5db29cbc510d5c77fe835892b6ef5ff84ab4))
* prove deterministic ML-KEM composition and rejection in Dafny ([eda2193](https://github.com/mahmoudimus/MicroProxy/commit/eda2193e441d1c7c1506dae2eb11105add1347f8))
* prove ML-KEM codecs and finite sampling in Dafny ([13e43bc](https://github.com/mahmoudimus/MicroProxy/commit/13e43bc8f34563beb9493072ff2c3ee3517df980))
* prove ML-KEM NTT and negacyclic multiplication in Dafny ([6a31762](https://github.com/mahmoudimus/MicroProxy/commit/6a31762e4b290670d86312cb8f73498cfaa579c4))
* prove native ML-KEM codec and sampling refinements ([8e2360e](https://github.com/mahmoudimus/MicroProxy/commit/8e2360e4334b2c37735b69efb0719e92b957e4d1))
* prove native ML-KEM composition and implicit rejection ([c550cef](https://github.com/mahmoudimus/MicroProxy/commit/c550cef3c1c847f1bd14401e9c3b26f1a092e109))
* prove native ML-KEM field and polynomial refinements ([b9c3180](https://github.com/mahmoudimus/MicroProxy/commit/b9c3180a6d00c71fe9cccfb15090e79e95b111ef))
* prove native SHAKE sponge and segmented API ([80730eb](https://github.com/mahmoudimus/MicroProxy/commit/80730eb17e977282e1ea8e687d5893f5f2e2b4e8))
* prove SHAKE sponge and segmented API in Dafny ([652aa25](https://github.com/mahmoudimus/MicroProxy/commit/652aa25cce47a216bc6410c8f0733a40e3a4e57d))
* **quic,http3:** browser QUIC and HTTP/3 fingerprints ([191d96d](https://github.com/mahmoudimus/MicroProxy/commit/191d96d657dac92bc8ae62393390a5dc96910ecc))
* **quic,http3:** Firefox 159's QUIC and HTTP/3 connections ([a057e6c](https://github.com/mahmoudimus/MicroProxy/commit/a057e6cbf0f5cbf01eb254a2e527f9ae8cf94e30))
* **quic:** Initial packets shaped as a browser's ([79a9ab2](https://github.com/mahmoudimus/MicroProxy/commit/79a9ab2e376fb4647ddb93be322a7e97ce911859))
* **quic:** QUIC handshakes with a browser's ClientHello ([ff2fe49](https://github.com/mahmoudimus/MicroProxy/commit/ff2fe4952ab22fead01748fa204d632731a7afc0))
* **quic:** transport parameter profiles ([b5fb39a](https://github.com/mahmoudimus/MicroProxy/commit/b5fb39ae9e2b6d7375b6ebd90fe562b9a76bdd91))
* **tls:** Chrome 156 ClientHello profile with the JA4 of a real Chrome 156 ([bce28ff](https://github.com/mahmoudimus/MicroProxy/commit/bce28ff3df1608891038746086a2ba2c5d084704))
* **tls:** ClientHello extension bodies, checked against Chrome 156 ([0b41953](https://github.com/mahmoudimus/MicroProxy/commit/0b41953221eb8ef9cd77bc77732d8feb31c3dac5))
* **tls:** ClientHello profiles and their encoder ([78a7a1b](https://github.com/mahmoudimus/MicroProxy/commit/78a7a1b7481fc73f24fb2ae41d7225fd5295bec3))
* **tls:** ClientHello profiles, with Chrome 156's ([cb679a3](https://github.com/mahmoudimus/MicroProxy/commit/cb679a3d4ad94ab6127b0576de73db42c6bc59e1))
* **tls:** ECH for BrowserProfile contexts ([9647c67](https://github.com/mahmoudimus/MicroProxy/commit/9647c67b7a6e7f9fa349ac99c236a0462b5d4250))
* **tls:** Encrypted Client Hello (RFC 9849) ([6dcdb18](https://github.com/mahmoudimus/MicroProxy/commit/6dcdb188b38dcbe5d5981af1f129d7dd41a2d608))
* **tls:** Encrypted Client Hello (RFC 9849) for the TLS client ([3d528cf](https://github.com/mahmoudimus/MicroProxy/commit/3d528cf048ca43762f09b71df5f29b6d9ce96681))
* **tls:** FingerprintSslContext, JSSE sockets with a browser's ClientHello ([f04a544](https://github.com/mahmoudimus/MicroProxy/commit/f04a544b6f9de54a696ca88466311d750eb9c6e2))
* **tls:** Firefox 159's ClientHello, delegated credentials, P-521 and SHA-1 ([35d6d97](https://github.com/mahmoudimus/MicroProxy/commit/35d6d97a22cfb9c1ff3115d59eede5a3ae1a3c1e))
* **tls:** GREASE values of a ClientHello ([41c3614](https://github.com/mahmoudimus/MicroProxy/commit/41c3614e916d728fc2d185630da2bdbb463c19cb))
* **tls:** HPKE base mode (RFC 9180) for ECH ([633737e](https://github.com/mahmoudimus/MicroProxy/commit/633737e98bcfd702c7d9f36ccb44c935a85f679a))
* **tls:** ML-KEM-768 (FIPS 203), ported from Go ([4649ab5](https://github.com/mahmoudimus/MicroProxy/commit/4649ab5bda1132f6e564a7175569ac2458199752))
* **tls:** ML-KEM-768 and the X25519MLKEM768 hybrid group ([b5530b5](https://github.com/mahmoudimus/MicroProxy/commit/b5530b5f2fdac57988692ffe01f27fcd4e87f918))
* **tls:** SHAKE128 and SHAKE256 (FIPS 202) ([304d434](https://github.com/mahmoudimus/MicroProxy/commit/304d434cecc98a97c0459b1699894285d14ed079))
* **tls:** TLS 1.2 fallback for browser-fingerprint clients ([35c075b](https://github.com/mahmoudimus/MicroProxy/commit/35c075bae738e140291597294b38913a9a2cfce3))
* **tls:** TLS 1.2 fallback for browser-fingerprint clients ([b62a1a5](https://github.com/mahmoudimus/MicroProxy/commit/b62a1a57da64254755c23bffa04548c0149b3e5b))
* **tls:** TLS 1.3 client over TCP with a browser's ClientHello ([e64751d](https://github.com/mahmoudimus/MicroProxy/commit/e64751d6045b9b90965741c610b86e08d8cbcd48))
* **tls:** TLS 1.3 client over TCP with a browser's ClientHello, and FingerprintSslContext ([092c9d7](https://github.com/mahmoudimus/MicroProxy/commit/092c9d75f56809ab5da9a79cd04b4320aca9a46e))
* **tls:** TLS 1.3 record layer over a byte stream ([6480b5c](https://github.com/mahmoudimus/MicroProxy/commit/6480b5c917f0b72350bc19c111120877b7a2bc63))
* **tls:** X25519MLKEM768 hybrid key exchange ([ffd31b0](https://github.com/mahmoudimus/MicroProxy/commit/ffd31b0d341f7cc40cf9df183d7663eb3866844f))
* use verified Dafny Java for production SHAKE and ML-KEM ([7845d0f](https://github.com/mahmoudimus/MicroProxy/commit/7845d0f77c2bb327b6b03b4b67402076bb7412ee))
* verify Keccak permutation and ML-KEM field kernels ([6db8424](https://github.com/mahmoudimus/MicroProxy/commit/6db84243cadee7c77ac9897098cfc8e1b0ae95ce))


### Bug Fixes

* a graceful stop waits for HTTP/2 and HTTP/3 streams to end ([734176f](https://github.com/mahmoudimus/MicroProxy/commit/734176f2e930bd7157101164fe251f4d86950f0c))
* bound codec packing proofs and reject crashed controls ([bbb0a4a](https://github.com/mahmoudimus/MicroProxy/commit/bbb0a4a5529b5c3dd7fb2ce67f4774a94da1557c))
* **crypto:** correct trace operands and verify owned helper models ([188a1c9](https://github.com/mahmoudimus/MicroProxy/commit/188a1c9ca52ea7f939b73c8df38ca2f2e646c417))
* **formal:** reject omitted handlers and merged method bodies ([16b5439](https://github.com/mahmoudimus/MicroProxy/commit/16b54392255612f3d389d9cecfa8901f8d568792))
* **formal:** reject omitted handlers and merged method bodies ([6f2f29a](https://github.com/mahmoudimus/MicroProxy/commit/6f2f29a07877e8758302111ff35768a63cda8ada))
* **formal:** resolve nonce diagnostics from the verifier working directory ([2a2668e](https://github.com/mahmoudimus/MicroProxy/commit/2a2668e09ee360c96c13098e89cb022a46b3c7e1))
* harden TLS, DNSSEC, and secret comparisons ([42d65d7](https://github.com/mahmoudimus/MicroProxy/commit/42d65d77f479257538e527bb821737412f68c07a))
* **http1:** interim responses from HTTP/2 and HTTP/3 servers go out as HTTP/1.1 ([1de5c5e](https://github.com/mahmoudimus/MicroProxy/commit/1de5c5e7e1a9d3cfe58d7ea9e8378fc440119d29))
* **http1:** interim responses from HTTP/2 and HTTP/3 servers go out as HTTP/1.1 ([298ff48](https://github.com/mahmoudimus/MicroProxy/commit/298ff481c05efafbb028f21133df949f394ff953))
* **http1:** leave out trailers for clients that did not accept them ([58a2f57](https://github.com/mahmoudimus/MicroProxy/commit/58a2f57184469fb95f9628c30beee3058ed0a502))
* **http1:** leave out trailers for clients that did not accept them ([26c384f](https://github.com/mahmoudimus/MicroProxy/commit/26c384fa575112ff8f9c6e5a52405d611249bd0c))
* **http3:** withPort(0) finds a port free on UDP too ([e5cb56e](https://github.com/mahmoudimus/MicroProxy/commit/e5cb56ee8970dede8365ea67f0d94db5a7ceb937))
* invalidate stale proof reports before replay setup ([49a0d5a](https://github.com/mahmoudimus/MicroProxy/commit/49a0d5a2d00d7027df82f5b9ffc1af5049ae15be))
* keep native codec payload arithmetic division free ([1b0bcbd](https://github.com/mahmoudimus/MicroProxy/commit/1b0bcbd7ae05001e44d6ad65da4a8da952988832))
* keep provenance metadata out of polynomial javac inputs ([2d90c66](https://github.com/mahmoudimus/MicroProxy/commit/2d90c66657a2d48b1a0daf20471a490b8ce7cbcc))
* **quic:** a rebinding client's new path gets the RFC's validation timeout ([81a3786](https://github.com/mahmoudimus/MicroProxy/commit/81a3786d66b73a85d028da691ea135957dcbedc9))
* **quic:** accept trust_anchors in a server's CertificateEntry ([0e1cfab](https://github.com/mahmoudimus/MicroProxy/commit/0e1cfabe8886b12fc4778fa153109403182b4ee3))
* reject ambiguous non-ASCII HKDF labels ([8106897](https://github.com/mahmoudimus/MicroProxy/commit/81068975b0eb126f75ce7ad6946dff15ad788b99))
* **security:** bind release claims to current artifacts ([e86f15c](https://github.com/mahmoudimus/MicroProxy/commit/e86f15caef0a3f7080576f6a327cb00ef029f175))
* split crypto proof obligations for bounded Linux replay ([edb8357](https://github.com/mahmoudimus/MicroProxy/commit/edb8357d101223b0a2bcc3d13dcca3defb50083a))
* stabilize native ML-KEM composition proofs on Linux ([3737c9b](https://github.com/mahmoudimus/MicroProxy/commit/3737c9ba141ad783978216c7f821bac6bb3e1f5c))
* the races behind the flaky tests in CI ([7032989](https://github.com/mahmoudimus/MicroProxy/commit/7032989b0802edffb5c4f6feaa42e3efa71e14f9))
* **tls:** BrowserProfile contexts make their trust findable ([ff35934](https://github.com/mahmoudimus/MicroProxy/commit/ff35934853d64f2ee77ac33d59678e130b7e0c0c))
* **tls:** drop every change_cipher_spec during the handshake ([e0089a9](https://github.com/mahmoudimus/MicroProxy/commit/e0089a995ed795364e8d2fef19b67ec15b21c120))
* **tls:** protect the client's certificate-rejection alert under the TLS 1.3 handshake keys ([f82229e](https://github.com/mahmoudimus/MicroProxy/commit/f82229e062127019c3eda710a168fa402419631c))
* **tls:** protect TLS 1.3 client alerts sent before the server's Finished ([0be1859](https://github.com/mahmoudimus/MicroProxy/commit/0be1859258ccc91e146b61f5d718f067b2ef59e5))
* **tls:** report a reset during the handshake as the JDK does ([d16f118](https://github.com/mahmoudimus/MicroProxy/commit/d16f1186742fe4297eccaf417f187d1ef3d9c542))
* **tls:** second ClientHello records carry legacy version 0x0303 ([58ab7ce](https://github.com/mahmoudimus/MicroProxy/commit/58ab7cef8e3f05f58f26517ee420066b746c19c9))
* **tls:** second ClientHello records carry legacy version 0x0303 ([a4cf93b](https://github.com/mahmoudimus/MicroProxy/commit/a4cf93bd3230134297dc6089d2c3ba8c68c3ab7b))
* **udp:** no datagram is relayed before udpStart returns ([567c1d4](https://github.com/mahmoudimus/MicroProxy/commit/567c1d480fb4553155e372eb9637854277a14f49))
* **udp:** no datagram is relayed before udpStart returns ([e92f7c1](https://github.com/mahmoudimus/MicroProxy/commit/e92f7c19a8c44a863f5b8c1887982faa99f48658))


### Documentation

* add GitHub to the top-level navigation ([1a8f788](https://github.com/mahmoudimus/MicroProxy/commit/1a8f788ae8a5646da0440487e31cb9f20a635e2f))
* browser fingerprints guide ([d2e296e](https://github.com/mahmoudimus/MicroProxy/commit/d2e296e5f50b75c2d434cba2040ffac89d5e0291))
* browser fingerprints guide (and the stack merged) ([447a671](https://github.com/mahmoudimus/MicroProxy/commit/447a671e93da75d199c5cb0e9d9bdfe44dc5cd52))
* define complete Dafny crypto proof and adoption goal ([4b9ddaa](https://github.com/mahmoudimus/MicroProxy/commit/4b9ddaa6673b9e897c3630c5f4ac17ef1a324fbd))
* explain formal verification and generated Java delivery ([306bd4a](https://github.com/mahmoudimus/MicroProxy/commit/306bd4ab9df772b46b30cec3b3e310bca0401334))
* fix crypto goal evidence reference ([6cb35be](https://github.com/mahmoudimus/MicroProxy/commit/6cb35beead462dcd94d62d97769bb2b3c65c417b))
* headline functionally verified cryptography and its trust boundaries ([df94d24](https://github.com/mahmoudimus/MicroProxy/commit/df94d24cf984a167d9b462a8cc1cba7d9ee7cc29))
* link GitHub from the top-level menu ([d2f3ca6](https://github.com/mahmoudimus/MicroProxy/commit/d2f3ca649c6e09182078ec0f3d43d43606bd2ff8))
* make Dafny primary across crypto verification ([d7187cb](https://github.com/mahmoudimus/MicroProxy/commit/d7187cb5e358ec61960712d0a697566bb32ef302))
* plan QUIC completion and AWS-derived crypto verification ([e1177e2](https://github.com/mahmoudimus/MicroProxy/commit/e1177e25cf0ca1fffa8540df64c61421a529c24e))
* record SHAKE and ML-KEM verification scope ([f888472](https://github.com/mahmoudimus/MicroProxy/commit/f888472585a2dcbe2304db2713116d3ac90db99a))
* regenerate llms.txt with the browser fingerprints guide ([85bd934](https://github.com/mahmoudimus/MicroProxy/commit/85bd93429621f50a74df9abcab5d92aa34dbdebf))

## [0.6.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.5.0...v0.6.0) (2026-10-20)


### Features

* **api:** expose the server's TLS session on FullFlowContext ([5d834c9](https://github.com/mahmoudimus/MicroProxy/commit/5d834c91daf776d9c27089c8335c4a54fe91aa5b))
* **api:** expose the server's TLS session on FullFlowContext ([b9a1daa](https://github.com/mahmoudimus/MicroProxy/commit/b9a1daa040ad4905e71e390bc45a8a29b06b61d0))

## [0.5.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.4.0...v0.5.0) (2026-10-18)


### Features

* **loadtest:** bootstrap.sh passes its arguments on to every harness run ([3f12766](https://github.com/mahmoudimus/MicroProxy/commit/3f12766dc3dcfa30c6f7413925db734b466e311b))
* **loadtest:** one request head timeout for every proxy (--head-timeout) ([471ba13](https://github.com/mahmoudimus/MicroProxy/commit/471ba13a820bdb14d9ef4adbbd791b17760c0048))
* **loadtest:** one request head timeout for every proxy (--head-timeout) ([6af4c18](https://github.com/mahmoudimus/MicroProxy/commit/6af4c188801009db649a20fb52e9bb6807aef079))


### Documentation

* **perf:** memory results with MicroProxy's request head timeout, and slowloris past one ([2f89a4e](https://github.com/mahmoudimus/MicroProxy/commit/2f89a4e6f776a924bd32d1d14e037d6ce0a6818a))
* **perf:** memory results with MicroProxy's request head timeout, and slowloris past one ([907a956](https://github.com/mahmoudimus/MicroProxy/commit/907a95660a3b379e18f93aa927280dbbe3627353))
* switch the site to the mkdocs-terminal theme ([0c76e00](https://github.com/mahmoudimus/MicroProxy/commit/0c76e0082d99db249960e9135da90a17e807cc1f))
* switch the site to the mkdocs-terminal theme ([228ef0f](https://github.com/mahmoudimus/MicroProxy/commit/228ef0fcfdba60f317802287754dd5c44ac2e967))

## [0.4.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.3.0...v0.4.0) (2026-10-16)


### Features

* **api:** expose the local address and the PROXY header destination on FlowContext ([eccedff](https://github.com/mahmoudimus/MicroProxy/commit/eccedff820063690f4cb1e8e7ab5fa649b89534c))
* **chained-proxy:** make the backoff budget part of RetryBackoff ([193b2e5](https://github.com/mahmoudimus/MicroProxy/commit/193b2e5857fd9b7a4c98a2f80916a2da97247369))
* **loadtest:** bootstrap a dedicated machine for the cross-proxy comparison ([664be11](https://github.com/mahmoudimus/MicroProxy/commit/664be11072ac61dc1477afb5513a55a3de6e4b34))
* **loadtest:** count the Windows host's load against runs on WSL2 ([9d8d13d](https://github.com/mahmoudimus/MicroProxy/commit/9d8d13d1e99e6103e3ea0548d7368a3486831c49))
* **loadtest:** proxy-java setting to run the JVM proxies on another JDK ([194d6c2](https://github.com/mahmoudimus/MicroProxy/commit/194d6c27030ed8e7b4a7f0e4141412fc152653d0))
* **loadtest:** refine the sweep's knee and record proxy CPU per request ([d649211](https://github.com/mahmoudimus/MicroProxy/commit/d649211e5b5fc6d2144cb4fb90c0da9bc901e3d9))
* **loadtest:** take the page's memory figures from a separate run ([f53ab01](https://github.com/mahmoudimus/MicroProxy/commit/f53ab012a62e269310de1b0b483bc2042bc579f7))
* **mitm:** mitm_server_handshake (deferred or eager), with failover either way ([d8c03d5](https://github.com/mahmoudimus/MicroProxy/commit/d8c03d5974290daf455d0b68de34c54b93eb7e87))
* per-protocol policies with LittleProxy compatibility as a preset; MITM handshake timing, generated responses, backoff budget, flow addresses ([4733482](https://github.com/mahmoudimus/MicroProxy/commit/4733482cb13ce460c83ee4597fc5323529270c16))
* **policy:** generated_responses, and FlowContext.responseSource() ([0c282c9](https://github.com/mahmoudimus/MicroProxy/commit/0c282c9d862c6c98e53882a8a85f3ff5f6ad0be7))
* **policy:** protocol policies per client protocol; LittleProxy compatibility as a preset ([6f037ab](https://github.com/mahmoudimus/MicroProxy/commit/6f037abdd0e8c7d34dcc572cf2559dca6e7efe1f))


### Bug Fixes

* **core:** an immediate drain no longer closes connections accepted after it began ([e1bf0f3](https://github.com/mahmoudimus/MicroProxy/commit/e1bf0f316cde866bdd5cae58b9137c476f2268ae))
* **http3:** send an HTTP/3 request's body as its HTTP/1 head is framed ([f2ed3fa](https://github.com/mahmoudimus/MicroProxy/commit/f2ed3fab1356b47f19e8dac0ddf70a306fc5acad))
* **loadtest:** give the g3proxy build the Rust toolchain setup.sh installed ([76fcd96](https://github.com/mahmoudimus/MicroProxy/commit/76fcd96c210be988723f5ad7a3e5b961682514b7))
* **loadtest:** keep the kernel's socket buffers out of the memory scenario's limit ([e9fd612](https://github.com/mahmoudimus/MicroProxy/commit/e9fd61295412382c2a22fc0b3269f21bf31b1d04))
* **loadtest:** keep the kernel's socket buffers out of the memory scenario's limit ([39aa8c5](https://github.com/mahmoudimus/MicroProxy/commit/39aa8c54878b150b2dce8304e54ed23b73cf3c15))
* **loadtest:** pick measurement cores by topology, and install any distribution's Squid ([990ae65](https://github.com/mahmoudimus/MicroProxy/commit/990ae65d736db64fc302d8be43a6eba0152155b9))
* **loadtest:** reject WSL2 runs without the Windows log, and leave the port range alone there ([9f71c4a](https://github.com/mahmoudimus/MicroProxy/commit/9f71c4a9bd9ff69e3d13da5bf479f36168eb9f9f))
* **mitm:** deferred TLS failover keeps pool accounting and the request's retry budget ([6975e71](https://github.com/mahmoudimus/MicroProxy/commit/6975e710192e5cce1b572568c33e6bc6d7847b26))
* **tls:** a retry without SNI is part of the attempt the server rejected ([3f20681](https://github.com/mahmoudimus/MicroProxy/commit/3f20681c2a2da228e821405e06df6949e925e53a))


### Performance Improvements

* **core:** ask a server connection's local address once ([86c2c23](https://github.com/mahmoudimus/MicroProxy/commit/86c2c234d5e795c9713ba239aa38eb8d5470db01))
* **core:** keep the idle timeout of keep-alive waits without a timer per wait ([20307ea](https://github.com/mahmoudimus/MicroProxy/commit/20307eadde9fca27e7144768f2bd3f3a55f18f90))
* cut virtual-thread hand-offs per request (one write per small response, shared idle deadlines, direct poller registration on JDK 21) ([588d406](https://github.com/mahmoudimus/MicroProxy/commit/588d406493dea1ccf878d8858c23e6ec12b6ba2f))
* **http1:** send a small response's head and body in one write ([48478bb](https://github.com/mahmoudimus/MicroProxy/commit/48478bbb795e577e5defef05d23bedff15b9ba34))
* **launcher:** register socket waits directly on JDK 21 ([c35d1da](https://github.com/mahmoudimus/MicroProxy/commit/c35d1da035c14cc5a54d4692733bb7b96fbabb6c))


### Documentation

* **loadtest:** state WSL2's core-placement limitation for the methodology ([30efd83](https://github.com/mahmoudimus/MicroProxy/commit/30efd83292b12b36bbfad0d78d83e7bef0037954))
* **perf:** dedicated-machine benchmark campaign, page redesign and harness hardening ([724c99b](https://github.com/mahmoudimus/MicroProxy/commit/724c99bb821449921504ae5bb5fbb22499180ac7))
* **perf:** drop the WSL2 campaign from the caveats ([54fc25c](https://github.com/mahmoudimus/MicroProxy/commit/54fc25cc6e83755a7999b9192092a5bdc0b3992d))
* **perf:** memory results with socket buffers beside the cap ([8260e0b](https://github.com/mahmoudimus/MicroProxy/commit/8260e0bc84c7f2f5d814a6812d7b84ea3ddfd1f0))
* **perf:** publish the dedicated-machine campaign ([a8f467c](https://github.com/mahmoudimus/MicroProxy/commit/a8f467cb80d5e3464aab4acafd74cd3e23322b35))
* **perf:** publish the memory runs with socket buffers beside the cap ([681acc7](https://github.com/mahmoudimus/MicroProxy/commit/681acc7c1fb21391c327c6d8f655109045cad6b0))
* **perf:** redesign the performance page's charts and tables ([fb95260](https://github.com/mahmoudimus/MicroProxy/commit/fb952603f342bd4bb7730aa73ac54bcee2c8b713))
* say how the one-core cost table was measured, and why its p99 is not the sweep's ([114e33f](https://github.com/mahmoudimus/MicroProxy/commit/114e33fcb612247c0ca63c3d4a5d09747bc2fee7))
* what a request costs on one core, and which JDK to run ([fc23f3e](https://github.com/mahmoudimus/MicroProxy/commit/fc23f3e7763164f2b1d514951077d9e7096a77e0))

## [0.3.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.2.0...v0.3.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* **launcher:** java -jar microproxy.jar serves HTTP/2 to clients that offer h2 and speaks it to servers that pick h2, where it used to need --http2 and --http2-upstream (with the http2-codec jar, which the -all jar bundles). Pass --no-http2 --no-http2-upstream to keep HTTP/1.1.
* **core:** HTTP/2 is on by default to clients and to servers. Clients that offer h2 on intercepted TLS or the proxy's TLS listener now get HTTP/2, and servers that pick h2 when the proxy reaches them over TLS are spoken to in HTTP/2, where both used to get HTTP/1.1. Filters see such requests with version HTTP/2.0, and the streams of one client connection run concurrently. To keep HTTP/1.1, call withHttp2(false) and withHttp2Upstream(false) (properties http2=false and http2_upstream=false). Without the http2-codec module nothing changes.

### Features

* a switch for TLS origination of clients' https:// requests, and fix their scheme in later script hooks ([fdad513](https://github.com/mahmoudimus/MicroProxy/commit/fdad513444ccbd415c0d1137265ab07d29b043dd))
* **core:** add an h2c-only listener ([921c47a](https://github.com/mahmoudimus/MicroProxy/commit/921c47a40b0080ac051aa648adbcde9cd3b2d5a5))
* **core:** coalesce HTTP/2 connections to servers across names ([dc8e7b2](https://github.com/mahmoudimus/MicroProxy/commit/dc8e7b268af2055f7dc8119e4bc699c476bee1b3))
* **core:** make TLS origination for clients' https:// requests a switch ([9a466ee](https://github.com/mahmoudimus/MicroProxy/commit/9a466eeb3dd18c374bd8c842b9c63118d1a2606c))
* **core:** per-request upstream TLS handshake timeout ([d558eef](https://github.com/mahmoudimus/MicroProxy/commit/d558eeffee43971da9839b7cb8d78875c350acb5))
* **core:** speak HTTP/2 to chained proxies ([5d95e13](https://github.com/mahmoudimus/MicroProxy/commit/5d95e134d04571df5bd7e498bdd6b60611278bfb))
* **core:** turn HTTP/2 to clients and servers on by default ([302ee02](https://github.com/mahmoudimus/MicroProxy/commit/302ee023264b313dabd6260d8c08f19ac5ba76aa))
* HTTP/2 connection coalescing to servers ([a7c25a6](https://github.com/mahmoudimus/MicroProxy/commit/a7c25a69088afa1ee13b4a9fa3f82573f7c5f662))
* HTTP/2 to chained proxies ([69a33f5](https://github.com/mahmoudimus/MicroProxy/commit/69a33f5990370ea196719536377622986a87144b))
* **http1:** opt-in acceptance of Transfer-Encoding with Content-Length ([fcb5a6d](https://github.com/mahmoudimus/MicroProxy/commit/fcb5a6d376100deee6292a3d0e74fe83718a3a9f))
* **http2-codec:** read and write the ORIGIN frame (RFC 8336) ([8be1a6f](https://github.com/mahmoudimus/MicroProxy/commit/8be1a6f30b54f21c62d60755f23cd4102d99391f))
* **http:** decode Brotli with jaybrotli, and keep br when rewriting bodies ([c60bffe](https://github.com/mahmoudimus/MicroProxy/commit/c60bffe35c60a0c9b0f10bef6c0478af413243b4))
* **launcher:** add --http2-coalesce ([b761042](https://github.com/mahmoudimus/MicroProxy/commit/b761042cf6b2aca345cc449fbcce94ba09e0a109))
* **launcher:** add --no-http2 and --no-http2-upstream ([48d7e71](https://github.com/mahmoudimus/MicroProxy/commit/48d7e71ede7692c3788fa9ec142e211eab0213eb))
* **launcher:** add --no-originate-tls ([1184080](https://github.com/mahmoudimus/MicroProxy/commit/1184080fe46b76e249c3abd8c19c500fa13b0f53))
* **launcher:** describe h2:// and h2c:// upstream proxies in --help ([1719beb](https://github.com/mahmoudimus/MicroProxy/commit/1719bebea75e68e045b8b1ca50cbce3a27f1e69b))
* **loadtest:** Envoy, goproxy, g3proxy and Squid as comparison proxies ([ffac523](https://github.com/mahmoudimus/MicroProxy/commit/ffac523a9036975c82f987e1b0ba984f08fb4062))
* **loadtest:** guard the cross-proxy runs against other work on the machine ([10f0f99](https://github.com/mahmoudimus/MicroProxy/commit/10f0f9931fd3d22edf99fed888e4ffe7f72f1e12))
* **loadtest:** keep verdicts apart from self-checks, and gate on MicroProxy ([ece760b](https://github.com/mahmoudimus/MicroProxy/commit/ece760bc8798fbd5a9be9beeb659e4b21a984bad))
* **loadtest:** let a lone noisy step pass the rate sweep ([f846796](https://github.com/mahmoudimus/MicroProxy/commit/f846796325f2ad167d1035d0351550cd22e6c419))
* **loadtest:** match the benchmarks' equal-settings choices ([475268b](https://github.com/mahmoudimus/MicroProxy/commit/475268bd6b612dd85049839fca5660ebcbabbd84))
* **loadtest:** system-level load and capacity harness ([72ade9a](https://github.com/mahmoudimus/MicroProxy/commit/72ade9a7b5d394084143c70b372fef8d8406c41f))
* **loadtest:** system-level load and capacity harness, MicroProxy vs LittleProxy ([8cc5928](https://github.com/mahmoudimus/MicroProxy/commit/8cc59281946251d4d1ac8f79f9aa0dd1e7a9c86b))
* **loadtest:** test external proxies, and record what else used the CPU ([175448d](https://github.com/mahmoudimus/MicroProxy/commit/175448dc9fdb9188ad248dd9d9e59652594c6a1c))
* **masque:** CONNECT-UDP over HTTP/2 and HTTP/1.1 ([34bf2d1](https://github.com/mahmoudimus/MicroProxy/commit/34bf2d149e20be043364388ab871fb49d6ccfd55))
* **masque:** serve CONNECT-UDP over HTTP/2 and HTTP/1.1 ([2183d96](https://github.com/mahmoudimus/MicroProxy/commit/2183d960f33d6afbf526efe446b2bcc0dd2175d6))
* optional PROXY protocol, LittleProxy-faithful CONNECT 200, opt-in chunked+Content-Length ([8a193c3](https://github.com/mahmoudimus/MicroProxy/commit/8a193c3ad789165d282c25d4c805c093ab60a65a))
* **otel:** add microproxy.upstream_protocol to spans and log records ([ad9dab0](https://github.com/mahmoudimus/MicroProxy/commit/ad9dab02c8c9c8d9884ce1764f921600c37b1e07))
* per-request TLS handshake timeout and RetryBackoff policies ([0a03ff1](https://github.com/mahmoudimus/MicroProxy/commit/0a03ff1ece797f9c0330c6c7adc0b07a165570a5))
* **proxy-protocol:** optional PROXY protocol, trusted sources, bounded header reads ([cc91e95](https://github.com/mahmoudimus/MicroProxy/commit/cc91e95de794358b527726c47198e7019cd32d99))
* **quic:** tell whether the peer is done with a stream, read or not ([fc70132](https://github.com/mahmoudimus/MicroProxy/commit/fc70132a59d7a296da69382ca974025741f891c1))
* **tls:** choose the server name and verification host per request ([94b658f](https://github.com/mahmoudimus/MicroProxy/commit/94b658f4e383f0ecc0906ab0c16eab502066a932))
* **tls:** classify server TLS failures by their cause chain ([92cb50e](https://github.com/mahmoudimus/MicroProxy/commit/92cb50e52893706ca04fb69dfad3bce0139bad89))
* **tls:** retry a server's handshake without SNI after unrecognized_name ([0b3e7cc](https://github.com/mahmoudimus/MicroProxy/commit/0b3e7ccf6223f096485912e0e0bab25589c815a4))
* **tls:** TLS failure reasons, per-request SNI/verification host, retry without SNI ([ddb1744](https://github.com/mahmoudimus/MicroProxy/commit/ddb1744ef82ac617c54e700c21c8bf9de72c8937))


### Bug Fixes

* admin graceful drain race, stats double-read, QUIC relay test idle timeout ([4729e21](https://github.com/mahmoudimus/MicroProxy/commit/4729e21db9ef0009c1ba76258bb4722014a157e4))
* **admin:** begin a graceful drain before answering /drain_listeners ([4e66595](https://github.com/mahmoudimus/MicroProxy/commit/4e665954f6595213a6d9e98b378d768bbb39418c))
* **compat:** write the CONNECT 200 without response filters in LittleProxy mode ([42e95d2](https://github.com/mahmoudimus/MicroProxy/commit/42e95d2585c2423e65158fe427cc4c46f8cf5d3d))
* **loadtest:** correct OOM detection, port allocation and client memory ([123aeec](https://github.com/mahmoudimus/MicroProxy/commit/123aeec080ed257b1c74b97c65fe171960511264))
* **loadtest:** publish perf results with repository-relative paths ([7e253c1](https://github.com/mahmoudimus/MicroProxy/commit/7e253c1d70f77f685e6acd0291f01a3767b40545))
* **loadtest:** record an external proxy's config under a relative results directory ([acf503e](https://github.com/mahmoudimus/MicroProxy/commit/acf503ec9850c408a65b2be8504262db1394ad3f))
* **masque:** give a CONNECT-UDP flow's places back before the client learns it ended ([2698998](https://github.com/mahmoudimus/MicroProxy/commit/26989981977fe3cfa54b787c0cf897b0f0f71080))
* **masque:** give a CONNECT-UDP flow's places back before the client learns it ended ([cfa529b](https://github.com/mahmoudimus/MicroProxy/commit/cfa529b392257c52dd7d9fc5bef3a4f8575532d5))
* **masque:** give a flow's places back as the proxy reads the client's end of it ([15ad370](https://github.com/mahmoudimus/MicroProxy/commit/15ad370fa3b6860ffd626d4d9c928802d8273feb))
* **masque:** give a flow's places back as the proxy reads the client's end of it ([0a4ecb2](https://github.com/mahmoudimus/MicroProxy/commit/0a4ecb26c2ed56f5a443509183c5aa4fe241cf77))
* **masque:** read a datagram's context ID in whichever length it is encoded ([0f6413c](https://github.com/mahmoudimus/MicroProxy/commit/0f6413cda26cceeec9c8c619cf8afad862f475a2))
* **quic:** time the key discard by the current PTO ([c404880](https://github.com/mahmoudimus/MicroProxy/commit/c4048804abe158a8b2175beb69767ee827fd17de))
* **quic:** time the key discard by the current PTO ([2342732](https://github.com/mahmoudimus/MicroProxy/commit/234273202501c48c3e1d1ca868469943124c10a1))
* **starlark:** keep an absolute request's scheme for later hooks ([6538727](https://github.com/mahmoudimus/MicroProxy/commit/6538727fe7aefdceee9e6e4cfca95f6a1be5175a))
* **stats:** read each metric once when dumping the stats ([965b3ba](https://github.com/mahmoudimus/MicroProxy/commit/965b3bac0bdc98d4257d792bf721aaeea62ef5d1))


### Performance Improvements

* **http:** encode br with jaybrotli's default strategies ([f744200](https://github.com/mahmoudimus/MicroProxy/commit/f7442000ed9098666669086ecdc1b3d2a5a01d35))


### Documentation

* add the load-testing page and link it with the benchmarks page ([caae6ae](https://github.com/mahmoudimus/MicroProxy/commit/caae6ae8d3bdf5c909e973635215512ecbc9c12c))
* animate how the architecture differs from LittleProxy's ([f82b005](https://github.com/mahmoudimus/MicroProxy/commit/f82b0054750f8136c54153e1f7819e589e8784ba))
* Brotli stream bounds, and its measured speed and size ([b0f4a78](https://github.com/mahmoudimus/MicroProxy/commit/b0f4a78ce91d00f5844a5c795b7c47c898df9471))
* describe HTTP/2 on by default ([0ca2013](https://github.com/mahmoudimus/MicroProxy/commit/0ca2013b6fa237c577a782528551b1028681d8b4))
* describe load-test verdicts, the gate, and LittleProxy's slow readers ([b524af5](https://github.com/mahmoudimus/MicroProxy/commit/b524af50c78f70c847633e53331b6c6bab3804c3))
* describe the benchmarks against LittleProxy ([1781512](https://github.com/mahmoudimus/MicroProxy/commit/17815124b8009a9d33fcec4492142a24346b0e3b))
* describe the jaybrotli Brotli codec and br rewriting ([d39cef4](https://github.com/mahmoudimus/MicroProxy/commit/d39cef4e8bc4b14e3ff3da4a4f69304696e57adc))
* document HTTP/2 connection coalescing to servers ([6a6f829](https://github.com/mahmoudimus/MicroProxy/commit/6a6f8293f767787dcc0ef476dad20b0005aabc9d))
* document HTTP/2 to chained proxies ([74091ca](https://github.com/mahmoudimus/MicroProxy/commit/74091cab0dffe83cbd4f3197da5c578b0835b1a0))
* document TLS origination for https:// proxy requests ([1dede4e](https://github.com/mahmoudimus/MicroProxy/commit/1dede4e4620f2deaa46fac4235ed7f85715eb2a0))
* drop the in-flight list from the docs contribution guide ([aa7e58f](https://github.com/mahmoudimus/MicroProxy/commit/aa7e58f7ce13812bf03731baf17d0791a03a4b6a))
* link the README's gRPC claim to the grpcio interop tests ([f77acb6](https://github.com/mahmoudimus/MicroProxy/commit/f77acb6abfcfe6f2efe8aaebed8c206a321c7bb3))
* list the retry without SNI among the compatibility-mode differences ([7ac7470](https://github.com/mahmoudimus/MicroProxy/commit/7ac74704bf5a79805dd8acd5f4cb9326a8879a5d))
* **masque:** document CONNECT-UDP over HTTP/2 and HTTP/1.1 ([02a8046](https://github.com/mahmoudimus/MicroProxy/commit/02a804609e7491c58f902617c36314653bce02eb))
* measured comparison with Envoy, Go, Rust and Squid proxies; animated architecture page ([478d93e](https://github.com/mahmoudimus/MicroProxy/commit/478d93ed4966ac10dcb39d2f63e1939d7f012cf7))
* per-request TLS handshake timeout and retry backoff policies ([11abde1](https://github.com/mahmoudimus/MicroProxy/commit/11abde1504aeb0307fad0b796f8a15fe2c1e7a79))
* publish a measured comparison with Envoy, Go, Rust and Squid proxies ([460d5db](https://github.com/mahmoudimus/MicroProxy/commit/460d5db13ce5397eaeda58fcfe626f4ee6fb9318))
* split the README into a documentation site ([48ca28a](https://github.com/mahmoudimus/MicroProxy/commit/48ca28aef552a6970bbda96c1fcc5d5712339efa))

## [0.2.0](https://github.com/mahmoudimus/MicroProxy/compare/v0.1.1...v0.2.0) (2026-10-12)


### ⚠ BREAKING CHANGES

* **extras:** ActivityLogger no longer takes a Clock nor exposes formatLogEntry and getFullUrl; lines are written when the exchange ends rather than when the response head is sent.

### Features

* add HTTP/3 options to the bootstrap and properties ([762408b](https://github.com/mahmoudimus/MicroProxy/commit/762408b7b8ac0b0afc337d9a9f00e12c2396cbb2))
* admin listener, readiness and drain ([fe6a9c6](https://github.com/mahmoudimus/MicroProxy/commit/fe6a9c6f703ff3aafe4290c270207e16761cc85c))
* ClientHello inspection, SNI host rules, transparent HTTPS, ALPN mirroring and reverse mode ([e6fbb1a](https://github.com/mahmoudimus/MicroProxy/commit/e6fbb1afdcab2e4823c45df4b0ae748069b901ce))
* content views with schema-less protobuf and gRPC decoding ([ba65b61](https://github.com/mahmoudimus/MicroProxy/commit/ba65b61d8bcaae9d4884fbe11ba4cd92b4a174bb))
* **contentviews:** show DNS messages as dig does ([190274f](https://github.com/mahmoudimus/MicroProxy/commit/190274ff3759bfc4f77e50b9f3d77156243beb0b))
* **core:** add ScriptCallObserver, which sees every call into a script ([b6a91e5](https://github.com/mahmoudimus/MicroProxy/commit/b6a91e5581e863f4af43a63e1c3181f0b6fb3f1c))
* **core:** add server states, drain with Envoy's strategies, a drain time and a health check ([1b908ac](https://github.com/mahmoudimus/MicroProxy/commit/1b908acdd935aa63e2313d1ac0f00dc77848a02f))
* **core:** count bytes to and from clusters, and HTTP/3 clients' bytes ([4213928](https://github.com/mahmoudimus/MicroProxy/commit/4213928726565eeaa54d87bad4d77417087a82f1))
* **core:** count chained proxies' failovers and backoffs, and those backing off ([6aca5d2](https://github.com/mahmoudimus/MicroProxy/commit/6aca5d2df87a111b5c503d4262f938bd462c51ca))
* **core:** count CONNECT-UDP flows, their datagrams, capsules and refusals, and the UDP hooks ([71416b4](https://github.com/mahmoudimus/MicroProxy/commit/71416b40c2a81c9d9aca1ed8c7c182ce5fac719b))
* **core:** count HTTP/2 codec events both ways under Envoy's http2 names ([89f3147](https://github.com/mahmoudimus/MicroProxy/commit/89f31470fa7e083ccf0f3b99f5d0278f05e70887))
* **core:** count HTTP/3 codec events, early data, Alt-Svc origins and TCP fallbacks ([205f6c9](https://github.com/mahmoudimus/MicroProxy/commit/205f6c9284c32459ced891297f09892cef8ac8bb))
* **core:** count QUIC connections by scope as they close, and write their qlog ([11634a5](https://github.com/mahmoudimus/MicroProxy/commit/11634a50c12840a6d42d641c3bedd3bdd618118e))
* **core:** count requests, connections and clusters under Envoy's stat names ([30a52ae](https://github.com/mahmoudimus/MicroProxy/commit/30a52ae1c038f7ba06ad31c27467939e94261f31))
* **core:** count SOCKS clients by version, refused authentication and replies by code ([b0c2e7e](https://github.com/mahmoudimus/MicroProxy/commit/b0c2e7ea914e3c6dd8ca2354b0b24fdbf7ca541f))
* **core:** count SOCKS clients' tunnels as a kind of their own ([f7bb3e9](https://github.com/mahmoudimus/MicroProxy/commit/f7bb3e9a8830947969a55857030a84a639424836))
* **core:** count the hooks' calls, errors, drops, rewrites and latency per family ([fe92c48](https://github.com/mahmoudimus/MicroProxy/commit/fe92c48c64ac977baf2257ec5ddb80a0f23325f7))
* **core:** count transparent QUIC flows, their drops by reason and relayed bytes ([2a9c8d2](https://github.com/mahmoudimus/MicroProxy/commit/2a9c8d2a363c697ceba443106f8cb5e6a1f9f27e))
* **core:** count tunnels by kind and WebSocket sessions, frames, messages and close codes ([05b9f9d](https://github.com/mahmoudimus/MicroProxy/commit/05b9f9d81f6095db6120c7271f75e8f5a4946250))
* **core:** describe an UpstreamProxyManager's proxies with their credentials masked ([29c06ad](https://github.com/mahmoudimus/MicroProxy/commit/29c06add6580d64de3992f26b9f36ffd5316e46c))
* **core:** give each exchange a failure, Envoy-style response flags and details ([a628b6a](https://github.com/mahmoudimus/MicroProxy/commit/a628b6afd3461bcd8ceb494ab151c65eef40b4c7))
* **core:** let an exchange's trace start spans of the proxy's own work ([fbb179b](https://github.com/mahmoudimus/MicroProxy/commit/fbb179bcec671a5f7aacfe9b3b65848a81b39382))
* **core:** record each exchange, tunnel and flow when it ends ([6dbae5e](https://github.com/mahmoudimus/MicroProxy/commit/6dbae5ecf31015026a81ac122e617f8f44695ef8))
* **core:** resolve per-protocol, hook and chained-proxy stats once per proxy ([18eadb2](https://github.com/mahmoudimus/MicroProxy/commit/18eadb218d4c4de44ceb80456874eeb71e88267e))
* **core:** serve Envoy's admin API on a listener of its own ([49ecbb5](https://github.com/mahmoudimus/MicroProxy/commit/49ecbb502883c852ffbbe1c4c315073536f6bb0a))
* **core:** total each exchange's script calls, and log them with %MP_SCRIPT_*% ([fdfd36c](https://github.com/mahmoudimus/MicroProxy/commit/fdfd36c259b263ac965adc1b4f62f2c39919fe72))
* **dns:** encode DNS messages and read them through a public view ([1b2e81d](https://github.com/mahmoudimus/MicroProxy/commit/1b2e81d037e08a8d49b12c9a2a8676664df29229))
* **extras:** add Envoy-style access-log filters with a compact syntax ([9acaac7](https://github.com/mahmoudimus/MicroProxy/commit/9acaac7946f8596143318a8746cf4099403df385))
* **extras:** compute JA3 and JA4 fingerprints of a ClientHello ([5029b30](https://github.com/mahmoudimus/MicroProxy/commit/5029b30256fcb84e6644e910efc2a7b4e8ee989c))
* **extras:** flag requests the concurrency limiter refuses as rate limited ([0257b39](https://github.com/mahmoudimus/MicroProxy/commit/0257b399a32b4beb0a0ade209dc550ca8589e588))
* **extras:** parse Envoy-compatible access-log format strings once ([40241ed](https://github.com/mahmoudimus/MicroProxy/commit/40241eddae9ed18fbb58aecd8462b639d2331e1b))
* **extras:** register the concurrency limiter's state as stats ([5ff1921](https://github.com/mahmoudimus/MicroProxy/commit/5ff1921bae037d9d6ad3d0e45a7e5ca02d5048f6))
* **extras:** show response flags and details in HttpLogger lines ([7b84f54](https://github.com/mahmoudimus/MicroProxy/commit/7b84f54419fb7ae865e14f026cc7eae5d2904496))
* **extras:** write access logs per finished exchange through the new formatter ([1b4d37b](https://github.com/mahmoudimus/MicroProxy/commit/1b4d37bd5d4968ffb3504b0d802f0bdb3cf3a78b))
* forward a client's absolute-form requests inside a session to the session's server ([d00811a](https://github.com/mahmoudimus/MicroProxy/commit/d00811a3b0bf7d2cc9b55323918584054132e4b8))
* forward a CONNECT inside a plain HTTP session to the HTTP proxy ([0bb2528](https://github.com/mahmoudimus/MicroProxy/commit/0bb2528185b33f9ebe07928dfab86eedc1e3ce99))
* forward a CONNECT inside an intercepted session to the intercepted server ([4785380](https://github.com/mahmoudimus/MicroProxy/commit/47853800777f3346250ff13116336e32aa7f1769))
* forward CONNECT inside an intercepted session to the intercepted HTTPS proxy ([df917ee](https://github.com/mahmoudimus/MicroProxy/commit/df917eeedc2fa5a6067ce0ef6351435e7981a605))
* forward proxy requests inside sessions to the proxy the client chose ([0a672c5](https://github.com/mahmoudimus/MicroProxy/commit/0a672c5fbdf77d52a5480ee57e637eb7b3cfe122))
* HTTP/2 and HTTP/3 frame interception, with Starlark on_frame and an http3-codec module ([ff6de8d](https://github.com/mahmoudimus/MicroProxy/commit/ff6de8d606d05646a207c714064967e4a3940185))
* HTTP/3 forward-proxy listener, CONNECT, WebSockets and MASQUE CONNECT-UDP over HTTP/3 ([4467192](https://github.com/mahmoudimus/MicroProxy/commit/44671929388767976f9334245560a30655bcd11d))
* **http3:** answer 421 for other hosts on intercepted HTTP/3 connections ([a9edf4b](https://github.com/mahmoudimus/MicroProxy/commit/a9edf4b413f4610dfccf4a6b05b29c8ed41c2cc0))
* **http3:** choose the congestion controller of the proxy's QUIC connections ([3e73d48](https://github.com/mahmoudimus/MicroProxy/commit/3e73d4833c11f4d0c349b8fb22d5f7dfaf059a76))
* **http3:** resume clients' QUIC sessions, and take 0-RTT with --http3-0rtt ([c60292a](https://github.com/mahmoudimus/MicroProxy/commit/c60292abc7ed2cce9ffacd4667341f1cb9358673))
* **http3:** resume sessions with servers and send safe requests as 0-RTT data ([f296349](https://github.com/mahmoudimus/MicroProxy/commit/f296349ffcbbfd4275bf32a7758cf18c8d6c12a0))
* **http3:** serve HTTP/3 next to a forward proxy's TLS listener ([a8a24d4](https://github.com/mahmoudimus/MicroProxy/commit/a8a24d4c4021f7e83c12262a972429b74a0a15c3))
* **http3:** serve HTTP/3 to clients of a reverse proxy ([103cb9c](https://github.com/mahmoudimus/MicroProxy/commit/103cb9cf0cb83871ab794a6a8cfc87a5e2cfa863))
* **http3:** speak HTTP/3 to servers known to support it ([7a46b25](https://github.com/mahmoudimus/MicroProxy/commit/7a46b2565f7d0367a112c16f484dc25df797e6af))
* **http3:** tunnel CONNECT over HTTP/3 request streams ([c06565d](https://github.com/mahmoudimus/MicroProxy/commit/c06565ddf5a02b8328c36022592a10745c7820db))
* **http3:** WebSockets over HTTP/3 with extended CONNECT (RFC 9220) ([d96dee2](https://github.com/mahmoudimus/MicroProxy/commit/d96dee285d8d0a2e2c3e8ea0c5f7ad3bc1e4df48))
* **http3:** WebSockets to HTTP/3 servers that enable extended CONNECT ([d992165](https://github.com/mahmoudimus/MicroProxy/commit/d992165d24f926f0dbe8efd761c853a21dfe38e1))
* intercept TLS that does not carry HTTP and relay it through the TCP hooks ([a5846cb](https://github.com/mahmoudimus/MicroProxy/commit/a5846cb940e835103bb0bdf9c07a18613eafd638))
* join WebSocket messages and read through permessage-deflate ([aaacf2a](https://github.com/mahmoudimus/MicroProxy/commit/aaacf2a16a9c932f295009a0d4574455ac1b559d))
* **launcher:** add --access-log, --access-log-format, --access-log-json and --access-log-filter ([2970289](https://github.com/mahmoudimus/MicroProxy/commit/29702890fa751bc28998e128dd9a85444657aa2f))
* **launcher:** add --admin-port, --admin-address, --admin-token, --drain-time, --drain-strategy and the health-check flags ([de9b21d](https://github.com/mahmoudimus/MicroProxy/commit/de9b21d029c1bf950da3e0d03aa6a25d894dbecc))
* **launcher:** add --log-http-view and --proto-descriptors ([a89f890](https://github.com/mahmoudimus/MicroProxy/commit/a89f8903140a971438e05ae1cd3d3349e8ab3356))
* **launcher:** add --masque-intercept-quic and --masque-quic-ports ([ce4a921](https://github.com/mahmoudimus/MicroProxy/commit/ce4a921d4837063d6108e047a737d0402ff9fa96))
* **launcher:** add --metrics, --statsd, --dogstatsd, --stats-prefix and cluster bounds ([dabe823](https://github.com/mahmoudimus/MicroProxy/commit/dabe82384fc7f028bf77ba1602186a9578d53ee2))
* **launcher:** add --mode socks5 and --socks ([cea1512](https://github.com/mahmoudimus/MicroProxy/commit/cea151245df28668edcf0ad42a7e2dcd56cc7165))
* **launcher:** add --qlog-dir and --qlog-max-files for per-connection qlog files ([95c0686](https://github.com/mahmoudimus/MicroProxy/commit/95c06861e926b62b2cf1ba9417990f98472d7cca))
* **launcher:** add --quic-congestion cubic|newreno|bbr ([2fb5f71](https://github.com/mahmoudimus/MicroProxy/commit/2fb5f71ebebd673f60100522e942681c1b495778))
* **launcher:** add --quic-hosts ([293a7ae](https://github.com/mahmoudimus/MicroProxy/commit/293a7ae10cb404e9fd521436d32774833a88d8af))
* **launcher:** add --script-max-steps, --script-max-time, --script-max-alloc and --script-name ([ee311d6](https://github.com/mahmoudimus/MicroProxy/commit/ee311d6e868dff333f4132b73efcfec0722a3261))
* **launcher:** add --transparent-quic-port, its relay idle timeout and --http3-retry ([dcc7175](https://github.com/mahmoudimus/MicroProxy/commit/dcc7175125a128fed49ceac7180ca63731cca5bb))
* **launcher:** add the CONNECT-UDP template, idle timeout and flow limits ([79d2fa2](https://github.com/mahmoudimus/MicroProxy/commit/79d2fa2766b20de345df0ef703c58686af3d6e79))
* **launcher:** add the HTTP/3 flags and a TLS listener from a key store ([b010126](https://github.com/mahmoudimus/MicroProxy/commit/b010126c02d5a1616bb49d2009baa7185a6b68ae))
* live HTTP/3 in the proxy: reverse-mode h3, upstream h3 and live frame interception ([0e7121f](https://github.com/mahmoudimus/MicroProxy/commit/0e7121fa9750055bd14531efc531097170c8f668))
* **masque:** decide on QUIC inside CONNECT-UDP flows as on transparent QUIC ([a8520d3](https://github.com/mahmoudimus/MicroProxy/commit/a8520d351ab9dfa6d4425dafa1839cbee0d6a50b))
* **masque:** proxy UDP with CONNECT-UDP over HTTP/3 (RFC 9298) ([b03bf8c](https://github.com/mahmoudimus/MicroProxy/commit/b03bf8ccf0175d5205c7fe85024892df88321406))
* message framing for QUIC stream hooks, with DNS and protobuf decoders ([e5e06cc](https://github.com/mahmoudimus/MicroProxy/commit/e5e06ccf60b152464ad1679c7b572806ac2e32a5))
* metrics registry with Envoy-style stats, Prometheus and statsd ([f4b51f6](https://github.com/mahmoudimus/MicroProxy/commit/f4b51f65ddf77019b836f92751623e2f1e590597))
* mitmproxy-style addons, flow filters, HAR export and replay ([efccd57](https://github.com/mahmoudimus/MicroProxy/commit/efccd57bc2962f80787c83d2e310051424e071aa))
* name HTTP/3 in HttpVersion and FlowContext ([bfb4255](https://github.com/mahmoudimus/MicroProxy/commit/bfb4255a2384ccdf467c750bda1797795c3a3003))
* open CONNECT tunnels on HTTP/2 connections to servers ([6d3b269](https://github.com/mahmoudimus/MicroProxy/commit/6d3b269def3d4d7fba14c652033661b471d43c33))
* OpenTelemetry traces, metrics and logs over OTLP, with no dependencies ([9e72395](https://github.com/mahmoudimus/MicroProxy/commit/9e72395987aa002af4e15343297e84ce20cd7b2a))
* **otel:** add a microproxy-otel module with W3C, B3 and Jaeger propagation and samplers ([4394758](https://github.com/mahmoudimus/MicroProxy/commit/4394758701a6d63769e17f12204de8cca1b104ac))
* **otel:** encode OTLP traces, metrics and logs as protobuf and JSON ([01369ea](https://github.com/mahmoudimus/MicroProxy/commit/01369ea7c01d60f8921b1c96b6c5f4a858aedbad))
* **otel:** export the spans an exchange's trace starts as its INTERNAL children ([0623fe2](https://github.com/mahmoudimus/MicroProxy/commit/0623fe27fe7ad0fa72f1d2b1b28552c5ef5f94d3))
* **otel:** trace exchanges and export spans, metrics and access logs over OTLP/HTTP ([9824ee7](https://github.com/mahmoudimus/MicroProxy/commit/9824ee70377b632bc472180d0c1487cd3de7156d))
* **otel:** turn OpenTelemetry on from the launcher ([28485a7](https://github.com/mahmoudimus/MicroProxy/commit/28485a779d55b7d02310ae63c54d8ac4b6490190))
* per-exchange failures, Envoy response flags and Envoy-compatible access logs ([9cb1d71](https://github.com/mahmoudimus/MicroProxy/commit/9cb1d71abf852441bbe35315bc0d14bc9f23e467))
* per-protocol and hook stats, QUIC connection stats and qlog ([9410b1d](https://github.com/mahmoudimus/MicroProxy/commit/9410b1d021e90affd1f17dc1cf7a72f6c3dcd399))
* permessage-deflate codec for WebSocket relays ([b066198](https://github.com/mahmoudimus/MicroProxy/commit/b066198b95a590004c17d671fc744da8fd2a3684))
* **proxy:** keep QUIC flows going when their clients move ([405b142](https://github.com/mahmoudimus/MicroProxy/commit/405b142bb2c0e02e514afd6cd3e9224849e38982))
* **quic-tls:** NewSessionTicket, PSK resumption and 0-RTT with an anti-replay policy ([278a5c5](https://github.com/mahmoudimus/MicroProxy/commit/278a5c57fd084b7e5d04b8e5d4c5a69a84b75ec6))
* **quic-tls:** PSK binder, early traffic secret and resumption PSK in the key schedule ([082df7b](https://github.com/mahmoudimus/MicroProxy/commit/082df7b547efe9edba5e9e16bd432cae0d310354))
* **quic-tls:** stateless ticketer with rotating AES-GCM keys, and a client ticket cache ([36ea414](https://github.com/mahmoudimus/MicroProxy/commit/36ea4143cdc5a47fd22b164076ef2f3ba5939f97))
* **quic:** 0-RTT packets, remembered transport parameters and NEW_TOKEN ([97081d0](https://github.com/mahmoudimus/MicroProxy/commit/97081d0a93ec879baa52efc6fa7d55d699be3294))
* **quic:** add a virtual-thread I/O runtime and blocking connection and stream API ([d7375ea](https://github.com/mahmoudimus/MicroProxy/commit/d7375ea80d171f1056c8b028deffde832f1e20ec))
* **quic:** add ACK frequency state ([b970171](https://github.com/mahmoudimus/MicroProxy/commit/b97017179e870df6548227a580ca7ff3deddf97f))
* **quic:** add connection ID generation, issuance and retirement ([01e6278](https://github.com/mahmoudimus/MicroProxy/commit/01e6278e39d07c7882b4de19c9a2ddf5c18eef0a))
* **quic:** add connection timer table ([a11f52e](https://github.com/mahmoudimus/MicroProxy/commit/a11f52ee4666a493b9debf5412d13ea83a701421))
* **quic:** add DPLPMTUD path MTU discovery with black hole detection ([e285b51](https://github.com/mahmoudimus/MicroProxy/commit/e285b51f982d59046512d1a22c293f35503a63a0))
* **quic:** add every RFC 9000 frame, DATAGRAM and ACK frequency, with budgeted encoders and a validating decoder ([b75fdb3](https://github.com/mahmoudimus/MicroProxy/commit/b75fdb3613a68e589f95e10d0a07429d1aaf211c))
* **quic:** add packet and header protection keys, Initial keys per version, key updates and Retry integrity ([b5b4c6d](https://github.com/mahmoudimus/MicroProxy/commit/b5b4c6d680f9ede47c1e0ce96815af63d7056c75))
* **quic:** add packet headers, partial decoding, coalesced datagrams, packet numbers and packet protection ([134bca5](https://github.com/mahmoudimus/MicroProxy/commit/134bca5ad819d2d70dd917cae2b3b7170f25e029))
* **quic:** add packet number spaces, sent-packet tracking and ACK generation ([df4f6c5](https://github.com/mahmoudimus/MicroProxy/commit/df4f6c59db715af4dad613214267a62d0b240ea6))
* **quic:** add QuicInterceptor, hooks for the streams and datagrams of intercepted QUIC ([a679839](https://github.com/mahmoudimus/MicroProxy/commit/a67983941f0ff002d3eaea86bff1364c97f69cfe))
* **quic:** add range set, stream reassembly and send buffer ([91c3f79](https://github.com/mahmoudimus/MicroProxy/commit/91c3f7917126fd1011c945fb349bf063709a1c6d))
* **quic:** add RFC 9002 loss detection, PTO and persistent congestion ([d7ed16b](https://github.com/mahmoudimus/MicroProxy/commit/d7ed16baeba26291c623267436531608c4061a04))
* **quic:** add RTT estimator and NewReno and CUBIC congestion control ([322e13e](https://github.com/mahmoudimus/MicroProxy/commit/322e13e0519c01522165c150da153656382970f2))
* **quic:** add sealed Retry and NEW_TOKEN address validation tokens ([7ac891e](https://github.com/mahmoudimus/MicroProxy/commit/7ac891e4d4a67c1eac07c3537addbabdd916a705))
* **quic:** add streams with state machines, flow control and priorities ([c5709e9](https://github.com/mahmoudimus/MicroProxy/commit/c5709e9030cbb98bb61af57aab924780cf36af05))
* **quic:** add the BBR congestion controller, ported from quinn ([18aa3d6](https://github.com/mahmoudimus/MicroProxy/commit/18aa3d6f109d6d05dabf6e5e01667ba6afa152b4))
* **quic:** add the encryption levels, cipher suites, secrets and errors the handshake and packet protection share ([de03391](https://github.com/mahmoudimus/MicroProxy/commit/de0339145c362e1a01714d73ff7d9ef040afafc8))
* **quic:** add the sans-I/O connection state machine ([2063061](https://github.com/mahmoudimus/MicroProxy/commit/20630616e95ecfa16e7abba6047b19176c58c251))
* **quic:** add the sans-I/O endpoint with Retry, Version Negotiation and stateless resets ([1934f90](https://github.com/mahmoudimus/MicroProxy/commit/1934f90ab6dbc1581d0f4ea3ccdec38fc4223b9e))
* **quic:** add the TLS 1.3 codec, handshake messages and extension payloads, ported from rustls ([f9188fc](https://github.com/mahmoudimus/MicroProxy/commit/f9188fce66f58fad4a2e3c4dd78b59bd3acbcdfa))
* **quic:** add the TLS 1.3 key schedule, transcript, key exchange and signatures, checked against RFC 8448 ([8c8b082](https://github.com/mahmoudimus/MicroProxy/commit/8c8b0824d3899469ea4818ef075b115366809aed))
* **quic:** add the TLS session for QUIC with its client and server handshakes ([330965e](https://github.com/mahmoudimus/MicroProxy/commit/330965e8b93ae819a373a46ccbd8ced6738bbebd))
* **quic:** add token-bucket pacer and injectable nanosecond clock ([0b3807f](https://github.com/mahmoudimus/MicroProxy/commit/0b3807fb8f3bc13cadec23709871ba5a5ad02069))
* **quic:** add transport parameters with per-role validation, GREASE and version information ([810cc44](https://github.com/mahmoudimus/MicroProxy/commit/810cc44c38fb81032755c6e9bbc843fece520e1d))
* **quic:** add transport, endpoint, server and client configuration ([555e811](https://github.com/mahmoudimus/MicroProxy/commit/555e811c321d365a8d7e8ee3ef61c7295deaabd1))
* **quic:** add variable-length integers, connection IDs, versions 1 and 2, and stateless reset tokens ([0c68ac3](https://github.com/mahmoudimus/MicroProxy/commit/0c68ac3dd73f5733dadd75e7b7126455a074538c))
* **quic:** BBR congestion control ([6ab0cc6](https://github.com/mahmoudimus/MicroProxy/commit/6ab0cc6b75e93c9edcf155195a5c53fd5032b781))
* **quic:** carry a bandwidth estimate in ControllerMetrics ([46fa687](https://github.com/mahmoudimus/MicroProxy/commit/46fa687e6bd35b85f7279ed580d51d98ef406f15))
* **quic:** connection migration, path validation and preferred address ([defede0](https://github.com/mahmoudimus/MicroProxy/commit/defede0ff54fffbcbf23e40dfe6c7ed8e5207bc8))
* **quic:** connections, endpoints, a blocking stream API and aioquic interop ([2d5278f](https://github.com/mahmoudimus/MicroProxy/commit/2d5278fc481ee6f3182b6485fd81309b1a60e43f))
* **quic:** cut stream bytes into messages with framers ([cd5aaa0](https://github.com/mahmoudimus/MicroProxy/commit/cd5aaa0e4dbb1d8337ca253d1c6d36e7eb87c6e7))
* **quic:** expose connection statistics, endpoint counts and a connection observer ([09e635f](https://github.com/mahmoudimus/MicroProxy/commit/09e635f34ff2a6079853decd50fa85770b193509))
* **quic:** expose the ClientHello random for key logging ([e2ede1f](https://github.com/mahmoudimus/MicroProxy/commit/e2ede1f385845d1cd3c111070544d9aba915c5ea))
* **quic:** follow migrating clients, probe new paths, preferred address ([074e325](https://github.com/mahmoudimus/MicroProxy/commit/074e325ff9ad3260f1ec869a4c7fb62cb7381847))
* **quic:** leave the packet builder unchanged when a header does not fit ([aef4669](https://github.com/mahmoudimus/MicroProxy/commit/aef4669077cbd0c6f012557d68505e63af732149))
* **quic:** let a congestion controller set the pacing rate ([5da50e6](https://github.com/mahmoudimus/MicroProxy/commit/5da50e6294c705be5e0761696ab18ce2e4a7fd08))
* **quic:** let a server filter the datagrams no connection claims ([50bb7d9](https://github.com/mahmoudimus/MicroProxy/commit/50bb7d9e1f1640d164cac7ac410b04f01a2d62ac))
* **quic:** let an endpoint take its randomness from EndpointConfig ([0f6a817](https://github.com/mahmoudimus/MicroProxy/commit/0f6a8174844e0583f079f06eac4794eb187631c9))
* **quic:** migrate client connections to new sockets ([88ec345](https://github.com/mahmoudimus/MicroProxy/commit/88ec345cf6bfad0bb6e6e3c2ccbed63267d69fa7))
* **quic:** packets, frames, transport parameters and packet protection ([b7016f9](https://github.com/mahmoudimus/MicroProxy/commit/b7016f94ec5e462ec7663905a88095f38bb77cd1))
* **quic:** port quinn's BBR max filter and bandwidth estimator ([2c96c0e](https://github.com/mahmoudimus/MicroProxy/commit/2c96c0e7704b3cf723840745f35ec058a4033a8a))
* **quic:** rebind a client connection without probing the new path ([5ca6be4](https://github.com/mahmoudimus/MicroProxy/commit/5ca6be4b745ed8612cd0327a77b22484def03e4c))
* **quic:** report the anti-amplification budget ([b15aa78](https://github.com/mahmoudimus/MicroProxy/commit/b15aa7824540bff1518230f8978dbbe21cbe2dd7))
* **quic:** report the key exchange group of a connection ([063bf85](https://github.com/mahmoudimus/MicroProxy/commit/063bf8549e0cbeeee62881ec6d3051066ed7710e))
* **quic:** resumption and 0-RTT in the blocking API ([cfe8529](https://github.com/mahmoudimus/MicroProxy/commit/cfe8529b102fa843d51054589635cfe637b62eeb))
* **quic:** sample the delivery rate per packet ([a49eecd](https://github.com/mahmoudimus/MicroProxy/commit/a49eecda5f6f3dd4e5ef5781468de17d169149f6))
* **quic:** session resumption, 0-RTT and NEW_TOKEN, in the QUIC module and the proxy ([85b4296](https://github.com/mahmoudimus/MicroProxy/commit/85b429671a9116e86f04d31a5709926e5d6f889b))
* **quic:** show intercepted QUIC streams to hooks as whole messages ([989446b](https://github.com/mahmoudimus/MicroProxy/commit/989446b89d190ee2ba2ae91dc159bf3d21bff3fd))
* **quic:** streams, flow control, loss recovery and congestion control ([5dbd2f5](https://github.com/mahmoudimus/MicroProxy/commit/5dbd2f5eda91b489293d9a674d42b4a4ec19e4ec))
* **quic:** TLS 1.3 handshake for QUIC, client and server ([c88063c](https://github.com/mahmoudimus/MicroProxy/commit/c88063c3389f90c4209d8e7d49dcba9a8a870d75))
* **quic:** unbound servers, per-connection configurations and awaitStopped ([3d5c70c](https://github.com/mahmoudimus/MicroProxy/commit/3d5c70c628b97ed1daaed12b8d7a2cdcae522680))
* raw TCP hooks and TLS interception for non-HTTP protocols ([a9dd6bb](https://github.com/mahmoudimus/MicroProxy/commit/a9dd6bbe3e3d41fed01028484c3eb82250f81844))
* relay tcp_hosts as raw TCP even when they look like HTTP ([d822f6d](https://github.com/mahmoudimus/MicroProxy/commit/d822f6dded67cc2bb7f94ceabce6f3ddbdaef9eb))
* serve SOCKS5 and SOCKS4a clients ([466055a](https://github.com/mahmoudimus/MicroProxy/commit/466055ac0e757556d6b7b9241e89e1db6a64c627))
* SOCKS5 and SOCKS4a server ([f149dbe](https://github.com/mahmoudimus/MicroProxy/commit/f149dbe9ced9d5d50ae1ddf2c5710607b69001b8))
* **starlark:** add on_quic_start, on_quic_stream_data, on_quic_datagram and on_quic_end ([ad80688](https://github.com/mahmoudimus/MicroProxy/commit/ad80688055c9a2cc6f021efd4b1c0c7b71d61a3d))
* **starlark:** add on_udp_start, on_udp_message and on_udp_end ([810b88c](https://github.com/mahmoudimus/MicroProxy/commit/810b88c4ef29af0365bca5c9ca594fca0b858b0b))
* **starlark:** count calls into scripts under hooks.starlark ([cf8bf43](https://github.com/mahmoudimus/MicroProxy/commit/cf8bf43a48fab541890ba7b37c9e3b4b15cd98e7))
* **starlark:** count the bytes of the values a call creates, against a budget ([d9e2758](https://github.com/mahmoudimus/MicroProxy/commit/d9e2758377e57e78bc6ac69f58223b978682eac7))
* **starlark:** count what the re, base64, digest, codecs, url, protobuf, grpc and dns builtins make ([76c6e2f](https://github.com/mahmoudimus/MicroProxy/commit/76c6e2f79f6c0f6aa36081b18b675126174e1bf1))
* **starlark:** ctx.forwarded_via names the intercepted proxy a request goes through ([d0ec163](https://github.com/mahmoudimus/MicroProxy/commit/d0ec1635a48f529d6832fcee153fe1c8d75d7923))
* **starlark:** ctx.socks_version tells SOCKS clients apart ([bba5a7a](https://github.com/mahmoudimus/MicroProxy/commit/bba5a7a72b44fc39b9678595622cdfcd5aec9fa1))
* **starlark:** expose ctx.failure, ctx.response_flags and ctx.response_code_details ([223e08e](https://github.com/mahmoudimus/MicroProxy/commit/223e08ec0bcd338d972e247947857214e9cb63da))
* **starlark:** give regular expressions and pbkdf2 the call's nanosecond deadline ([db9eeea](https://github.com/mahmoudimus/MicroProxy/commit/db9eeea6985ad1fef963023b09f5a3ac8ea56aa4))
* **starlark:** give scripts a stats module of bounded script.&lt;name&gt; metrics ([5c07b57](https://github.com/mahmoudimus/MicroProxy/commit/5c07b570cfece17ce2c0bd3d13529bdd7fa5c698))
* **starlark:** measure each hook call per script and hook, with a memory budget ([a254140](https://github.com/mahmoudimus/MicroProxy/commit/a254140d5b97fd09872af9fd85066e42743a3039))
* **starlark:** on_quic_message, a dns module and framers in scripts ([ade6b31](https://github.com/mahmoudimus/MicroProxy/commit/ade6b310955e55c0cec573ba5d17852c31fe7a20))
* **starlark:** on_tcp_start, on_tcp_message and on_tcp_end ([1084730](https://github.com/mahmoudimus/MicroProxy/commit/10847307dd7f2564ae95522fcd22fdae33681ba4))
* **starlark:** on_websocket_message and websocket_message() ([4fe4da1](https://github.com/mahmoudimus/MicroProxy/commit/4fe4da16dfabcd3f65449a9e321b40af30c8e02f))
* **starlark:** per-hook execution metrics, memory/time/step budgets and hook spans ([db64329](https://github.com/mahmoudimus/MicroProxy/commit/db643299dcd9d30425a4727345998b750f1df18a))
* **starlark:** protobuf and grpc modules ([09978e9](https://github.com/mahmoudimus/MicroProxy/commit/09978e9676ceb06971f9b0b94d38ff369098b963))
* **starlark:** show scripts the exchange's trace, and let them add to its span ([b87609e](https://github.com/mahmoudimus/MicroProxy/commit/b87609e75ab352b28ec8882f13435f3c66ace4c1))
* **starlark:** tell early data with ctx.early_data ([1f57bf6](https://github.com/mahmoudimus/MicroProxy/commit/1f57bf6696bc3c4fe4d74d8a4aa7ce3f4cc75c7c))
* **starlark:** tell transparent QUIC flows with ctx.transparent_quic ([e369968](https://github.com/mahmoudimus/MicroProxy/commit/e369968dd895791570c71dec9f6a28d7ddf64404))
* **starlark:** trace each hook call as a span of its exchange ([37edff5](https://github.com/mahmoudimus/MicroProxy/commit/37edff51bc114426f8603ff3a80a797c1ed436ec))
* **stats:** add a registry of Envoy-named metrics and their Prometheus exposition ([7815e3e](https://github.com/mahmoudimus/MicroProxy/commit/7815e3e96a26a05810abd349e14d95e6932c2b67))
* **stats:** count framed QUIC messages, the message hook and framing errors ([50ef2e0](https://github.com/mahmoudimus/MicroProxy/commit/50ef2e02fd67adc6e3b02a29d5146a486176e1b6))
* **stats:** count QUIC migrations, NAT rebindings and failed path validations ([d6c8aef](https://github.com/mahmoudimus/MicroProxy/commit/d6c8aef0a86457b6917a76cab3894dcc316bda72))
* **stats:** extract the per-protocol stats' tags and add microsecond buckets ([5dff377](https://github.com/mahmoudimus/MicroProxy/commit/5dff377cb740f28dee95d47a1be914a9f4585968))
* **stats:** push metrics to statsd and DogStatsD from a virtual thread ([01a8442](https://github.com/mahmoudimus/MicroProxy/commit/01a8442567f68142b7493c57519a800d07349e6c))
* **stats:** render only the metrics a predicate accepts, and tell used ones ([c5c7b34](https://github.com/mahmoudimus/MicroProxy/commit/c5c7b34f68f21aafc29d88482c4181935e2bfff4))
* **stats:** tag script hook stats with the script, the hook and the exhausted budget ([c9a08b2](https://github.com/mahmoudimus/MicroProxy/commit/c9a08b25fc48eee61843c0197ead64ac9659656a))
* stream hooks for non-HTTP/3 QUIC, and interception of QUIC inside MASQUE flows ([b7dad57](https://github.com/mahmoudimus/MicroProxy/commit/b7dad57267de3fef15a5c6ff74d0440d3c7133ee))
* TCP stream hooks for raw tunnels ([6a3d592](https://github.com/mahmoudimus/MicroProxy/commit/6a3d59286e12bbd52813108f75bb1682db9d5cae))
* **tls:** hand key material and trust managers to TLS stacks other than the JDK's ([c9e8f7d](https://github.com/mahmoudimus/MicroProxy/commit/c9e8f7d39cbdce76047c2457dbd3643f41fc7ee6))
* **trace:** add a FlowTracer hook for distributed tracing of exchanges and flows ([c9f93af](https://github.com/mahmoudimus/MicroProxy/commit/c9f93af0549d109384e598be68af09ec3786061a))
* transparent QUIC/HTTP/3 interception on UDP 443 ([57d2781](https://github.com/mahmoudimus/MicroProxy/commit/57d2781db28934f4c8054819b06819ed54ca9940))
* **transparent:** intercept or relay QUIC redirected to a transparent UDP port ([79e7335](https://github.com/mahmoudimus/MicroProxy/commit/79e73350fa3dfae7a66def7deb90c0eeb5235aaa))
* **transparent:** intercept QUIC that is not HTTP/3 stream by stream ([6ee27e6](https://github.com/mahmoudimus/MicroProxy/commit/6ee27e6a942a8045ace557f2f9422fe92a0ca83e))
* **transparent:** read a QUIC client's ClientHello from its Initial packets ([2d3eb29](https://github.com/mahmoudimus/MicroProxy/commit/2d3eb29e66239d91cdb7330c594c5394a84b5ed4))
* **udp:** add UdpInterceptor, hooks for the datagrams of UDP flows ([a4612cc](https://github.com/mahmoudimus/MicroProxy/commit/a4612cca197d148610ed0b96ceb8cb82d6083386))
* WebSocket message hooks and permessage-deflate ([c927b69](https://github.com/mahmoudimus/MicroProxy/commit/c927b69b4ac1f28229e7679402a36c4e03600f8e))
* WebSocketMessage and the filterWebSocketMessage hooks ([2c3089b](https://github.com/mahmoudimus/MicroProxy/commit/2c3089b321983fd21862ab004094e74f6df0d5ed))


### Bug Fixes

* a TCP tunnel whose TLS closes whole after its client finished ends without an error ([e203abc](https://github.com/mahmoudimus/MicroProxy/commit/e203abcc196b495f7dd3296e77816d818d98f0a3))
* **core:** close the listeners before the state says DRAINING ([c374625](https://github.com/mahmoudimus/MicroProxy/commit/c3746256aa74786b456981f6998b03b79a78f7ad))
* **core:** count a frame interceptor's added frames as a rewrite, and keep qlog times from going negative ([70fa804](https://github.com/mahmoudimus/MicroProxy/commit/70fa80488ebb3d1d0bcf8830b258c83e946f521d))
* **core:** count SOCKS replies before sending them, and the RTT of every connection that completed its handshake ([25b1555](https://github.com/mahmoudimus/MicroProxy/commit/25b1555a602de9520e85a6e39d499e53ebe27636))
* **core:** end a request's active count only after the rest of it is counted ([6f2098f](https://github.com/mahmoudimus/MicroProxy/commit/6f2098fb7b76e30c93897c135c8915f6e5179519))
* **core:** end QUIC connections', tunnels' and CONNECT-UDP flows' active counts only after the rest of them is counted ([820801f](https://github.com/mahmoudimus/MicroProxy/commit/820801fcf76c0332721b3b9662f0dd1ca43ad313))
* **core:** keep a + in admin query parameters a plus ([f45e647](https://github.com/mahmoudimus/MicroProxy/commit/f45e647a1c3fac4db1232d0e6ab2b9495b488507))
* **core:** record misdirected HTTP/2 requests and client read timeouts ([b481048](https://github.com/mahmoudimus/MicroProxy/commit/b4810485167db1c8724415d2f969ea1c1e86ba34))
* **core:** record refused clients, relayed QUIC upstreams and resets that fail the server side ([1ff039b](https://github.com/mahmoudimus/MicroProxy/commit/1ff039b682d8c81d9eff89d4243f0fef349ed720))
* **core:** say stream_idle_timeout in the details of idle tunnels and UDP flows ([76d4140](https://github.com/mahmoudimus/MicroProxy/commit/76d4140ad989965b000d23ea98cea556d5a1a3be))
* **core:** wait for the acceptor when the listeners close ([d0088bf](https://github.com/mahmoudimus/MicroProxy/commit/d0088bfcd24314622275ea704505dbb2121c3a2b))
* **dns:** show IPv6 addresses in the short form ([45389f0](https://github.com/mahmoudimus/MicroProxy/commit/45389f033cc2cf337e05a8a27e37396dd15e89eb))
* forwarded tunnels read the ClientHello, as CONNECT tunnels do ([e823915](https://github.com/mahmoudimus/MicroProxy/commit/e823915f36353dfdb8b3b3cfa464f16dcb32e54d))
* HTTP/2 WebSocket and CONNECT stream gaps, plus interception of CONNECT streams ([7a87703](https://github.com/mahmoudimus/MicroProxy/commit/7a877036e3b5917c94e4115f57b56f62484b9366))
* **http3:** advertise the reverse proxy's HTTP/3 when stripping left no Alt-Svc ([6e77b5d](https://github.com/mahmoudimus/MicroProxy/commit/6e77b5daebd065cdf650390bee11ada351845cc5))
* **http3:** close with the connection error's code, and tell a reset response from a finished one ([67841ae](https://github.com/mahmoudimus/MicroProxy/commit/67841ae6be8a6c18ac91453a96a85a5e5fe25e1d))
* **http3:** count a client's reset before its stream's exchange learns of it ([958fead](https://github.com/mahmoudimus/MicroProxy/commit/958fead31cf4e5e7babcdb47f3e7fc66ede73186))
* **http3:** count a client's reset before its stream's exchange learns of it ([c61cf2d](https://github.com/mahmoudimus/MicroProxy/commit/c61cf2ded3eed7fc35f89b7b8b805d784db8473f))
* **http3:** share one anti-replay record among the proxy's QUIC servers ([2127782](https://github.com/mahmoudimus/MicroProxy/commit/2127782081ad7d3fe3c130689669ff38554fe367))
* **launcher:** show the default allocation budget, 256m ([1f99c36](https://github.com/mahmoudimus/MicroProxy/commit/1f99c36589959bef8ef2c1c615cc8e24e681ceed))
* mirror an HTTP/1.1-only client's ALPN when forwarding CONNECT ([1f38d8d](https://github.com/mahmoudimus/MicroProxy/commit/1f38d8d7358b455e694aefaf747701aae6e51190))
* **otel:** end a SERVER span no earlier than its CLIENT spans ([626fcbc](https://github.com/mahmoudimus/MicroProxy/commit/626fcbcfe4cb1b4ab39d749d2cf35ddbd36d14b1))
* **otel:** extract as OpenTelemetry's composite propagator does ([e964e7e](https://github.com/mahmoudimus/MicroProxy/commit/e964e7e0e024b829892d15bdc1fa325c1dc5d182))
* **otel:** take a CLIENT span's scheme and protocol from the real connection ([95db55c](https://github.com/mahmoudimus/MicroProxy/commit/95db55c39bf485b684d259c38e4dfdf4eea4a4a0))
* **quic:** close a connection relayed stream by stream with its client connection ([1aa4200](https://github.com/mahmoudimus/MicroProxy/commit/1aa420011cc4ddc9445a0031468d6aadc0dc3cf9))
* **quic:** contain unexpected exceptions to the connection that raised them ([e65b8dd](https://github.com/mahmoudimus/MicroProxy/commit/e65b8dd61be1d7b56720a3f4950a7efa8a6c522e))
* **quic:** document DeliveryRate's constructor, and give hasRetransmits its comment back ([4402c80](https://github.com/mahmoudimus/MicroProxy/commit/4402c8069a6cbd1de7f8e339a5654b278885bf19))
* **quic:** keep reporting a stream reset to later reads ([fefbdec](https://github.com/mahmoudimus/MicroProxy/commit/fefbdec3d49e6fcf8cea10d80c09aa57de2c665f))
* **quic:** leave a connection application limited when a poll runs out of data ([d57888f](https://github.com/mahmoudimus/MicroProxy/commit/d57888ffa0c6f3b2feacbadd6e5595df27b6c9dc))
* **quic:** let each stream's relay threads go when the stream ends ([91280f6](https://github.com/mahmoudimus/MicroProxy/commit/91280f6d51cd1e3311ba49405cceb6876b591e76))
* **quic:** let migrate wait for a probe already under way ([e5fccc5](https://github.com/mahmoudimus/MicroProxy/commit/e5fccc5971793d1478659c0d8788cc6f234a9ded))
* **quic:** make BBR follow the BBRv1 draft where quinn's port does not ([7b644aa](https://github.com/mahmoudimus/MicroProxy/commit/7b644aa28f4b82b82917baa8f3c4a639738dbb95))
* **quic:** probe for 1-RTT data sent before the handshake is confirmed ([7f3e19c](https://github.com/mahmoudimus/MicroProxy/commit/7f3e19c9c24ac410f16e9beba3e4bc05e670efba))
* **quic:** queue a new connection's first datagram before others can reach it ([6cfa7e4](https://github.com/mahmoudimus/MicroProxy/commit/6cfa7e4f20a1628994ba03858908b5a53d6390a8))
* **quic:** queue a new connection's first datagram before others can reach it ([0525233](https://github.com/mahmoudimus/MicroProxy/commit/05252337b3c7d183271cafb8cb85578d092ec905))
* **quic:** run QUIC relayed stream by stream with the chosen congestion controller ([99140e1](https://github.com/mahmoudimus/MicroProxy/commit/99140e1fa596174dad2819ab851e5779573c6ef4))
* **quic:** send 0-RTT data again after a Retry ([c85fb8f](https://github.com/mahmoudimus/MicroProxy/commit/c85fb8f17dc5f06110a8bbc3c6a9ee15169881ff))
* **quic:** send one close datagram per occasion and tolerate runtimes without jdk.net ([0874567](https://github.com/mahmoudimus/MicroProxy/commit/0874567613cbf70ba6a78bba26653fe5e2f2696f))
* **quic:** update keys only once the handshake is confirmed, and never send empty datagrams ([d2cfd31](https://github.com/mahmoudimus/MicroProxy/commit/d2cfd3145d4e6f483ca6c4c9a602f5786f6597c3))
* **quic:** validate a path by a PATH_RESPONSE that comes back on any path ([cebeeb1](https://github.com/mahmoudimus/MicroProxy/commit/cebeeb124774f80112bd27e0fca0545159f81b41))
* read the ClientHello in tunnels that a session's proxy opens ([1be193c](https://github.com/mahmoudimus/MicroProxy/commit/1be193c041e23e76f98e9d101cc5d21f3dbf92d6))
* send a client's own CONNECT to a chained proxy only for its target ([c781987](https://github.com/mahmoudimus/MicroProxy/commit/c781987a77273e9568ee2708af233e4a96cd0c71))
* **starlark:** make the default allocation budget 256 MiB a call ([ce1ceb6](https://github.com/mahmoudimus/MicroProxy/commit/ce1ceb61a608ed8becba199424089fd231636744))
* **starlark:** put the stats module's method comments before their annotations ([db0ba75](https://github.com/mahmoudimus/MicroProxy/commit/db0ba75077fbe4cf387920c39777aeebb5f270ef))
* **starlark:** report excessive bytes repeats as before, and let a new allocation budget re-arm a thread ([07fd522](https://github.com/mahmoudimus/MicroProxy/commit/07fd5227ca3f5fe41a6cf58d9a2a4daad2ef63b4))
* stop waiting for HTTP/2 connections held up by a ClientHello ([ae69752](https://github.com/mahmoudimus/MicroProxy/commit/ae697529d1a6a3df55f77cb752fa112024056f31))
* TCP hooks name a tunnel's own server, never its session's ([d6fb572](https://github.com/mahmoudimus/MicroProxy/commit/d6fb572469d2af731aa04f3508501ba887380204))
* treat frames on a stream closed both ways as a connection error at once ([1b07b54](https://github.com/mahmoudimus/MicroProxy/commit/1b07b54184a6304d4120dacef1c05b5f022406db))
* treat frames on a stream closed both ways as a connection error at once ([62aaa24](https://github.com/mahmoudimus/MicroProxy/commit/62aaa249192240869544821fc9c760b7ca6ce926))
* write logged trailers with the shared JSON writer ([aefad89](https://github.com/mahmoudimus/MicroProxy/commit/aefad89f19a70eb508f025da7c10a33d504d6f1c))


### Documentation

* connection migration, the preferred address and relayed clients that move ([a2b07f8](https://github.com/mahmoudimus/MicroProxy/commit/a2b07f8dc16a2a2484ce3793f22feed09f015211))
* content views, gRPC and protobuf inspection, and script modules ([1bc9cb6](https://github.com/mahmoudimus/MicroProxy/commit/1bc9cb650cb5b2c6d613160f83bbbd7be19bec3a))
* **core:** describe where the stats live and how QUIC is counted ([0257132](https://github.com/mahmoudimus/MicroProxy/commit/025713204d47503ec2d1ee77f2d355fe07fc4d5f))
* describe BBR, its departures from quinn, and --quic-congestion ([fb06a31](https://github.com/mahmoudimus/MicroProxy/commit/fb06a31677d692bdacc800763c13834acf4e0cb2))
* describe large QUIC ClientHellos without naming a browser ([e716617](https://github.com/mahmoudimus/MicroProxy/commit/e716617a4fa5d0457917057baa0524d336956709))
* describe OpenTelemetry tracing and OTLP export ([d89dc57](https://github.com/mahmoudimus/MicroProxy/commit/d89dc5717db8628a5fe645d1589f7beb000d0fdc))
* describe QUIC resumption, 0-RTT, NEW_TOKEN and their replay safety ([35f4418](https://github.com/mahmoudimus/MicroProxy/commit/35f4418f1d84f6986027449f1d1783c1fd768ad1))
* describe transparent QUIC, its iptables rules and NAT, and who keeps Alt-Svc h3 ([2ad02ce](https://github.com/mahmoudimus/MicroProxy/commit/2ad02ce7a9951a42b908cbc46ff108e49502eda9))
* document Envoy-compatible access logs, response flags and filters ([a96a14d](https://github.com/mahmoudimus/MicroProxy/commit/a96a14d858ab0cfcea3a2a1c1228fefdcf5f7a89))
* document hook call spans, and where trace attributes go ([322af83](https://github.com/mahmoudimus/MicroProxy/commit/322af830bdcb9589732d903fa083ce9524a11011))
* document metrics, their Envoy names, Prometheus labels and cardinality bounds ([6985719](https://github.com/mahmoudimus/MicroProxy/commit/6985719ea69b9c1a70c52e8775f807fd4d52c31e))
* document scripts' budgets, the allocation estimate, per-hook stats and %MP_SCRIPT_*% ([8167e53](https://github.com/mahmoudimus/MicroProxy/commit/8167e53ec2e0f17fbfaa0af15698d0d07c6725e0))
* document the admin interface, readiness, draining and shutdown ([502f38e](https://github.com/mahmoudimus/MicroProxy/commit/502f38e70535982a6081c951fbe4befca05c0974))
* document the per-protocol, hook and chained-proxy stats, and qlog files ([99f25f7](https://github.com/mahmoudimus/MicroProxy/commit/99f25f7b8c8db71c16ad1888a4019763f6f95f59))
* forwarded tunnels decide by the client's first bytes, as CONNECTs do ([88e5694](https://github.com/mahmoudimus/MicroProxy/commit/88e569416c9222355305f4e0bf263e6b8df1426c))
* give the raw-session decision's order in its Javadoc ([dd1459f](https://github.com/mahmoudimus/MicroProxy/commit/dd1459ff45c83ad68797dafe88e827d235509fdb))
* how SOCKS tunnels and raw tunnels reach the TCP hooks ([eb2ee8f](https://github.com/mahmoudimus/MicroProxy/commit/eb2ee8f76586776b07b23e6a4f594ba14d5b5791))
* **http3:** an HTTP/3 forward-proxy listener, CONNECT, WebSockets and MASQUE over HTTP/3 ([166a726](https://github.com/mahmoudimus/MicroProxy/commit/166a72672776475f97c5b3ff4fac4873341e51c3))
* **http3:** describe a forward proxy's HTTP/3, and streams as sockets over HTTP/3 too ([c4580a0](https://github.com/mahmoudimus/MicroProxy/commit/c4580a0cfbb892808184e19761f6d61da052d84a))
* **http3:** describe HTTP/3 to clients and servers, and live HTTP/3 frames ([5a7253b](https://github.com/mahmoudimus/MicroProxy/commit/5a7253b1ab2b7d4e4d9c2d39e8421594e4458bdc))
* **impl:** describe HTTP/3 roles, tunnels, WebSockets and CONNECT-UDP flows ([256e78a](https://github.com/mahmoudimus/MicroProxy/commit/256e78a03f18949c2c576a6b36090e225bf5cc5b))
* MicroProxy in front of an HTTP proxy, and who picks the server ([65a0eed](https://github.com/mahmoudimus/MicroProxy/commit/65a0eede7d00d206376815c5f9ab74076a593ca6))
* MicroProxy in front of an HTTPS proxy ([81480b2](https://github.com/mahmoudimus/MicroProxy/commit/81480b2475ac9a013f6486e250f51048873a1bc6))
* QUIC message framing, on_quic_message and the dns module ([02dd210](https://github.com/mahmoudimus/MicroProxy/commit/02dd2109a392166a6ccf2bd3ce3341085f26d2ac))
* QUIC stream hooks, --quic-hosts, QUIC inside CONNECT-UDP flows and the transparent QUIC decision ([0223eec](https://github.com/mahmoudimus/MicroProxy/commit/0223eecef762274c01850d184e30f8b985fb7f0e))
* **quic:** describe connections, endpoints and the blocking API ([003b0d7](https://github.com/mahmoudimus/MicroProxy/commit/003b0d7328c340d044e0a4ebefa95b4a2a316d43))
* **quic:** describe delivery rate sampling, BBR's departures from quinn, and seeded pairs ([f086f31](https://github.com/mahmoudimus/MicroProxy/commit/f086f317c0b0737946c2270e563026da7eb78684))
* **quic:** describe the connection internals ([7b773c7](https://github.com/mahmoudimus/MicroProxy/commit/7b773c7a0c050bc675617f4de9674bece43e8a22))
* **quic:** describe the GREASE value bound by its source ([7aa868e](https://github.com/mahmoudimus/MicroProxy/commit/7aa868ee51b970cae12ecbac9c1c58ffeb8abaf0))
* **quic:** describe the packet layer, its versions and its limits ([34d6d39](https://github.com/mahmoudimus/MicroProxy/commit/34d6d39c55214cd353a9c374107f314aec02bae4))
* **quic:** describe the TLS 1.3 handshake API, what it supports and what is out of scope ([c706364](https://github.com/mahmoudimus/MicroProxy/commit/c7063647dec3eaefc4a9476920b72e5657f41e75))
* **quic:** document QuicException's error code field ([ccb2b12](https://github.com/mahmoudimus/MicroProxy/commit/ccb2b12c0de5551deb8ba0b3f608aa2e8988f589))
* **quic:** document serialized exception fields and stream write results ([bb61711](https://github.com/mahmoudimus/MicroProxy/commit/bb617117d43ac77b20a719a019308e65215134eb))
* **quic:** document the HTTP/3 interop and build its dependency in CI ([c336ad2](https://github.com/mahmoudimus/MicroProxy/commit/c336ad20896e2a4f6a89cad7ce2f038e4eb12559))
* **quic:** document the serialized error code so javadoc has no warnings ([fecd9bd](https://github.com/mahmoudimus/MicroProxy/commit/fecd9bd0c29ab9d8b97875ff92f33ec654edca4a))
* **quic:** record loopback throughput and the connection fuzz test ([a372c87](https://github.com/mahmoudimus/MicroProxy/commit/a372c878256eebbf30c0fb38f5fe20f31c21ddbb))
* raw TCP streams, TLS that does not carry HTTP, TCP hosts and the script hooks ([af24723](https://github.com/mahmoudimus/MicroProxy/commit/af24723512ba113ba6d353b08200be3fe475af41))
* SOCKS5 mode, its replies and authentication ([687a5dc](https://github.com/mahmoudimus/MicroProxy/commit/687a5dc45a5ad03b8ed8cfed4a908740ecdcaa87))
* **starlark:** QuicContext serves on_quic_message too ([eece9a6](https://github.com/mahmoudimus/MicroProxy/commit/eece9a6b69cc053f58b34a682746bff4e84bb1ca))
* WebSocket messages, permessage-deflate and the script examples ([2fed6e5](https://github.com/mahmoudimus/MicroProxy/commit/2fed6e5f6eba3fe99f87ebf9b80c887e9f172c06))

## [0.1.1](https://github.com/mahmoudimus/MicroProxy/compare/v0.1.0...v0.1.1) (2026-10-09)


### Bug Fixes

* **build:** prepare signed artifacts for Maven Central ([634bac0](https://github.com/mahmoudimus/MicroProxy/commit/634bac02a42e0d9a2eca5d81f54a42ea3a02ad36))
* **build:** preserve project URLs in published child POMs ([cc5bf5a](https://github.com/mahmoudimus/MicroProxy/commit/cc5bf5ade0b77ca2e94517653fe6d6dd590dc813))

## 0.1.0 (2026-10-09)


### Features

* --chained-proxy-backoff flag for retry backoff between chained proxies ([a41c3e5](https://github.com/mahmoudimus/MicroProxy/commit/a41c3e580da5ba483232f8d4e363491fc4abb8f6))
* --log-http / --log-http-json and log_http properties ([2f790cf](https://github.com/mahmoudimus/MicroProxy/commit/2f790cff474a0435aa6cad10d4140a54e7bbe76b))
* authenticate hook lets a Starlark script be the proxy authenticator ([581fdbe](https://github.com/mahmoudimus/MicroProxy/commit/581fdbea99e14bc5e96df8e44788805988086d16))
* build HttpFilters from lambdas ([8fe1e28](https://github.com/mahmoudimus/MicroProxy/commit/8fe1e28e4ad0cfea1e4fefcf7fbc97412e9efc55))
* carry the connection id in log lines and record when connections are accepted ([df0dac6](https://github.com/mahmoudimus/MicroProxy/commit/df0dac60de5e8f8152ad876ec0a9bf88b93b5896))
* digest.equal compares secrets in constant time ([1fbc9a1](https://github.com/mahmoudimus/MicroProxy/commit/1fbc9a1c4510c174065d2528fe3f0590b6ff7434))
* **extras:** ConcurrencyLimiter caps exchanges in progress per key ([7752ce8](https://github.com/mahmoudimus/MicroProxy/commit/7752ce8a5812c3bf45cf616a7c74e5f3f3239547))
* **extras:** HttpLogger logs whole requests and responses ([8360483](https://github.com/mahmoudimus/MicroProxy/commit/83604835365519a7679b5a74c7dcb903e6219e9e))
* hardening, observability, scripting and LittleProxy test parity ([91af61a](https://github.com/mahmoudimus/MicroProxy/commit/91af61a3e6b36852a47cb6117bd3f7b01ddd2eac))
* hardening, observability, scripting and LittleProxy test parity ([#3](https://github.com/mahmoudimus/MicroProxy/issues/3)) ([91af61a](https://github.com/mahmoudimus/MicroProxy/commit/91af61a3e6b36852a47cb6117bd3f7b01ddd2eac))
* HTTP/2 version and per-stream flow contexts ([303a0fb](https://github.com/mahmoudimus/MicroProxy/commit/303a0fb795a6dc976a3aeb1ef919b53dfd9d1a73))
* HTTP/2 WebSockets, CONNECT streams and TLS listener (phase 3b) ([6a80673](https://github.com/mahmoudimus/MicroProxy/commit/6a80673971802c23e2d3c2c9767a19f3f78920ec))
* **http2-codec:** add field validation and flow-control accounting ([ef41b14](https://github.com/mahmoudimus/MicroProxy/commit/ef41b1448c75f741d1fed394e1561354f9d92c58))
* **http2-codec:** add HPACK encoder and decoder ([17baf5d](https://github.com/mahmoudimus/MicroProxy/commit/17baf5d59a842932f59eaeeab424d52ad33ca97b))
* **http2-codec:** add HTTP/2 frame reader and writer ([7b50bd7](https://github.com/mahmoudimus/MicroProxy/commit/7b50bd74f4eb8e283ee757e3baa884facfd22f66))
* **http2-codec:** support RFC 8441 extended CONNECT ([4eacef7](https://github.com/mahmoudimus/MicroProxy/commit/4eacef75141002f903f371bf068cde3d523a5e39))
* JSON_EXTENDED access log with response source and timings ([d203991](https://github.com/mahmoudimus/MicroProxy/commit/d203991f6e78b5f0251bb7f5b7a12f84b558b061))
* let filters and a FailureResponder answer the proxy's own failures ([301671f](https://github.com/mahmoudimus/MicroProxy/commit/301671f2f9968e1b34e4f19a708111ad53cd3ede))
* let MITM managers decide per client connection ([7c6532f](https://github.com/mahmoudimus/MicroProxy/commit/7c6532f02e77aa0476e68b0be6a1491bbf134509))
* log TLS handshakes with their outcome and certificates ([02abb53](https://github.com/mahmoudimus/MicroProxy/commit/02abb53ea5a83a5085680a7617fa1f40efb30787))
* negotiate HTTP/2 on the proxy TLS listener ([03c991b](https://github.com/mahmoudimus/MicroProxy/commit/03c991bb74c26e863e8b19cf891aee087d68ddec))
* on_failure hook for Starlark scripts with Failure values ([5746211](https://github.com/mahmoudimus/MicroProxy/commit/57462117571e2e3ea047f0136c2edb910bb591ec))
* optional backoff between chained proxy attempts ([3348651](https://github.com/mahmoudimus/MicroProxy/commit/334865177ccca0e93b0d6d76d978602f225bcc00))
* per-request connect timeout from filters ([1ab97bb](https://github.com/mahmoudimus/MicroProxy/commit/1ab97bbce6d64f06d733eef3a69f5120f67ad0cf))
* pin TLS protocol versions on every TLS socket ([30d64a6](https://github.com/mahmoudimus/MicroProxy/commit/30d64a642b72dff80171e18cc6d29c7fdf367efe))
* proxyToClientResponseSent hook, SelectiveFilters and HttpBodies.decodedPrefix ([0407a16](https://github.com/mahmoudimus/MicroProxy/commit/0407a1631c8cc94f8888ebc9ed55b4d1073ce852))
* read-only script constants from Java and --script-var / --script-var-file ([c098bad](https://github.com/mahmoudimus/MicroProxy/commit/c098bad5020a4e57bd67fd715e1fcfef0db52c51))
* record per-exchange timings and report completed responses ([98a48c3](https://github.com/mahmoudimus/MicroProxy/commit/98a48c3b8c87bc77a7677f58bad987ac0a04b7d1))
* relay request and response bodies at once between HTTP/2 streams ([146635e](https://github.com/mahmoudimus/MicroProxy/commit/146635eca4e1cbdc3a01db05929a7bbee636d729))
* request-aware proxy authentication ([41e7287](https://github.com/mahmoudimus/MicroProxy/commit/41e7287f6b4559048332cad4b7d9fc37a15699a2))
* res.source, res.upstream_status and ctx.timings for Starlark scripts ([29598b5](https://github.com/mahmoudimus/MicroProxy/commit/29598b5ae07fb0f64551234654f876ae2cd18404))
* rewrite and drop WebSocket frames from filters and scripts ([1b3b8f5](https://github.com/mahmoudimus/MicroProxy/commit/1b3b8f56e7f69ce1c5943b41d63d757904e659ca))
* serve h2c with prior knowledge on the plain listener ([b1faed7](https://github.com/mahmoudimus/MicroProxy/commit/b1faed707c4dfa12d7e0c8c827755388b5df5cb2))
* serve HTTP/2 to clients on intercepted TLS ([42299ac](https://github.com/mahmoudimus/MicroProxy/commit/42299ac5728835d6a68d08d62825f25bc59ad667))
* speak HTTP/2 to origin servers that negotiate h2 ([386ee6d](https://github.com/mahmoudimus/MicroProxy/commit/386ee6dadf46d09c1866b5d6a3efb1137ee28ab1))
* **starlark:** load() standard library modules in scripts ([2b8fce8](https://github.com/mahmoudimus/MicroProxy/commit/2b8fce828706010d51c8ee6536e9d9d1264b9c5b))
* **starlark:** port starlarky's Python-compatible standard library ([3f3ef23](https://github.com/mahmoudimus/MicroProxy/commit/3f3ef2326db0711519fed7546c4beceb4397abcf))
* **starlark:** req.http_version ([98f1c23](https://github.com/mahmoudimus/MicroProxy/commit/98f1c23eff45a009089c4dbd8a5df7a22f6b26b2))
* **starlark:** typed scripts ([8133dcb](https://github.com/mahmoudimus/MicroProxy/commit/8133dcba6db6dcc6e3ee42711de698a0f4984c87))
* **starlark:** vendor starlarky's Larky runtime on the JDK ([e4fc255](https://github.com/mahmoudimus/MicroProxy/commit/e4fc2559953296a3a0ff98cd7dab3eb3f1adafdf))
* strip h3 alternatives from Alt-Svc when intercepting or transparent ([b5a09c9](https://github.com/mahmoudimus/MicroProxy/commit/b5a09c9698518bebe62943b09830d02207158451))
* strip tracing headers from requests sent upstream ([7117c1a](https://github.com/mahmoudimus/MicroProxy/commit/7117c1ad37bbc8b8f1d0899eabfdc142f4f3be49))
* tell trackers where each response came from and what the server sent ([9ed0a90](https://github.com/mahmoudimus/MicroProxy/commit/9ed0a900ccf4cec5144e9da9d1005e60c97f9148))
* tunnel CONNECT and WebSockets through HTTP/2 streams ([e36748b](https://github.com/mahmoudimus/MicroProxy/commit/e36748b20997dcbcc2509be65336c46c22ed0d4a))
* warn when HTTP/2 is enabled without interception ([03bdc92](https://github.com/mahmoudimus/MicroProxy/commit/03bdc921f96527e7f0c56afbc64556f43d8ea610))
* withLittleProxyCompatibility() for filters that depend on LittleProxy's behaviour ([a1f63be](https://github.com/mahmoudimus/MicroProxy/commit/a1f63be328e8af10d36c286b58004436a5568073))


### Bug Fixes

* a chained proxy whose name does not resolve is a ConnectFailed ([e6e5f62](https://github.com/mahmoudimus/MicroProxy/commit/e6e5f62908c4d98cf4abcd49bbca6aca3a627862))
* accept port 0 in the address property ([38ec195](https://github.com/mahmoudimus/MicroProxy/commit/38ec19521d4a11bca3782e5f6d37d3f9d28b4bd1))
* answer frames on HTTP/2 streams the client closed with STREAM_CLOSED ([1ddffd6](https://github.com/mahmoudimus/MicroProxy/commit/1ddffd6b1121d8168be6b3ff44fd43a76aba45d9))
* bound TLS handshakes with an overall deadline ([ebe82e7](https://github.com/mahmoudimus/MicroProxy/commit/ebe82e7806e486b8c8669654333e5f1082524c23))
* call proxyToServerConnectionSSLHandshakeStarted for encrypted chained proxies ([5f0b1d8](https://github.com/mahmoudimus/MicroProxy/commit/5f0b1d85c36114ed3f3c12cdb22d83bde30d97e4))
* credit the connection window for a malformed stream's DATA ([c3e4ed9](https://github.com/mahmoudimus/MicroProxy/commit/c3e4ed9a7739200b2f4ba2f6ff7fa480a45d1a76))
* discard the server's body when proxyToClientResponse replaces a streamed response ([543de40](https://github.com/mahmoudimus/MicroProxy/commit/543de4057139eb4163fd62d362e3ea8fbf2c611d))
* do not report proxyToServerConnectionFailed when the server name did not resolve ([85533e0](https://github.com/mahmoudimus/MicroProxy/commit/85533e0dae3a45710e3e29a8e1ea3f54ba02fb6e))
* end an HTTP/2 stream with the head of an empty response ([414490f](https://github.com/mahmoudimus/MicroProxy/commit/414490f62779797eb827fd6d24853724a37e7987))
* end bodiless requests with a LastHttpContent for request filters ([fa93583](https://github.com/mahmoudimus/MicroProxy/commit/fa93583da04f2a88d01f1a0408e8688c0a838a08))
* frame filter-made full responses by the response, not the client stream ([e97b3f1](https://github.com/mahmoudimus/MicroProxy/commit/e97b3f1ebf2e2203ba314071e296ac4e096967f7))
* keep PROXY-header connections out of the shared pool ([7993ab2](https://github.com/mahmoudimus/MicroProxy/commit/7993ab2dd61ce9f22cf0a4f5bf1cd8874f198d30))
* log from built filters returned by a lambda filters source ([d68774c](https://github.com/mahmoudimus/MicroProxy/commit/d68774cca5efaa1838ee11f92e74dd1c27fd9d4d))
* name the option when a launcher value is invalid ([4c7ef6f](https://github.com/mahmoudimus/MicroProxy/commit/4c7ef6f16a74d1ab098488ce8e6ee61931fd7bf9))
* plain-text error bodies that do not echo the request ([4212e7d](https://github.com/mahmoudimus/MicroProxy/commit/4212e7dd8d35fe213dbc3885edfa97e69ebbb936))
* reject a request that cannot start an HTTP request line without waiting ([7bde1e1](https://github.com/mahmoudimus/MicroProxy/commit/7bde1e1ac6c69c6fc32c200749b75bcbfb4d6540))
* require CRLF line endings in requests ([cd56b7a](https://github.com/mahmoudimus/MicroProxy/commit/cd56b7aeae31959ed5dde4981aa2a8b3f60659fe))
* resolve an unresolved address returned by proxyToServerResolutionStarted ([f95589a](https://github.com/mahmoudimus/MicroProxy/commit/f95589a9290bde4ef41b293fd210bb7fb9aa5f4a))
* response framing, strict chunk sizes, inflater release, single stop ([93af535](https://github.com/mahmoudimus/MicroProxy/commit/93af535590cfff1c6f770bee659d5c22733c326f))
* send one RST_STREAM per reset stream ([5f60c22](https://github.com/mahmoudimus/MicroProxy/commit/5f60c221c1cb1f57e94543ff0b1d8e9d57555ca8))
* send the PROXY header where LittleProxy does ([a4137df](https://github.com/mahmoudimus/MicroProxy/commit/a4137df3e9e9da49a8a308e82996661f4fafa1b7))
* tunnel a MITM CONNECT whose server does not speak TLS ([e5855cc](https://github.com/mahmoudimus/MicroProxy/commit/e5855cc3c8ffadd3a2dc7f798ca04e5e7f62e465))


### Documentation

* describe HTTP/2 tunnels, WebSocket bridging and TLS listeners ([042c6d4](https://github.com/mahmoudimus/MicroProxy/commit/042c6d4452fbb7e2d3f66a05baa50c883c936a16))
* describe the exchange logic and transport split ([8df3b80](https://github.com/mahmoudimus/MicroProxy/commit/8df3b80419e81280e19cde916fb74945c37ee8a0))
* describe the stripped tracing headers by name ([f98265b](https://github.com/mahmoudimus/MicroProxy/commit/f98265b0b336cad8f6eeeb32b4fd56947198b5db))
* document authentication beyond Basic and per-connection interception ([2a72369](https://github.com/mahmoudimus/MicroProxy/commit/2a72369b566976b804bc463d5f4e3e1998c9ac97))
* HTTP/2 to clients on intercepted TLS ([f06a8ef](https://github.com/mahmoudimus/MicroProxy/commit/f06a8efc1e118f65adb06114c76d84c12eaf9d14))
* HTTP/2 to servers, gRPC, h2c and h2spec ([a48442d](https://github.com/mahmoudimus/MicroProxy/commit/a48442d3deeff6a84efaf7de5ad1b8afb2a4b397))
* HTTP/3 and QUIC bypass, Alt-Svc stripping and blocking UDP/443 ([7e16afd](https://github.com/mahmoudimus/MicroProxy/commit/7e16afdf06d5bc7fd041daaa1a9441651a75f104))
* **http2-codec:** describe the module, its API, limits and scope ([b557c27](https://github.com/mahmoudimus/MicroProxy/commit/b557c2703b7afb11fbdb077406d5a6a5fb797d81))
* point LittleProxy timing-map users to FlowContext.timings() ([b947695](https://github.com/mahmoudimus/MicroProxy/commit/b947695de534fe7869234bdb73563384cb6b543b))
* request/response logging with HttpLogger ([5e5f35d](https://github.com/mahmoudimus/MicroProxy/commit/5e5f35dfb1a69453bdebb2c8372d9d446fa5ed6c))
* standard library for Starlark scripts ([55fdead](https://github.com/mahmoudimus/MicroProxy/commit/55fdead505ade3c5642f3b3de959e3846190e9c6))
* Starlark failure handling, authentication, constants and timings, with tested examples ([dcafeb6](https://github.com/mahmoudimus/MicroProxy/commit/dcafeb6b1dab7d979d83c3c6aff89183ffbd9c4f))
