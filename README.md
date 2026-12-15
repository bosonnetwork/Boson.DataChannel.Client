# Boson DataChannel

End-to-end encrypted peer-to-peer QUIC-over-ICE data channel client for the
[Boson Network](https://github.com/bosonnetwork) (Java 17+ and Android API 33+).

`boson-datachannel` establishes direct or TURN-relayed ICE sessions between two Boson peers and
multiplexes reliable ordered QUIC streams and unreliable low-latency QUIC datagrams directly over
the negotiated transport path.

## Features

- **QUIC-over-ICE transport:** Combines RFC 8445 / RFC 8838 ICE NAT traversal (`BosonIce`, backed
  by Rust `rice-proto`) with RFC 9000 QUIC + RFC 9221 DATAGRAMs (`BosonQuiche`, backed by
  Cloudflare `quiche` and BoringSSL) on a single Vert.x event-loop context, with configurable
  QUIC congestion control (`CongestionControl`: `CUBIC`, `RENO`, `BBR2`).
- **Mutual TLS 1.3 authentication:** Each channel generates an ephemeral in-memory self-signed
  ECDSA P-256 certificate and enforces the peer's 32-byte SHA-256 leaf fingerprint exchanged over
  signaling (`VERIFY_FINGERPRINT`), with optional Boson Ed25519 identity binding verification
  (`requireIdentityBinding(true)`).
- **Per-channel ALPN, signaling `appData`, and async offer admission:** Supports multiple channels
  between peers with per-channel `DataChannelConfig`/ALPN and compact opaque signaling `appData`
  (up to 256 bytes on `OFFER`/`ANSWER`). `IncomingOffer` lets the answering side inspect peer ID,
  ALPN, and `appData` and approve or reject asynchronously before starting ICE, TURN, or QUIC.
- **Streams with real backpressure and unreliable datagrams:**
  - `DataStream` implements Vert.x `ReadStream<Buffer>` and `WriteStream<Buffer>` for bidirectional
    and unidirectional QUIC streams (`handler`/`pause`/`resume`/`fetch`/`endHandler`,
    `write`/`end`/`writeQueueFull`/`drainHandler`, `pipeTo(...)`, plus `reset(long)`) backed by
    end-to-end QUIC stream and connection flow control.
  - `DataChannel.sendDatagram(byte[])` and `DataChannelListener.onDatagram(...)` carry unreliable
    low-latency datagrams bounded by `getMaxDatagramSize()`.
- **Built-in P2P TCP port-forwarding tunnel:** `io.bosonnetwork.datachannel.tunnel.Tunnel`
  provides forward (`-L`) and reverse (`-R`) TCP port forwarding over `DataChannel` with preset
  `TunnelPolicy` allowlists or async interactive `TunnelAuthorizer` consent.
- **Pluggable signaling SPI & compact CBOR wire format:** Decouples signaling behind
  `SignalingChannel` using a compact integer-keyed CBOR schema (`SignalCodec`, 13-byte IPv4 /
  25-byte IPv6 packed candidates) designed to fit well inside the 808-byte Boson DHT encrypted
  value ceiling and remain wire-compatible with `Boson.Rust`.
- **Reference DHT signaling adapter:** `DhtSignalingChannel` uses `Node.storeValue` and
  `Node.subscribeValue` over directional DH-derived Ed25519 slot keypairs with automatic cumulative
  candidate snapshot coalescing.
- **Boson TURN REST integration:** `BosonIceServerProvider` fetches fresh per-session STUN/TURN
  credentials from a Boson super node's `GET /v1/credentials` endpoint using self-issued device
  CWT tokens (`userId` + `deviceIdentity`), retries once on HTTP 401 clock skew via the response
  `Date` header, and pins self-signed TLS certificates to `turnServicePeerId` via
  `HybridTrustManager`.
- **Deterministic glare resolution & clean teardown:** Simultaneous default offers between two
  peers converge transparently to a single `DataChannel`, while simultaneous offers carrying
  distinct ALPNs or `appData` serialize cleanly through `incomingOfferHandler` so consent and
  protocol listeners are never bypassed. Graceful close flushes QUIC `CONNECTION_CLOSE` plus TURN
  `Lifetime = 0` DELETE before releasing sockets and native handles.

## Core Types

| Type | Role |
|---|---|
| `DataChannelManager` | Coordinates outbound `openChannel(...)` (with optional per-channel config/ALPN/`appData`), `incomingOfferHandler`, and glare resolution |
| `IncomingOffer` | Pending incoming offer supporting sync or async `accept(...)`, `reject(...)`, `onCancelled(...)`, per-offer config, and answer `appData` before ICE/TURN starts |
| `DataChannel` | Active QUIC-over-ICE peer session (`whenReady`, `whenClosed`, `openStream`, `openUnidirectionalStream`, `sendDatagram`, `getLocalAppData`, `getRemoteAppData`, `close`) |
| `DataStream` | Bidirectional or unidirectional QUIC stream implementing Vert.x `ReadStream<Buffer>` & `WriteStream<Buffer>` (plus `reset`) |
| `DataChannelListener` | Event-loop callbacks (`onStateChanged`, `onStream`, `onDatagram`, `onClosed`) |
| `DataChannelConfig`, `CongestionControl` | Immutable channel settings (`toBuilder()`, ALPN, congestion control, connect/idle/admission timeouts, keepalive, flow-control windows, identity binding, ICE options) |
| `SignalingChannel` | Pluggable signaling SPI (`send`, `onMessage`) |
| `DhtSignalingChannel` | Reference `SignalingChannel` backed by Boson DHT encrypted mutable values and subscriptions |
| `SignalMessage`, `SignalCandidate`, `SignalCodec` | Compact integer-keyed CBOR signaling wire DTOs (`toBuilder()`, optional `appData`) and codec |
| `IceServer`, `IceServerProvider`, `BosonIceServerProvider` | STUN/TURN server descriptors and Boson TURN REST ICE server provider |
| `ChannelCertificate` | Ephemeral ECDSA P-256 certificate, SHA-256 fingerprint, and Ed25519 identity binding verification |
| `ChannelState`, `ChannelException` | Lifecycle state enum and structured error codes (including `REJECTED` with peer reason code) |

### Tunnel Types (`io.bosonnetwork.datachannel.tunnel`)

| Type | Role |
|---|---|
| `Tunnel` | P2P TCP forward (`-L`) and reverse (`-R`) port-forwarding tunnel (`openForward`, `openReverse`, `incomingOfferHandler`, `closeAsync`) |
| `TunnelMode`, `TunnelEndpoint` | Tunnel direction (`FORWARD`/`REVERSE`) and immutable `host:port` endpoint descriptor (port `0` for ephemeral binds) |
| `TunnelAuthorizer`, `TunnelPolicy` | Async consent-before-connect authorization SPI and preset peer/endpoint allowlist policy |
| `TunnelRequest`, `TunnelDecision` | Immutable incoming tunnel request view (`onCancelled`) and approve/reject decision DTO |

## Dependency

Published under `io.bosonnetwork:boson-datachannel` (Java 17+, Android API 33+).

`boson-datachannel` depends only on the API artifacts of `boson-quiche` and `boson-ice`. Applications
must include the matching native runtime artifacts for their target platform.

**Maven (desktop JVM)**

```xml
<dependency>
    <groupId>io.bosonnetwork</groupId>
    <artifactId>boson-datachannel</artifactId>
    <version>3.2.2-SNAPSHOT</version>
</dependency>

<!-- Add the native classifiers matching your target OS/architecture:
     macos-aarch64, linux-x86_64, linux-aarch64, windows-x86_64, windows-aarch64 -->
<dependency>
    <groupId>io.bosonnetwork</groupId>
    <artifactId>boson-quiche-native</artifactId>
    <version>0.30.1.2-SNAPSHOT</version>
    <classifier>linux-x86_64</classifier>
    <scope>runtime</scope>
</dependency>
<dependency>
    <groupId>io.bosonnetwork</groupId>
    <artifactId>boson-ice-native</artifactId>
    <version>0.4.3.1-SNAPSHOT</version>
    <classifier>linux-x86_64</classifier>
    <scope>runtime</scope>
</dependency>
```

**Gradle (Android API 33+)**

```kotlin
implementation("io.bosonnetwork:boson-datachannel:3.2.2-SNAPSHOT")
runtimeOnly("io.bosonnetwork:boson-quiche-android:0.30.1.2-SNAPSHOT")
runtimeOnly("io.bosonnetwork:boson-ice-android:0.4.3.1-SNAPSHOT")
```

## Usage

### 1. Wire signaling and TURN credentials

```java
// DHT-backed signaling (or provide your own SignalingChannel implementation)
DhtSignalingChannel signaling = new DhtSignalingChannel(node);
signaling.subscribePeer(remotePeerId);

// Fresh per-session TURN credentials from a Boson TURN service
// (or configure via DataChannelManager.builder(...).iceServer(turnServicePeerId, turnServiceUrl))
BosonIceServerProvider turn = BosonIceServerProvider.builder(vertx)
        .userId(userId)
        .deviceIdentity(deviceIdentity)
        .turnServicePeerId(turnServicePeerId)
        .turnServiceUrl("https://node.example.com/turn")
        .build();
```

### 2. Create a `DataChannelManager` and open a channel

```java
DataChannelConfig config = DataChannelConfig.builder()
        .requireIdentityBinding(true)
        .congestionControl(CongestionControl.CUBIC) // CUBIC (default), RENO, or BBR2
        .build();

DataChannelManager manager = DataChannelManager.builder(vertx, signaling)
        .userId(userId)
        .deviceIdentity(deviceIdentity)
        .iceServerProvider(turn)
        .config(config)
        .incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
            @Override
            public void onStream(DataChannel ch, DataStream stream) {
                // Echo incoming stream back to the peer with full Vert.x backpressure
                stream.pipeTo(stream);
            }

            @Override
            public void onDatagram(DataChannel ch, byte[] datagram) {
                ch.sendDatagram(datagram);
            }
        }))
        .build();

DataChannel channel = manager.openChannel(remotePeerId, new DataChannelListener() {
    @Override
    public void onDatagram(DataChannel ch, byte[] datagram) {
        // Handle incoming unreliable datagram
    }

    @Override
    public void onClosed(DataChannel ch, Throwable cause) {
        // Channel reached CLOSED or FAILED
    }
}).join();
```

### 3. Exchange streams and datagrams

```java
// Reliable bidirectional stream (Vert.x ReadStream<Buffer> & WriteStream<Buffer>)
DataStream stream = channel.openStream().join();
stream.handler(buf -> {
    // Handle incoming Buffer chunks
}).endHandler(v -> {
    // Peer sent QUIC FIN
});
stream.end(Buffer.buffer("hello"));

// Pipe directly to/from a Vert.x NetSocket for a bidirectional P2P tunnel
socket.pipeTo(stream);
stream.pipeTo(socket);

// Unreliable low-latency datagram
channel.sendDatagram("ping".getBytes(StandardCharsets.UTF_8)).join();

// Graceful shutdown (QUIC CONNECTION_CLOSE + TURN Lifetime=0 DELETE)
channel.close(0L, "done").join();
```

### 4. Per-channel ALPN, `appData`, and async offer admission

Applications can multiplex multiple protocols over a single `DataChannelManager` using per-channel
ALPNs and compact signaling `appData` (at most `SignalMessage.MAX_APP_DATA_BYTES = 256` bytes).
No local sockets, ICE gathering, TURN allocations, or QUIC handshakes begin on the answering peer
until `offer.accept(...)` is called:

```java
// Initiator: open a protocol-specific channel carrying pre-connect appData
byte[] offerData = "sync-v1".getBytes(StandardCharsets.UTF_8);
DataChannel channel = manager.openChannel(remotePeerId, "boson-sync/1", offerData, listener).join();
byte[] answerData = channel.getRemoteAppData();

// Acceptor: inspect ALPN/appData and decide synchronously or asynchronously
DataChannelManager acceptor = DataChannelManager.builder(vertx, signaling)
        .userId(userId)
        .deviceIdentity(deviceIdentity)
        .config(config.toBuilder().offerAdmissionTimeout(Duration.ofSeconds(60)).build())
        .incomingOfferHandler(offer -> {
            if (!"boson-sync/1".equals(offer.getAlpn())) {
                offer.reject(1);
                return;
            }
            offer.onCancelled(() -> {
                // Dismiss any pending UI/CLI prompt if the initiator cancels or times out
            });
            askUserAsync(offer.getRemotePeerId(), offer.getAppData()).thenAccept(approved -> {
                if (!approved) {
                    offer.reject(2); // Initiator fails with ErrorCode.REJECTED, applicationErrorCode=2
                    return;
                }
                DataChannelConfig perChannel = offer.getDefaultConfig().toBuilder()
                        .alpn(offer.getAlpn())
                        .build();
                byte[] replyData = "ok".getBytes(StandardCharsets.UTF_8);
                offer.accept(perChannel, listener, replyData);
            });
        })
        .build();
```

### 5. P2P TCP Port Forwarding (`Tunnel`)

`io.bosonnetwork.datachannel.tunnel.Tunnel` builds forward (`-L`) and reverse (`-R`) TCP port
forwarding directly on top of `DataChannel` and `DataStream` (one `DataChannel` with ALPN
`Tunnel.ALPN = "boson-tunnel/1"`, one bidirectional `DataStream` per forwarded TCP connection).

#### Answering peer: preset allowlist (`TunnelPolicy`)

```java
TunnelPolicy policy = TunnelPolicy.builder()
        .allowForward(alicePeerId, TunnelEndpoint.localhost(5432))
        .allowReverse(alicePeerId, TunnelEndpoint.ephemeralLocalhost())
        .build();

DataChannelManager bobManager = DataChannelManager.builder(vertx, bobSignaling)
        .userId(bobUserId)
        .deviceIdentity(bobDevice)
        .iceServerProvider(bobTurn)
        .incomingOfferHandler(Tunnel.incomingOfferHandler(vertx, policy, tunnel -> {
            // Invoked once the approved tunnel is connected
        }))
        .build();
```

To share a single `DataChannelManager` between `Tunnel` and other protocols, dispatch by ALPN:

```java
Consumer<IncomingOffer> tunnelHandler = Tunnel.incomingOfferHandler(vertx, policy, onTunnel);

DataChannelManager manager = DataChannelManager.builder(vertx, signaling)
        .userId(userId)
        .deviceIdentity(deviceIdentity)
        .incomingOfferHandler(offer -> {
            if (Tunnel.ALPN.equals(offer.getAlpn())) {
                tunnelHandler.accept(offer);
            } else {
                offer.accept(defaultChannelListener);
            }
        })
        .build();
```

#### Answering peer: interactive async approval (`TunnelAuthorizer`)

```java
TunnelAuthorizer interactive = request -> {
    CompletableFuture<TunnelDecision> decision = new CompletableFuture<>();
    request.onCancelled(() -> dismissPrompt(request.getSessionId()));

    promptUserAsync(request.getRemotePeerId(), request.getMode(), request.getRequestedEndpoint())
            .thenAccept(approved -> {
                if (!approved) {
                    decision.complete(TunnelDecision.reject(Tunnel.REASON_REJECTED));
                } else if (request.getMode() == TunnelMode.FORWARD) {
                    decision.complete(TunnelDecision.approve(TunnelEndpoint.localhost(5432)));
                } else {
                    decision.complete(TunnelDecision.approve(TunnelEndpoint.ephemeralLocalhost()));
                }
            });
    return decision;
};
```

For interactive prompts, size both the initiator's `DataChannelConfig.Builder.connectTimeout(...)`
and the acceptor's `offerAdmissionTimeout(...)` to cover user decision time plus ICE/QUIC setup.

#### Initiating peer: forward (`-L`) and reverse (`-R`) tunnels

```java
// Forward (-L): listen on local 127.0.0.1:15432 and forward each TCP connection to Bob's 127.0.0.1:5432
Tunnel forward = Tunnel.openForward(
        vertx, aliceManager, bobPeerId,
        TunnelEndpoint.localhost(15432),
        TunnelEndpoint.localhost(5432)).join();

// Reverse (-R): ask Bob to bind an ephemeral 127.0.0.1:0 listener and forward connections to Alice's 127.0.0.1:8080
Tunnel reverse = Tunnel.openReverse(
        vertx, aliceManager, bobPeerId,
        TunnelEndpoint.localhost(8080),
        TunnelEndpoint.ephemeralLocalhost()).join();
TunnelEndpoint boundOnBob = reverse.getRemoteEndpoint(); // Concrete host and OS-assigned port

// Graceful shutdown (closes TCP listeners/clients and the underlying DataChannel)
forward.closeAsync().join();
reverse.closeAsync().join();
```

> **TCP half-close note:** Because Vert.x `NetSocket.end()` performs a full socket close rather
> than a TCP half-close, `Tunnel` intentionally uses full-close semantics when either side closes
> a forwarded TCP connection.

## Protocol Notes

- **Role assignment:** Offerer acts as ICE Controlling and QUIC Server (`Connection.accept`);
  Answerer acts as ICE Controlled and QUIC Client (`Connection.connect`).
- **Virtual QUIC path:** `DataChannel` presents a stable virtual 4-tuple to `BosonQuiche` so ICE
  candidate-pair switching underneath does not disturb QUIC path state.
- **Congestion control and pacing:** `DataChannelConfig.Builder.congestionControl(...)` supports
  `CUBIC` (default), `RENO`, and `BBR2`. `DataChannel` currently sends QUIC packets without
  software send-time pacing (`SendInfo.delayNanos` pacing is not yet wired), so `BBR2` currently
  operates via congestion-window clamping rather than paced packet scheduling.
- **Signaling `appData` and glare:** `SignalMessage` carries optional opaque `appData` (CBOR key
  `12`, at most 256 bytes, `OFFER` and `ANSWER` only, omitted on the wire when absent). Simultaneous
  offers with identical ALPN and no `appData` collapse into a single `DataChannel`; simultaneous
  offers that differ in ALPN or carry `appData` are ordered deterministically and serialized
  through `incomingOfferHandler` so user consent and per-protocol listeners are never bypassed.
- **MTU and keepalive:** Outgoing QUIC UDP payloads default to 1200 bytes (`discoverPmtu(false)`)
  for safe headroom over TURN framing and cellular paths. Periodic QUIC ACK-eliciting keepalives
  (default 15 seconds) keep NAT pinholes and TURN bindings alive.
- **Loopback host candidates:** Per RFC 8445 Section 5.1.1.1, `rice-proto` excludes loopback
  addresses (`127.0.0.1` / `::1`) during host candidate gathering; bind a non-loopback local
  interface address or configure a TURN server.

## Testing

From the parent `Boson/` reactor (with `boson-quiche` and `boson-ice` snapshots installed locally):

```sh
mvn -pl clients/data-channel -am verify -Dgpg.skip=true

# Include opt-in @Tag("stress") tests (4,096 concurrent streams across 64 batches):
mvn -pl clients/data-channel -am test -Pstress -Dtest=DataChannelStressTest -Dsurefire.failIfNoSpecifiedTests=false -Dgpg.skip=true

# Run all stress cases for both TCP tunnel modes:
mvn -pl clients/data-channel -am test -Pstress -Dtest=TunnelStressTest -Dsurefire.failIfNoSpecifiedTests=false -Dgpg.skip=true

# Run the tunnel connection latency and single-connection throughput measurements:
mvn -pl clients/data-channel -am test -Pstress '-Dtest=TunnelStressTest#measureConnectionLatency+measureSingleConnectionThroughput' -Dsurefire.failIfNoSpecifiedTests=false -Dgpg.skip=true

# Run the opt-in @Tag("benchmark") throughput suite (disables -Xcheck:jni):
mvn -pl clients/data-channel -am test -Pbenchmark -Dsurefire.failIfNoSpecifiedTests=false -Dgpg.skip=true
```

Surefire runs with `-Xcheck:jni` enabled by default (override via `-Dsurefire.argLine=` or use `-Pbenchmark`) and covers:

- Compact CBOR signaling round-trips, `appData` bounds/validation, `toBuilder()`, binary candidate packing, and DHT 808-byte budget trimming (`SignalCodecTest`, `DhtSignalingChannelTest`)
- Configuration defaults, validation, `CongestionControl`, `offerAdmissionTimeout`, and `toBuilder()` round-trips (`DataChannelConfigTest`)
- TURN REST credential fetching, self-issued CWT bearer auth, 401 clock-skew retry, `HybridTrustManager` pinning, URI parsing, and no-cache behavior (`BosonIceServerProviderTest`)
- Ephemeral ECDSA P-256 certificate generation and Boson Ed25519 identity binding verification (`ChannelCertificateTest`)
- End-to-end QUIC-over-ICE bidirectional/unidirectional streams, 2 MiB tight-window flow-control backpressure, `NetSocket <-> DataStream` full-duplex `pipeTo` tunneling, QUIC datagrams and `DATAGRAM_TOO_LARGE`, `VERIFY_FINGERPRINT` tamper rejection, Ed25519 identity binding pass/fail, `CUBIC`/`RENO`/`BBR2` congestion control, per-channel ALPN + `appData`, async `IncomingOffer` approval/rejection/cancellation/timeout, collapsible and non-collapsible glare resolution, and live relay-only TURN-UDP data transfer + `Lifetime = 0` DELETE (`DataChannelIntegrationTest`)
- P2P TCP tunnel CBOR `appData` validation, `TunnelPolicy` peer/endpoint matching, forward (`-L`) and reverse (`-R` with ephemeral port) multi-connection transfers, interactive async approval/rejection/cancellation, dial/bind failure isolation, and shared-manager ALPN multiplexing (`TunnelUnitTest`, `TunnelIntegrationTest`)
- Opt-in (`-Pstress`) high-volume concurrent stream and credit-reuse stress testing (`DataChannelStressTest`)
- Opt-in (`-Pstress`) forward and reverse TCP tunnel stress testing with SHA-256 echo verification, per-batch TCP/QUIC cleanup checks, connection latency statistics, and single-connection throughput (`TunnelStressTest`)
- Opt-in (`-Pbenchmark`) reproducible throughput benchmark suite comparing direct TCP, bare `DataStream`, single-connection `Tunnel` (64 MiB and 512 MiB), and 64-connection concurrent `Tunnel` batches (default and tight windows) with QUIC packet/loss/flow-control statistics (`ThroughputBenchmarkTest`)

## License

This project is licensed under the [MIT License](LICENSE).
