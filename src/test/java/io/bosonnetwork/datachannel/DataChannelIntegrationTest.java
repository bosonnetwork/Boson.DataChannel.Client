/*
 * Copyright (c) 2026 bosonnetwork.io
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

package io.bosonnetwork.datachannel;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.AppenderBase;
import io.vertx.core.Future;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.datagram.DatagramSocket;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.datachannel.DataChannelTestSupport.InMemorySignalingBus;
import io.bosonnetwork.ice.CandidateType;
import io.bosonnetwork.ice.SelectedPair;
import io.bosonnetwork.ice.TransportType;
import io.bosonnetwork.utils.StringUtils;
import io.bosonnetwork.vertx.ContextualFuture;

import static io.bosonnetwork.datachannel.DataChannelTestSupport.await;
import static io.bosonnetwork.datachannel.DataChannelTestSupport.localNonLoopbackIpv4;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DataChannelIntegrationTest {
	private Vertx vertx;
	private final java.util.List<InMemorySignalingBus> buses = new java.util.ArrayList<>();

	@BeforeEach
	void setUp() {
		vertx = Vertx.vertx();
		buses.clear();
	}

	@AfterEach
	void tearDown() throws Exception {
		for (InMemorySignalingBus bus : buses) {
			bus.close();
		}
		buses.clear();
		vertx.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
	}

	private InMemorySignalingBus newBus() {
		InMemorySignalingBus bus = new InMemorySignalingBus();
		buses.add(bus);
		return bus;
	}

	private InMemorySignalingBus newBus(BiFunction<Id, SignalMessage, SignalMessage> interceptor) {
		InMemorySignalingBus bus = new InMemorySignalingBus(interceptor);
		buses.add(bus);
		return bus;
	}

	private static DataChannelConfig loopbackConfig() {
		return DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.idleTimeout(Duration.ofSeconds(15))
				.keepaliveInterval(Duration.ofSeconds(5))
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
	}

	@Test
	void connectAndExchangeBidirectionalAndUnidirectionalStreams() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<DataChannel> bobChannelFuture = new CompletableFuture<>();
		CompletableFuture<byte[]> bobBidiReceived = new CompletableFuture<>();
		CompletableFuture<byte[]> aliceUniReceived = new CompletableFuture<>();

		DataChannelListener aliceListener = new DataChannelListener() {
			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				readAllStream(stream).whenComplete((bytes, err) -> {
					if (err != null) {
						aliceUniReceived.completeExceptionally(err);
					} else {
						aliceUniReceived.complete(bytes);
					}
				});
			}
		};

		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onStateChanged(DataChannel channel, @NonNull ChannelState state) {
				if (state == ChannelState.CONNECTED) {
					bobChannelFuture.complete(channel);
				}
			}

			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				readAllStream(stream).thenCompose(bytes -> {
					bobBidiReceived.complete(bytes);
					Buffer reply = Buffer.buffer("echo:" + new String(bytes, StandardCharsets.UTF_8));
					return stream.end(reply).toCompletionStage();
				});
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			 DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> offer.accept(bobListener))
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), aliceListener).get(15, TimeUnit.SECONDS);
			DataChannel bobCh = bobChannelFuture.get(15, TimeUnit.SECONDS);

			assertTrue(aliceCh.isConnected());
			assertTrue(bobCh.isConnected());
			assertEquals(DataChannelConfig.DEFAULT_ALPN, aliceCh.getAlpn());
			assertEquals(DataChannelConfig.DEFAULT_ALPN, bobCh.getAlpn());
			assertNotNull(aliceCh.getSelectedPair());

			// Bidirectional stream Alice -> Bob -> Alice
			DataStream bidi = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			assertTrue(bidi.isBidirectional());
			assertTrue(bidi.isLocalInitiated());
			byte[] req = "hello-boson-datachannel".getBytes(StandardCharsets.UTF_8);
			await(bidi.end(Buffer.buffer(req)), 5, TimeUnit.SECONDS);

			assertArrayEquals(req, bobBidiReceived.get(5, TimeUnit.SECONDS));
			byte[] reply = readAllStream(bidi).get(5, TimeUnit.SECONDS);
			assertEquals("echo:hello-boson-datachannel", new String(reply, StandardCharsets.UTF_8));

			// Unidirectional stream Bob -> Alice
			DataStream uni = bobCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			assertTrue(uni.isWritable());
			assertFalse(uni.isReadable());
			assertThrows(IllegalStateException.class, () -> uni.handler(buf -> {}));
			assertThrows(IllegalStateException.class, uni::pause);
			byte[] uniPayload = "unidirectional-push-message".getBytes(StandardCharsets.UTF_8);
			await(uni.end(Buffer.buffer(uniPayload)), 5, TimeUnit.SECONDS);
			assertArrayEquals(uniPayload, aliceUniReceived.get(5, TimeUnit.SECONDS));

			aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			bobCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			assertEquals(ChannelState.CLOSED, aliceCh.getState());
			assertEquals(ChannelState.CLOSED, bobCh.getState());
		}
	}

	@Test
	void largeStreamTransferExercisesFlowControlBackpressure() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightWindowConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(128 * 1024L)
				.initialMaxStreamData(64 * 1024L)
				.streamReadBufferBytes(32 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<byte[]> bobReceivedHash = new CompletableFuture<>();

		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				readAllStream(stream).whenComplete((bytes, err) -> {
					if (err != null) {
						bobReceivedHash.completeExceptionally(err);
					} else {
						bobReceivedHash.complete(sha256(bytes));
					}
				});
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightWindowConfig)
				.build();
			 DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					 .userId(bob.getId())
					 .deviceIdentity(bob)
					 .config(tightWindowConfig)
					 .incomingOfferHandler(offer -> offer.accept(bobListener))
					 .build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);

			// 2 MiB payload (> 32x per-stream flow-control window) sent in 32 KiB chunks.
			int totalBytes = 2 * 1024 * 1024;
			byte[] payload = new byte[totalBytes];
			new Random(123456789L).nextBytes(payload);
			byte[] expectedHash = sha256(payload);

			DataStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			int chunkSize = 32 * 1024;
			for (int off = 0; off < totalBytes; off += chunkSize) {
				int len = Math.min(chunkSize, totalBytes - off);
				Buffer chunk = Buffer.buffer(len);
				chunk.appendBytes(payload, off, len);
				boolean fin = (off + len == totalBytes);
				await(fin ? stream.end(chunk) : stream.write(chunk), 15, TimeUnit.SECONDS);
			}

			byte[] actualHash = bobReceivedHash.get(20, TimeUnit.SECONDS);
			assertArrayEquals(expectedHash, actualHash);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void exchangeDatagramsAndRejectOversized() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<byte[]> bobGotDgram = new CompletableFuture<>();
		CompletableFuture<byte[]> aliceGotDgram = new CompletableFuture<>();

		DataChannelListener aliceListener = new DataChannelListener() {
			@Override
			public void onDatagram(DataChannel channel, byte[] datagram) {
				aliceGotDgram.complete(datagram);
			}
		};

		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onDatagram(DataChannel channel, byte[] datagram) {
				bobGotDgram.complete(datagram);
				channel.sendDatagram("pong-dgram".getBytes(StandardCharsets.UTF_8));
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			 DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					 .userId(bob.getId())
					 .deviceIdentity(bob)
					 .config(loopbackConfig())
					 .incomingOfferHandler(offer -> offer.accept(bobListener))
					 .build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), aliceListener).get(15, TimeUnit.SECONDS);
			long maxDgram = aliceCh.getMaxDatagramSize();
			assertTrue(maxDgram > 100, "Expected positive max datagram size, got " + maxDgram);

			byte[] ping = "ping-dgram".getBytes(StandardCharsets.UTF_8);
			aliceCh.sendDatagram(ping).get(5, TimeUnit.SECONDS);
			assertArrayEquals(ping, bobGotDgram.get(5, TimeUnit.SECONDS));
			assertEquals("pong-dgram", new String(aliceGotDgram.get(5, TimeUnit.SECONDS), StandardCharsets.UTF_8));

			byte[] oversized = new byte[(int) maxDgram + 100];
			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceCh.sendDatagram(oversized).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.DATAGRAM_TOO_LARGE,
					((ChannelException) ex.getCause()).getCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void identityBindingAuthenticationPassesAndRejectsMismatch() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		CryptoIdentity impostor = new CryptoIdentity();

		DataChannelConfig strictConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(10))
				.requireIdentityBinding(true)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		// Positive case: both sides sign ephemeral TLS certs with their Ed25519 identity keys.
		InMemorySignalingBus busOk = newBus();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, busOk.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(strictConfig)
				.build();
			 DataChannelManager bobMgr = DataChannelManager.builder(vertx, busOk.endpoint(bob.getId()))
					 .userId(bob.getId())
					 .deviceIdentity(bob)
					 .config(strictConfig)
					 .incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {}))
					 .build()) {

			DataChannel ch = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			assertTrue(ch.isConnected());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// Negative case: Bob presents a certificate bound to impostorKey instead of bob.getId().
		InMemorySignalingBus busBad = newBus();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, busBad.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(strictConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, busBad.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(impostor)
					.config(strictConfig)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {}))
					.build()) {

			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.AUTH_FAILED,
					((ChannelException) ex.getCause()).getCode());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void fingerprintMismatchRejectedByQuicTls() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		// Tamper with ANSWER's certificate fingerprint in flight to simulate MITM / wrong cert.
		InMemorySignalingBus bus = newBus((from, msg) -> {
			if (msg.getType() == SignalType.ANSWER && msg.getCertFingerprint() != null) {
				byte[] tampered = msg.getCertFingerprint();
				tampered[0] ^= 0x5A;
                assertNotNull(msg.getIceUfrag());
                assertNotNull(msg.getIcePassword());
                return SignalMessage.builder(SignalType.ANSWER, msg.getSessionId())
						.iceCredentials(msg.getIceUfrag(), msg.getIcePassword())
						.certFingerprint(tampered)
						.candidates(msg.getCandidates())
						.endOfCandidates(msg.isEndOfCandidates())
						.alpn(msg.getAlpn())
						.build();
			}
			return msg;
		});

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {}))
					.build()) {

			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.AUTH_FAILED,
					((ChannelException) ex.getCause()).getCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void simultaneousOpenGlareResolvesToSingleConnectedChannel() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		// Hold both initial OFFERs briefly until both sides have sent them, guaranteeing true glare.
		CountDownLatch bothOffersSent = new CountDownLatch(2);
		AtomicInteger offerCount = new AtomicInteger();
		InMemorySignalingBus bus = newBus();
		bus.setInterceptor((from, msg) -> {
			if (msg.getType() == SignalType.OFFER && offerCount.incrementAndGet() <= 2) {
				bothOffersSent.countDown();
				try {
					bothOffersSent.await(5, TimeUnit.SECONDS);
				} catch (InterruptedException ignored) {
					Thread.currentThread().interrupt();
				}
			}
			return msg;
		});

		CompletableFuture<byte[]> bobGotStream = new CompletableFuture<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.build()) {

			CompletableFuture<DataChannel> aliceFut = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			CompletableFuture<DataChannel> bobFut = bobMgr.openChannel(alice.getId(), new DataChannelListener() {
				@Override
				public void onStream(DataChannel channel, DataStream stream) {
					readAllStream(stream).thenAccept(bobGotStream::complete);
				}
			});

			DataChannel aliceCh = aliceFut.get(15, TimeUnit.SECONDS);
			DataChannel bobCh = bobFut.get(15, TimeUnit.SECONDS);

			assertTrue(aliceCh.isConnected());
			assertTrue(bobCh.isConnected());
			assertEquals(aliceCh.getSessionId(), bobCh.getSessionId(),
					"Both peers must converge on the same winning session ID after glare");
			assertTrue(aliceCh.isOfferer() != bobCh.isOfferer(),
					"Exactly one peer must remain offerer and the other switch to answerer");

			// Verify end-to-end data flows on the converged channel.
			DataStream s = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			byte[] msg = "glare-converged".getBytes(StandardCharsets.UTF_8);
			await(s.end(Buffer.buffer(msg)), 5, TimeUnit.SECONDS);
			assertArrayEquals(msg, bobGotStream.get(5, TimeUnit.SECONDS));

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void relayOnlyTurnUdpPathAndGracefulDeleteOnClose() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		InetAddress localIp = localNonLoopbackIpv4();
		try (LocalTurnUdpServer turn = LocalTurnUdpServer.start(vertx, localIp, "boson-realm", "turnuser", "turnpass")) {
			IceServer turnServer = IceServer.turn(localIp.getHostAddress(), turn.getPort(),
					TransportType.UDP, "turnuser", "turnpass");

			// Alice is relay-only (no host candidates); Bob has a loopback host candidate.
			DataChannelConfig aliceRelayOnly = DataChannelConfig.builder()
					.connectTimeout(Duration.ofSeconds(15))
					.enableHostCandidates(false)
					.build();
			DataChannelConfig bobHostOnly = loopbackConfig();

			CompletableFuture<byte[]> bobGotPayload = new CompletableFuture<>();
			try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
					.userId(alice.getId())
					.deviceIdentity(alice)
					.iceServerProvider(IceServerProvider.of(List.of(turnServer)))
					.config(aliceRelayOnly)
					.build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
						.userId(bob.getId())
						.deviceIdentity(bob)
						.config(bobHostOnly)
						.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
							@Override
							public void onStream(DataChannel channel, DataStream stream) {
								readAllStream(stream).thenAccept(bobGotPayload::complete);
							}
						}))
						.build()) {

				DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {})
						.get(15, TimeUnit.SECONDS);
				SelectedPair pair = aliceCh.getSelectedPair();
				assertNotNull(pair);
				assertEquals(CandidateType.RELAYED, pair.local().type(),
						"Relay-only offerer must connect via RELAYED TURN candidate");

				byte[] payload = "quic-over-turn-udp-relay".getBytes(StandardCharsets.UTF_8);
				DataStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
				await(stream.end(Buffer.buffer(payload)), 5, TimeUnit.SECONDS);
				assertArrayEquals(payload, bobGotPayload.get(10, TimeUnit.SECONDS));

				// Closing Alice must send TURN Refresh(Lifetime=0) DELETE.
				aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
				assertTrue(turn.awaitDelete(5, TimeUnit.SECONDS),
						"Closing channel must send TURN Lifetime=0 DELETE");

				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		}
	}

	@Test
	void reentrantWriteCallbacksStreamEvictionAndQueuedFinRejection() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(64 * 1024L)
				.initialMaxStreamData(16 * 1024L)
				.streamReadBufferBytes(16 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<DataChannel> bobChannelFuture = new CompletableFuture<>();
		AtomicInteger bobStreamsCompleted = new AtomicInteger();

		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onStateChanged(DataChannel channel, @NonNull ChannelState state) {
				if (state == ChannelState.CONNECTED) {
					bobChannelFuture.complete(channel);
				}
			}

			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				readAllStream(stream).thenRun(bobStreamsCompleted::incrementAndGet);
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(tightConfig)
					.incomingOfferHandler(offer -> offer.accept(bobListener))
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataChannel bobCh = bobChannelFuture.get(15, TimeUnit.SECONDS);

			// 1. Write exceeding stream window with FIN queues pendingWrite; subsequent non-empty write
			//    MUST be rejected immediately, while a repeat empty end() is idempotent.
			DataStream s1 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] big = new byte[48 * 1024];
			Future<Void> w1 = s1.end(Buffer.buffer(big));
			CompletionException afterFinEx = assertThrows(CompletionException.class,
					() -> s1.write(Buffer.buffer(new byte[]{1})).toCompletionStage().toCompletableFuture().join());
			assertInstanceOf(ChannelException.class, afterFinEx.getCause());
			assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) afterFinEx.getCause()).getCode());
			Future<Void> repeatEnd = s1.end();

			// 2. Re-entrant openStream() inside w1 completion callback (runs inline inside flushAllPendingWrites!)
			//    must NOT throw ConcurrentModificationException.
			CompletableFuture<DataStream> reentrantStreamFut = w1.toCompletionStage().toCompletableFuture()
					.thenCompose(v -> aliceCh.openUnidirectionalStream());
			DataStream s2 = reentrantStreamFut.get(10, TimeUnit.SECONDS);
			await(repeatEnd, 10, TimeUnit.SECONDS);

			// 3. Re-entrant close() inside s2 write completion callback must also succeed cleanly.
			CompletableFuture<Void> reentrantClose = s2.end(Buffer.buffer(new byte[32 * 1024]))
					.toCompletionStage().toCompletableFuture()
					.thenCompose(v -> {
						assertEquals(0, ContextualFuture.of(aliceCh.trackedStreamCount()).join(),
								"Completed unidirectional streams must be evicted from streams map");
						return aliceCh.close(0L, "reentrant-close");
					});
			reentrantClose.get(10, TimeUnit.SECONDS);
			assertEquals(ChannelState.CLOSED, aliceCh.getState());
			bobCh.close(0L, "done").get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void streamResetPropagatesErrorCode() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<Throwable> bobReadErr = new CompletableFuture<>();
		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				stream.exceptionHandler(bobReadErr::complete);
				stream.handler(buf -> {});
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> offer.accept(bobListener))
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			await(stream.write(Buffer.buffer("hello")), 5, TimeUnit.SECONDS);
			await(stream.reset(0x42L), 5, TimeUnit.SECONDS);

			Throwable remoteErr = bobReadErr.get(10, TimeUnit.SECONDS);
			assertNotNull(remoteErr);
			Throwable cause = remoteErr instanceof CompletionException ? remoteErr.getCause() : remoteErr;
            assertInstanceOf(ChannelException.class, cause, "Expected ChannelException, got " + cause);
			ChannelException ce = (ChannelException) cause;
			assertEquals(ChannelException.ErrorCode.STREAM_RESET, ce.getCode());
			assertEquals(0x42L, ce.getApplicationErrorCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void alpnMismatchRejectedInsteadOfOverwritingLocalAlpn() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig aliceCfg = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(10))
				.alpn("boson-rpc/1")
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
		DataChannelConfig bobCfg = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(10))
				.alpn("boson-media/1")
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<Throwable> bobCloseCause = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(aliceCfg)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(bobCfg)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onClosed(DataChannel channel, Throwable cause) {
							bobCloseCause.complete(cause);
						}
					}))
					.build()) {

			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			Throwable bobErr = bobCloseCause.get(10, TimeUnit.SECONDS);
            assertInstanceOf(ChannelException.class, bobErr);
			assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR, ((ChannelException) bobErr).getCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void nonZeroPeerAppCloseCodePreservedInOnClosedCause() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<Throwable> bobClosedCause = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onClosed(DataChannel channel, Throwable cause) {
							bobClosedCause.complete(cause);
						}
					}))
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			aliceCh.close(0x2005L, "policy violation").get(5, TimeUnit.SECONDS);

			Throwable err = bobClosedCause.get(10, TimeUnit.SECONDS);
            assertInstanceOf(ChannelException.class, err, "Non-zero peer close must pass ChannelException cause");
			ChannelException ce = (ChannelException) err;
			assertEquals(ChannelException.ErrorCode.CLOSED, ce.getCode());
			assertEquals(0x2005L, ce.getApplicationErrorCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void incomingRejectionConnectTimeoutAndNonTrickleIce() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		// 1. Incoming offer rejected (incomingOfferHandler calls reject -> remote receives signaling CLOSE).
		InMemorySignalingBus rejectBus = newBus();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, rejectBus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, rejectBus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> offer.reject(1))
					.build()) {
			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			ChannelException ce = (ChannelException) ex.getCause();
			assertEquals(ChannelException.ErrorCode.REJECTED, ce.getCode());
			assertEquals(1L, ce.getApplicationErrorCode());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 2. Connect timeout when peer never answers.
		InMemorySignalingBus silentBus = newBus((from, msg) -> null);
		DataChannelConfig shortTimeout = DataChannelConfig.builder()
				.connectTimeout(Duration.ofMillis(400))
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, silentBus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(shortTimeout)
				.build()) {
			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.TIMEOUT, ((ChannelException) ex.getCause()).getCode());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 3. Non-trickle ICE (trickleIce = false) connects and exchanges data cleanly.
		InMemorySignalingBus nonTrickleBus = newBus();
		DataChannelConfig nonTrickleCfg = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.trickleIce(false)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
		CompletableFuture<byte[]> bobGot = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, nonTrickleBus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(nonTrickleCfg)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, nonTrickleBus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(nonTrickleCfg)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							readAllStream(stream).thenAccept(bobGot::complete);
						}
					}))
					.build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream s = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] payload = "non-trickle-ok".getBytes(StandardCharsets.UTF_8);
			await(s.end(Buffer.buffer(payload)), 5, TimeUnit.SECONDS);
			assertArrayEquals(payload, bobGot.get(10, TimeUnit.SECONDS));
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void preWriteReadCanceledReadAndStreamCreditReservation() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		// Bob allows only 1 concurrent peer-initiated bidirectional stream so we can verify credit reservation.
		DataChannelConfig bobCfg = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.maxBidiStreams(1L)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<DataStream> bobStream1 = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(bobCfg)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							bobStream1.complete(stream);
						}
					}))
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);

			// 1. Reserve stream credit immediately on openStream() before any write occurs.
			DataStream s1 = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			CompletionException limitEx = assertThrows(CompletionException.class,
					() -> aliceCh.openStream().join());
            assertInstanceOf(ChannelException.class, limitEx.getCause());
			assertEquals(ChannelException.ErrorCode.QUIC_ERROR,
					((ChannelException) limitEx.getCause()).getCode());

			// 2. Attach handler/endHandler on s1 BEFORE its first write; must stay open instead of firing false EOF.
			byte[] req = "hello-pre-write".getBytes(StandardCharsets.UTF_8);
			byte[] reply1 = "reply-after-pre-write".getBytes(StandardCharsets.UTF_8);
			Buffer reply1Buf = Buffer.buffer();
			CompletableFuture<byte[]> preWriteReply = new CompletableFuture<>();
			AtomicBoolean prematureEnd = new AtomicBoolean();
			s1.endHandler(v -> prematureEnd.set(true))
					.handler(buf -> {
						reply1Buf.appendBuffer(buf);
						if (reply1Buf.length() >= reply1.length) {
							// 3. Detach handler before Bob sends reply2 + FIN; remaining data must buffer safely.
							s1.handler(null);
							preWriteReply.complete(reply1Buf.getBytes());
						}
					});
			assertFalse(prematureEnd.get(), "Pre-write handler must not observe premature EOF");

			await(s1.write(Buffer.buffer(req)), 5, TimeUnit.SECONDS);

			DataStream bobS1 = bobStream1.get(10, TimeUnit.SECONDS);
			Buffer bobReqBuf = Buffer.buffer();
			CompletableFuture<byte[]> bobGotReq = new CompletableFuture<>();
			bobS1.handler(buf -> {
				bobReqBuf.appendBuffer(buf);
				if (bobReqBuf.length() >= req.length) {
					bobGotReq.complete(bobReqBuf.getBytes());
				}
			});
			assertArrayEquals(req, bobGotReq.get(5, TimeUnit.SECONDS));

			await(bobS1.write(Buffer.buffer(reply1)), 5, TimeUnit.SECONDS);
			assertArrayEquals(reply1, preWriteReply.get(5, TimeUnit.SECONDS),
					"Pre-write handler must receive peer reply rather than premature EOF");
			assertFalse(prematureEnd.get(), "Stream must not fire endHandler before peer FIN");

			byte[] reply2 = "preserved-while-detached".getBytes(StandardCharsets.UTF_8);
			await(bobS1.end(Buffer.buffer(reply2)), 5, TimeUnit.SECONDS);

			byte[] gotReply2 = readAllStream(s1).get(5, TimeUnit.SECONDS);
			assertArrayEquals(reply2, gotReply2,
					"Detaching data handler with handler(null) must buffer incoming QUIC stream data until re-attached");

			await(s1.end(), 5, TimeUnit.SECONDS);
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void serializesConcurrentOpensRetiresClosedOffersAndRejectsStaleOffers() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		List<SignalMessage> aliceToBobSignals = new CopyOnWriteArrayList<>();
		InMemorySignalingBus bus = newBus((from, msg) -> {
			if (from.equals(alice.getId())) {
				aliceToBobSignals.add(msg);
			}
			return msg;
		});

		AtomicInteger bobAcceptedCount = new AtomicInteger();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(DataChannelConfig.builder()
							.connectTimeout(Duration.ofSeconds(15))
							.maxOfferAge(Duration.ofSeconds(60))
							.bindAddresses(List.of(localNonLoopbackIpv4()))
							.build())
					.incomingOfferHandler(offer -> {
						bobAcceptedCount.incrementAndGet();
						offer.accept(new DataChannelListener() {});
					})
					.build()) {

			// 1. Two simultaneous openChannel() calls to the same peer serialize cleanly and both connect.
			CompletableFuture<DataChannel> open1 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			CompletableFuture<DataChannel> open2 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			DataChannel ch1 = open1.get(20, TimeUnit.SECONDS);
			DataChannel ch2 = open2.get(20, TimeUnit.SECONDS);
			assertEquals(ChannelState.CONNECTED, ch1.getState());
			assertEquals(ChannelState.CONNECTED, ch2.getState());
			assertEquals(2, bobAcceptedCount.get());

			// 2. Closing an established channel sends a signaling CLOSE tombstone to retire the DHT OFFER.
			ch1.close(0L, "done").get(5, TimeUnit.SECONDS);
			ch2.close(0L, "done").get(5, TimeUnit.SECONDS);

			long deadline = System.currentTimeMillis() + 3000L;
			boolean sawCloseTombstone = false;
			while (System.currentTimeMillis() < deadline) {
				sawCloseTombstone = aliceToBobSignals.stream().anyMatch(m -> m.getType() == SignalType.CLOSE);
				if (sawCloseTombstone) {
					break;
				}
				Thread.sleep(20);
			}
			assertTrue(sawCloseTombstone, "Closing a connected channel must emit a signaling CLOSE tombstone");

			// 3. Stale incoming OFFER (older than maxOfferAge) must be dropped without invoking incomingOfferHandler.
			int beforeStale = bobAcceptedCount.get();
			String staleSession = StringUtils.random(16);
			byte[] dummyFp = new byte[SignalMessage.FINGERPRINT_BYTES];
			Arrays.fill(dummyFp, (byte) 0x3C);
			SignalMessage staleOffer = SignalMessage.builder(SignalType.OFFER, staleSession)
					.iceCredentials("staleUfrag", "stalePassword12345678901")
					.certFingerprint(dummyFp)
					.tieBreaker(999L)
					.createdAt((System.currentTimeMillis() / 1000L) - 3600L)
					.build();
			bus.endpoint(alice.getId()).send(bob.getId(), staleOffer).get(5, TimeUnit.SECONDS);
			Thread.sleep(150);
			assertEquals(beforeStale, bobAcceptedCount.get(),
					"Stale OFFER older than maxOfferAge must be ignored");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void atomicIncomingOfferAdmissionDeduplicatesConcurrentDeliveries() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		List<BiConsumer<Id, SignalMessage>> bobListeners = new CopyOnWriteArrayList<>();
		SignalingChannel manualSignaling = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				bobListeners.add(listener);
				return () -> bobListeners.remove(listener);
			}
		};

		AtomicInteger handlerCalls = new AtomicInteger();
		CountDownLatch enteredHandler = new CountDownLatch(1);
		CountDownLatch releaseHandler = new CountDownLatch(1);

		try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, manualSignaling)
				.userId(bob.getId())
				.deviceIdentity(bob)
				.config(loopbackConfig())
				.incomingOfferHandler(offer -> {
					handlerCalls.incrementAndGet();
					enteredHandler.countDown();
					try {
						releaseHandler.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					offer.accept(new DataChannelListener() {});
				})
				.build()) {

			String sessionId = StringUtils.random(16);
			byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
			Arrays.fill(fp, (byte) 0x22);
			SignalMessage offer = SignalMessage.builder(SignalType.OFFER, sessionId)
					.iceCredentials("dupUfrag", "dupPassword1234567890123")
					.certFingerprint(fp)
					.tieBreaker(555L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			BiConsumer<Id, SignalMessage> bobSink = bobListeners.get(0);
			CompletableFuture<Void> t1 = CompletableFuture.runAsync(() -> bobSink.accept(alice.getId(), offer));
			assertTrue(enteredHandler.await(5, TimeUnit.SECONDS));

			// Second concurrent delivery of the exact same OFFER while t1 is still inside incomingOfferHandler.
			CompletableFuture<Void> t2 = CompletableFuture.runAsync(() -> bobSink.accept(alice.getId(), offer));
			t2.get(5, TimeUnit.SECONDS);

			releaseHandler.countDown();
			t1.get(5, TimeUnit.SECONDS);
			awaitManagerContext(bobMgr);

			assertEquals(1, handlerCalls.get(),
					"Concurrent duplicate OFFERs for the same session must invoke incomingOfferHandler only once");
			assertEquals(1, bobMgr.getActiveChannels().size(),
					"Exactly one DataChannel must be admitted for duplicate OFFER deliveries");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void pauseAndFetchPreserveBufferedPayloadAndControlDelivery() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<DataChannel> bobChFut = new CompletableFuture<>();
		CompletableFuture<DataStream> bobStream = new CompletableFuture<>();
		CompletableFuture<DataStream> bobStream2 = new CompletableFuture<>();
		CompletableFuture<byte[]> pausedOnFinalChunk = new CompletableFuture<>();
		CompletableFuture<Void> stream2Ended = new CompletableFuture<>();
		AtomicReference<Throwable> stream2Error = new AtomicReference<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							if (!bobStream.isDone()) {
								bobChFut.complete(channel);
								// Pause immediately inside onStream so no chunks or FIN are delivered yet.
								stream.pause();
								bobStream.complete(stream);
							} else {
								// Pause synchronously inside dataHandler when the single chunk + FIN arrives.
								bobStream2.complete(stream);
								stream.exceptionHandler(stream2Error::set)
										.endHandler(v -> stream2Ended.complete(null))
										.handler(buf -> {
											stream.pause();
											pausedOnFinalChunk.complete(buf.getBytes());
										});
							}
						}
					}))
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream s = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] part1 = "first-chunk-".getBytes(StandardCharsets.UTF_8);
			await(s.write(Buffer.buffer(part1)), 5, TimeUnit.SECONDS);

			DataStream rx = bobStream.get(10, TimeUnit.SECONDS);
			assertFalse(rx.isWritable());
			assertTrue(rx.isReadable());
			assertThrows(IllegalStateException.class, () -> rx.setWriteQueueMaxSize(1024));
			assertThrows(IllegalStateException.class, () -> rx.drainHandler(v -> {}));
			CompletionException rxWriteEx = assertThrows(CompletionException.class,
					() -> rx.write(Buffer.buffer("nope")).toCompletionStage().toCompletableFuture().join());
			assertInstanceOf(ChannelException.class, rxWriteEx.getCause());

			Buffer received = Buffer.buffer();
			AtomicInteger deliveredChunks = new AtomicInteger();
			CompletableFuture<byte[]> firstChunkDelivered = new CompletableFuture<>();
			CompletableFuture<byte[]> secondChunkDelivered = new CompletableFuture<>();
			CompletableFuture<Void> ended = new CompletableFuture<>();
			rx.endHandler(v -> ended.complete(null))
					.handler(buf -> {
						received.appendBuffer(buf);
						int count = deliveredChunks.incrementAndGet();
						if (count == 1) {
							firstChunkDelivered.complete(buf.getBytes());
						} else if (count == 2) {
							secondChunkDelivered.complete(buf.getBytes());
						}
					});

			// While paused, nothing should be delivered even after the chunk reaches Bob.
			Thread.sleep(150);
			assertEquals(0, deliveredChunks.get(), "Paused stream must not deliver chunks before fetch/resume");
			assertFalse(ended.isDone());

			// fetch(1) delivers exactly one chunk and pauses again.
			rx.fetch(1);
			assertArrayEquals(part1, firstChunkDelivered.get(5, TimeUnit.SECONDS));
			assertEquals(1, deliveredChunks.get());

			// Send second chunk + FIN while demand is back to 0; must stay held until fetched/resumed.
			byte[] part2 = "second-chunk-fin".getBytes(StandardCharsets.UTF_8);
			await(s.end(Buffer.buffer(part2)), 5, TimeUnit.SECONDS);
			Thread.sleep(150);
			assertEquals(1, deliveredChunks.get(), "Stream must remain paused after fetch(1) demand is consumed");
			assertFalse(ended.isDone(), "endHandler must wait while stream is paused");

			// fetch(1) delivers part2 and exhausts demand back to 0; stream is already evicted once FIN
			// and buffer drain complete, while endHandler stays held until resumed.
			DataChannel bobCh = bobChFut.get(5, TimeUnit.SECONDS);
			rx.fetch(1);
			assertArrayEquals(part2, secondChunkDelivered.get(5, TimeUnit.SECONDS));
			Thread.sleep(100);
			assertFalse(ended.isDone(), "endHandler must wait while demand is 0");
			assertEquals(0, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS),
					"Completed receive-only stream must be evicted once FIN arrives and read buffer is empty");

			// resume() observes EOF and fires endHandler.
			rx.resume();
			ended.get(5, TimeUnit.SECONDS);
			byte[] expected = new byte[part1.length + part2.length];
			System.arraycopy(part1, 0, expected, 0, part1.length);
			System.arraycopy(part2, 0, expected, part1.length, part2.length);
			assertArrayEquals(expected, received.getBytes());

			// Pausing inside dataHandler on a single chunk + FIN must hold endHandler until resume(),
			// and closing the channel before resume() must not report CLOSED for that already-completed read.
			DataStream s2 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] finalChunk = "pause-on-final-chunk-fin".getBytes(StandardCharsets.UTF_8);
			await(s2.end(Buffer.buffer(finalChunk)), 5, TimeUnit.SECONDS);
			assertArrayEquals(finalChunk, pausedOnFinalChunk.get(5, TimeUnit.SECONDS));
			Thread.sleep(100);
			assertFalse(stream2Ended.isDone(),
					"endHandler must not fire while paused inside dataHandler on the final chunk");
			assertEquals(0, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS));

			bobCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			assertNull(stream2Error.get(),
					"Closing the channel must not report CLOSED for a stream whose read side already finished");
			bobStream2.get(5, TimeUnit.SECONDS).resume();
			stream2Ended.get(5, TimeUnit.SECONDS);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void finOnlyStreamEndsWithoutADataHandler() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();
		// Disable keepalive so the idle connection cannot accidentally wake native reads before resume().
		DataChannelConfig noKeepaliveConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.idleTimeout(Duration.ofSeconds(15))
				.keepaliveInterval(Duration.ZERO)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		AtomicInteger streamIndex = new AtomicInteger();
		CompletableFuture<DataChannel> ended = new CompletableFuture<>();
		CompletableFuture<DataStream> pausedEndOnlyStream = new CompletableFuture<>();
		CompletableFuture<Void> pausedEndOnlyEnded = new CompletableFuture<>();
		CompletableFuture<byte[]> closeInHandlerPayload = new CompletableFuture<>();
		CompletableFuture<Void> closeInHandlerEnded = new CompletableFuture<>();
		AtomicReference<Throwable> closeInHandlerError = new AtomicReference<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
					.userId(alice.getId())
					.deviceIdentity(alice)
					.config(noKeepaliveConfig)
					.build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
						.userId(bob.getId())
						.deviceIdentity(bob)
						.config(noKeepaliveConfig)
						.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
							@Override
							public void onStream(DataChannel channel, DataStream stream) {
								int idx = streamIndex.getAndIncrement();
								if (idx == 0) {
									stream.endHandler(v -> ended.complete(channel));
								} else if (idx == 1) {
									stream.pause();
									stream.endHandler(v -> pausedEndOnlyEnded.complete(null));
									pausedEndOnlyStream.complete(stream);
								} else {
									stream.exceptionHandler(closeInHandlerError::set)
											.endHandler(v -> closeInHandlerEnded.complete(null))
											.handler(buf -> {
												closeInHandlerPayload.complete(buf.getBytes());
												channel.close(0L, "done-in-final-callback");
											});
								}
							}
						}))
						.build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream tx = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			await(tx.end(), 5, TimeUnit.SECONDS);
			DataChannel bobCh = ended.get(5, TimeUnit.SECONDS);
			assertEquals(0, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS));

			// Resuming a paused end-only stream on a genuinely idle connection (keepalive disabled)
			// must still read FIN and fire endHandler.
			DataStream tx2 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			await(tx2.end(), 5, TimeUnit.SECONDS);
			DataStream rx2 = pausedEndOnlyStream.get(5, TimeUnit.SECONDS);
			Thread.sleep(150);
			assertFalse(pausedEndOnlyEnded.isDone(), "Paused end-only stream must hold FIN until resumed");
			rx2.resume();
			pausedEndOnlyEnded.get(2, TimeUnit.SECONDS);
			assertEquals(0, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS));

			// Resetting an already-completed receive-only stream must not stash a writeError for its absent
			// write direction and deliver it to a subsequently attached exceptionHandler.
			await(rx2.reset(0x7L), 5, TimeUnit.SECONDS);
			AtomicReference<Throwable> lateResetErr = new AtomicReference<>();
			rx2.exceptionHandler(lateResetErr::set);
			CountDownLatch flushed = new CountDownLatch(1);
			bobCh.runOnContext(() -> bobCh.deferOnContext(flushed::countDown));
			assertTrue(flushed.await(5, TimeUnit.SECONDS));
			assertNull(lateResetErr.get(),
					"Resetting a completed receive-only stream must not store an error for its absent write side");

			// Closing the channel inline from the final dataHandler callback (payload + FIN together)
			// must preserve clean EOF instead of replacing it with CLOSED.
			DataStream tx3 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] msg = "close-inline-on-final-chunk".getBytes(StandardCharsets.UTF_8);
			await(tx3.end(Buffer.buffer(msg)), 5, TimeUnit.SECONDS);
			assertArrayEquals(msg, closeInHandlerPayload.get(5, TimeUnit.SECONDS));
			closeInHandlerEnded.get(5, TimeUnit.SECONDS);
			assertNull(closeInHandlerError.get(),
					"Inline channel close on final payload+FIN must not report CLOSED error");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void writeQueueBackpressureDrainHandlerAndCallerCancelIsolation() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(32 * 1024L)
				.initialMaxStreamData(16 * 1024L)
				.streamReadBufferBytes(16 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<DataChannel> bobChFut = new CompletableFuture<>();
		CompletableFuture<DataStream> bobStreamFut = new CompletableFuture<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(tightConfig)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							stream.pause();
							bobChFut.complete(channel);
							bobStreamFut.complete(stream);
						}
					}))
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream tx = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			tx.setWriteQueueMaxSize(16 * 1024);

			CompletableFuture<Void> drained = new CompletableFuture<>();
			tx.drainHandler(v -> drained.complete(null));

			// Push 64 KiB (4x the 16 KiB stream flow-control window) while Bob is paused so QUIC backpressure
			// keeps queuedWriteBytes above writeQueueMaxSize.
			int totalBytes = 64 * 1024;
			byte[] payload = new byte[totalBytes];
			new Random(424242L).nextBytes(payload);
			for (int off = 0; off < totalBytes; off += 16 * 1024) {
				Buffer chunk = Buffer.buffer(16 * 1024);
				chunk.appendBytes(payload, off, 16 * 1024);
				tx.write(chunk);
			}
			assertTrue(tx.writeQueueFull(), "writeQueueFull() must reflect backpressure immediately");

			DataChannel bobCh = bobChFut.get(10, TimeUnit.SECONDS);
			DataStream rx = bobStreamFut.get(10, TimeUnit.SECONDS);
			Thread.sleep(150);
			assertFalse(drained.isDone(), "drainHandler must not fire while peer is paused and QUIC window is full");

			// Resuming Bob drains QUIC receive window, unblocks Alice's pending writes, and fires drainHandler.
			CompletableFuture<byte[]> bobReceived = readAllStream(rx);
			rx.resume();
			drained.get(10, TimeUnit.SECONDS);
			assertFalse(tx.writeQueueFull(), "writeQueueFull() must clear once drainHandler fires");

			// Pipe may register only after the previous handler has already seen the queue drain.
			CompletableFuture<Void> lateDrain = new CompletableFuture<>();
			tx.drainHandler(v -> lateDrain.complete(null));
			lateDrain.get(5, TimeUnit.SECONDS);

			await(tx.end(), 5, TimeUnit.SECONDS);
			assertArrayEquals(payload, bobReceived.get(10, TimeUnit.SECONDS));

			// whenReady() completes with the connected channel; canceling one caller's whenClosed()
			// must not cancel another caller's whenClosed().
			assertSame(aliceCh, aliceCh.whenReady().get(5, TimeUnit.SECONDS));
			CompletableFuture<Void> canceledClose = aliceCh.whenClosed();
			CompletableFuture<Void> observedClose = aliceCh.whenClosed();
			assertTrue(canceledClose.cancel(true));
			assertFalse(observedClose.isDone(), "Canceling one whenClosed() must not affect other callers");

			aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			observedClose.get(5, TimeUnit.SECONDS);
			bobCh.whenClosed().get(5, TimeUnit.SECONDS);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void bidirectionalNetSocketTunnelPipesAcrossDataStream() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(128 * 1024L)
				.initialMaxStreamData(64 * 1024L)
				.streamReadBufferBytes(32 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		// Upstream echo TCP server on Bob's side.
		NetServer echoServer = vertx.createNetServer();
		echoServer.connectHandler(sock -> sock.pipeTo(sock));
		int echoPort = await(echoServer.listen(0, "127.0.0.1"), 5, TimeUnit.SECONDS).actualPort();

		NetClient bobUpstreamClient = vertx.createNetClient();
		NetServer aliceTunnelEntry = vertx.createNetServer();
		NetClient appClient = vertx.createNetClient();

		CompletableFuture<Void> bobInboundPipe = new CompletableFuture<>();
		CompletableFuture<Void> bobOutboundPipe = new CompletableFuture<>();
		CompletableFuture<Void> aliceInboundPipe = new CompletableFuture<>();
		CompletableFuture<Void> aliceOutboundPipe = new CompletableFuture<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(tightConfig)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							// Pause stream until the upstream NetSocket connects, then pipe both directions.
							stream.pause();
							stream.setWriteQueueMaxSize(32 * 1024);
							bobUpstreamClient.connect(echoPort, "127.0.0.1").onComplete(ar -> {
								if (ar.failed()) {
									stream.reset(1L);
									bobInboundPipe.completeExceptionally(ar.cause());
									bobOutboundPipe.completeExceptionally(ar.cause());
									return;
								}
								NetSocket backend = ar.result();
								backend.setWriteQueueMaxSize(32 * 1024);
								stream.pipeTo(backend).onComplete(r -> {
									if (r.succeeded()) {
										bobInboundPipe.complete(null);
									} else {
										bobInboundPipe.completeExceptionally(r.cause());
									}
								});
								backend.pipeTo(stream).onComplete(r -> {
									if (r.succeeded()) {
										bobOutboundPipe.complete(null);
									} else {
										bobOutboundPipe.completeExceptionally(r.cause());
									}
								});
								stream.resume();
							});
						}
					}))
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);

			// Local TCP tunnel entry on Alice's side: each TCP socket opens a DataStream and pipes bidirectionally.
			aliceTunnelEntry.connectHandler(frontend -> {
				frontend.pause();
				frontend.setWriteQueueMaxSize(32 * 1024);
				aliceCh.openStream().whenComplete((stream, err) -> {
					if (err != null) {
						frontend.close();
						aliceOutboundPipe.completeExceptionally(err);
						aliceInboundPipe.completeExceptionally(err);
						return;
					}
					stream.setWriteQueueMaxSize(32 * 1024);
					frontend.pipeTo(stream).onComplete(r -> {
						if (r.succeeded()) {
							aliceOutboundPipe.complete(null);
						} else {
							aliceOutboundPipe.completeExceptionally(r.cause());
						}
					});
					stream.pipeTo(frontend).onComplete(r -> {
						if (r.succeeded()) {
							aliceInboundPipe.complete(null);
						} else {
							aliceInboundPipe.completeExceptionally(r.cause());
						}
					});
					frontend.resume();
				});
			});
			int tunnelPort = await(aliceTunnelEntry.listen(0, "127.0.0.1"), 5, TimeUnit.SECONDS).actualPort();

			// Pump 1 MiB through the TCP -> DataStream -> DataStream -> TCP echo -> back tunnel
			// while reading concurrently on the same NetSocket.
			int totalBytes = 1024 * 1024;
			byte[] payload = new byte[totalBytes];
			new Random(987654321L).nextBytes(payload);
			byte[] expectedHash = sha256(payload);

			NetSocket clientSock = await(appClient.connect(tunnelPort, "127.0.0.1"), 5, TimeUnit.SECONDS);
			Buffer echoed = Buffer.buffer(totalBytes);
			CompletableFuture<byte[]> echoedHash = new CompletableFuture<>();
			clientSock.exceptionHandler(echoedHash::completeExceptionally);
			clientSock.handler(buf -> {
				echoed.appendBuffer(buf);
				if (echoed.length() >= totalBytes) {
					echoedHash.complete(sha256(echoed.getBytes()));
				}
			});

			int chunkSize = 16 * 1024;
			for (int off = 0; off < totalBytes; off += chunkSize) {
				int len = Math.min(chunkSize, totalBytes - off);
				Buffer chunk = Buffer.buffer(len);
				chunk.appendBytes(payload, off, len);
				await(clientSock.write(chunk), 15, TimeUnit.SECONDS);
			}

			assertArrayEquals(expectedHash, echoedHash.get(20, TimeUnit.SECONDS),
					"1 MiB full-duplex NetSocket <-> DataStream tunnel echo must preserve exact bytes");

			// Closing the client socket must propagate EOF cleanly across all 4 pipes.
			await(clientSock.end(), 5, TimeUnit.SECONDS);
			aliceOutboundPipe.get(10, TimeUnit.SECONDS);
			bobInboundPipe.get(10, TimeUnit.SECONDS);
			bobOutboundPipe.get(10, TimeUnit.SECONDS);
			aliceInboundPipe.get(10, TimeUnit.SECONDS);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		} finally {
			await(appClient.close(), 5, TimeUnit.SECONDS);
			await(aliceTunnelEntry.close(), 5, TimeUnit.SECONDS);
			await(bobUpstreamClient.close(), 5, TimeUnit.SECONDS);
			await(echoServer.close(), 5, TimeUnit.SECONDS);
		}
	}

	@Test
	void settlesCurrentOpenWhenNextQueuedOpenThrowsSynchronously() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						// Destroy Alice's identity key before open1 finishes so open2 throws synchronously
						// inside ChannelCertificate.generate() when the queue advances.
						alice.destroy();
						offer.accept(new DataChannelListener() {});
					})
					.build()) {

			CompletableFuture<DataChannel> open1 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			CompletableFuture<DataChannel> open2 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});

			// open1 MUST settle cleanly even though open2 throws synchronously during startup.
			DataChannel ch1 = open1.get(15, TimeUnit.SECONDS);
			assertEquals(ChannelState.CONNECTED, ch1.getState());

			// open2 MUST fail cleanly (never hang) and be dequeued.
			assertThrows(CompletionException.class, open2::join);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void serializesInboundAndOutboundNegotiationsForSamePeer() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		List<SignalMessage> bobToAliceSignals = new CopyOnWriteArrayList<>();
		InMemorySignalingBus bus = newBus((from, msg) -> {
			if (from.equals(bob.getId())) {
				bobToAliceSignals.add(msg);
			}
			return msg;
		});

		AtomicReference<DataChannelManager> bobMgrRef = new AtomicReference<>();
		CompletableFuture<DataChannel> bobOutboundFuture = new CompletableFuture<>();
		AtomicInteger aliceIncomingCount = new AtomicInteger();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.incomingOfferHandler(offer -> {
					aliceIncomingCount.incrementAndGet();
					offer.accept(new DataChannelListener() {});
				})
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						// Immediately call openChannel(alice.getId()) while Bob's inbound answerer handshake is pending.
						bobMgrRef.get().openChannel(alice.getId(), new DataChannelListener() {})
								.whenComplete((ch, err) -> {
									if (err != null) {
										bobOutboundFuture.completeExceptionally(err);
									} else {
										bobOutboundFuture.complete(ch);
									}
								});
						offer.accept(new DataChannelListener() {});
					})
					.build()) {
			bobMgrRef.set(bobMgr);

			DataChannel aliceToBob = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataChannel bobToAlice = bobOutboundFuture.get(15, TimeUnit.SECONDS);

			assertEquals(ChannelState.CONNECTED, aliceToBob.getState());
			assertEquals(ChannelState.CONNECTED, bobToAlice.getState());
			assertEquals(1, aliceIncomingCount.get());

			// Bob's ANSWER for Alice's offer must be emitted BEFORE Bob's queued outbound OFFER.
			int firstAnswerIdx = -1;
			int firstOfferIdx = -1;
			for (int i = 0; i < bobToAliceSignals.size(); i++) {
				SignalType t = bobToAliceSignals.get(i).getType();
				if (t == SignalType.ANSWER && firstAnswerIdx < 0) {
					firstAnswerIdx = i;
				} else if (t == SignalType.OFFER && firstOfferIdx < 0) {
					firstOfferIdx = i;
				}
			}
			assertTrue(firstAnswerIdx >= 0 && firstOfferIdx > firstAnswerIdx,
					"Bob's ANSWER must precede Bob's deferred outbound OFFER (answerIdx="
							+ firstAnswerIdx + ", offerIdx=" + firstOfferIdx + ")");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void serializesDistinctInboundOffersAndDisposesUnusedChannelsSilently() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		// 1. Verify disposeUnusedSilently() invokes no listener callbacks at all.
		AtomicInteger spuriousCallbacks = new AtomicInteger();
		String dummySid = StringUtils.random(16);
		DataChannel unused = new DataChannel(
				vertx, alice, bob.getId(), dummySid, true, 1L, loopbackConfig(), null,
				new SignalingChannel() {
					@Override
					public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
						return CompletableFuture.completedFuture(null);
					}

					@Override
					public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
						return () -> {};
					}
				},
				() -> CompletableFuture.completedFuture(List.of()),
				new DataChannelListener() {
					@Override
					public void onStateChanged(DataChannel channel, @NonNull ChannelState state) {
						spuriousCallbacks.incrementAndGet();
					}

					@Override
					public void onClosed(DataChannel channel, Throwable cause) {
						spuriousCallbacks.incrementAndGet();
					}
				},
				ch -> spuriousCallbacks.incrementAndGet());
		unused.disposeUnusedSilently();
		Thread.sleep(50);
		assertEquals(0, spuriousCallbacks.get(),
				"disposeUnusedSilently() must not invoke onStateChanged, onClosed, or onTerminateCallback");

		// 2. Two distinct concurrent inbound OFFERs from the same peer are serialized so ANSWER #2
		//    is never published while inbound handshake #1 is still pending.
		List<BiConsumer<Id, SignalMessage>> aliceListeners = new CopyOnWriteArrayList<>();
		List<BiConsumer<Id, SignalMessage>> bobListeners = new CopyOnWriteArrayList<>();
		List<SignalMessage> bobAnswers = new CopyOnWriteArrayList<>();
		AtomicInteger connectedBeforeSecondAnswer = new AtomicInteger();
		AtomicInteger bobConnectedCount = new AtomicInteger();
		java.util.concurrent.ExecutorService deliveryExec = java.util.concurrent.Executors.newSingleThreadExecutor();
		try {
			SignalingChannel aliceEndpoint = new SignalingChannel() {
				@Override
				public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
					byte[] wire;
					try {
						wire = SignalCodec.encode(message);
					} catch (ChannelException e) {
						return CompletableFuture.failedFuture(e);
					}
					deliveryExec.execute(() -> {
						SignalMessage decoded;
						try {
							decoded = SignalCodec.decode(wire);
						} catch (ChannelException e) {
							throw new AssertionError(e);
						}
						for (BiConsumer<Id, SignalMessage> l : bobListeners) {
							l.accept(alice.getId(), decoded);
						}
					});
					return CompletableFuture.completedFuture(null);
				}

				@Override
				public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
					aliceListeners.add(listener);
					return () -> aliceListeners.remove(listener);
				}
			};
			SignalingChannel bobEndpoint = new SignalingChannel() {
				@Override
				public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
					if (message.getType() == SignalType.ANSWER) {
						bobAnswers.add(message);
						if (bobAnswers.size() == 2) {
							connectedBeforeSecondAnswer.set(bobConnectedCount.get());
						}
					}
					byte[] wire;
					try {
						wire = SignalCodec.encode(message);
					} catch (ChannelException e) {
						return CompletableFuture.failedFuture(e);
					}
					deliveryExec.execute(() -> {
						SignalMessage decoded;
						try {
							decoded = SignalCodec.decode(wire);
						} catch (ChannelException e) {
							throw new AssertionError(e);
						}
						for (BiConsumer<Id, SignalMessage> l : aliceListeners) {
							l.accept(bob.getId(), decoded);
						}
					});
					return CompletableFuture.completedFuture(null);
				}

				@Override
				public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
					bobListeners.add(listener);
					return () -> bobListeners.remove(listener);
				}
			};

			// Two separate Alice managers sharing alice.getId() simulate a remote peer sending two
			// distinct OFFERs concurrently without serializing them.
			try (DataChannelManager aliceMgr1 = DataChannelManager.builder(vertx, aliceEndpoint)
					.userId(alice.getId())
					.deviceIdentity(alice)
					.config(loopbackConfig())
					.build();
				DataChannelManager aliceMgr2 = DataChannelManager.builder(vertx, aliceEndpoint)
						.userId(alice.getId())
						.deviceIdentity(alice)
						.config(loopbackConfig())
						.build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bobEndpoint)
						.userId(bob.getId())
						.deviceIdentity(bob)
						.config(loopbackConfig())
						.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
							@Override
							public void onStateChanged(DataChannel channel, @NonNull ChannelState state) {
								if (state == ChannelState.CONNECTED) {
									bobConnectedCount.incrementAndGet();
								}
							}
						}))
						.build()) {

				CompletableFuture<DataChannel> ch1Fut = aliceMgr1.openChannel(bob.getId(), new DataChannelListener() {});
				CompletableFuture<DataChannel> ch2Fut = aliceMgr2.openChannel(bob.getId(), new DataChannelListener() {});

				DataChannel ch1 = ch1Fut.get(20, TimeUnit.SECONDS);
				DataChannel ch2 = ch2Fut.get(20, TimeUnit.SECONDS);
				assertEquals(ChannelState.CONNECTED, ch1.getState());
				assertEquals(ChannelState.CONNECTED, ch2.getState());
				assertEquals(2, bobAnswers.size());
				assertEquals(1, connectedBeforeSecondAnswer.get(),
						"Second distinct inbound OFFER must not publish its ANSWER until the first inbound finishes");

				aliceMgr1.closeAll().get(5, TimeUnit.SECONDS);
				aliceMgr2.closeAll().get(5, TimeUnit.SECONDS);
				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		} finally {
			deliveryExec.shutdownNow();
		}
	}

	@Test
	void promotedOfferHonorsCloseDuringHandlerAndRejectionSendThrowReleasesReservation() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		// 1. CLOSE arriving while a promoted queued offer is inside incomingOfferHandler cancels it and releases reservation.
		List<BiConsumer<Id, SignalMessage>> bobSinks = new CopyOnWriteArrayList<>();
		CountDownLatch bobSentOutboundOffer = new CountDownLatch(1);
		SignalingChannel manualSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				if (message.getType() == SignalType.OFFER) {
					bobSentOutboundOffer.countDown();
				}
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				bobSinks.add(listener);
				return () -> bobSinks.remove(listener);
			}
		};

		String sid1 = StringUtils.random(16);
		String sid2 = StringUtils.random(16);
		byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
		Arrays.fill(fp, (byte) 0x44);

		CountDownLatch offer2InHandler = new CountDownLatch(1);
		AtomicInteger offer2ClosedCallbacks = new AtomicInteger();
		AtomicReference<DataChannelManager> bobMgrRef = new AtomicReference<>();
		AtomicReference<CompletableFuture<DataChannel>> bobOutboundRef = new AtomicReference<>();

		try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, manualSig)
				.userId(bob.getId())
				.deviceIdentity(bob)
				.config(loopbackConfig())
				.incomingOfferHandler(offer -> {
					if (Objects.equals(sid2, offer.getSessionId())) {
						// Deliver CLOSE(sid2) re-entrantly and queue an outbound open while offer2 is admitting.
						bobSinks.get(0).accept(alice.getId(),
								SignalMessage.builder(SignalType.CLOSE, sid2).reasonCode(0).build());
						bobOutboundRef.set(bobMgrRef.get().openChannel(alice.getId(), new DataChannelListener() {}));
						offer2InHandler.countDown();
						offer.accept(new DataChannelListener() {
							@Override
							public void onClosed(DataChannel channel, Throwable cause) {
								offer2ClosedCallbacks.incrementAndGet();
							}
						});
						return;
					}
					offer.accept(new DataChannelListener() {});
				})
				.build()) {
			bobMgrRef.set(bobMgr);

			BiConsumer<Id, SignalMessage> sink = bobSinks.get(0);
			SignalMessage offer1 = SignalMessage.builder(SignalType.OFFER, sid1)
					.iceCredentials("ufrag1", "password1111111111111111")
					.certFingerprint(fp)
					.tieBreaker(10L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();
			SignalMessage offer2 = SignalMessage.builder(SignalType.OFFER, sid2)
					.iceCredentials("ufrag2", "password2222222222222222")
					.certFingerprint(fp)
					.tieBreaker(20L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			// Admit offer1, queue offer2 behind it, then cancel offer1 so offer2 is promoted.
			sink.accept(alice.getId(), offer1);
			awaitManagerContext(bobMgr);
			assertEquals(1, bobMgr.getActiveChannels().size());
			sink.accept(alice.getId(), offer2);
			awaitManagerContext(bobMgr);

			sink.accept(alice.getId(), SignalMessage.builder(SignalType.CLOSE, sid1).reasonCode(0).build());
			assertTrue(offer2InHandler.await(5, TimeUnit.SECONDS), "offer2 must be promoted when offer1 closes");

			// offer2 must have been canceled without creating a channel, and bobOutbound must start promptly.
			assertTrue(bobSentOutboundOffer.await(5, TimeUnit.SECONDS),
					"Queued outbound open must start once canceled promoted offer releases reservation");
			assertEquals(0, offer2ClosedCallbacks.get(), "Canceled promoted offer must not start an answerer");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			assertThrows(CompletionException.class, () -> bobOutboundRef.get().join());
		}

		// 2. Synchronous throw from signaling.send() during rejection must still release inbound reservation.
		List<BiConsumer<Id, SignalMessage>> rejectSinks = new CopyOnWriteArrayList<>();
		CountDownLatch outboundStartedAfterRejectThrow = new CountDownLatch(1);
		SignalingChannel throwingRejectSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				if (message.getType() == SignalType.CLOSE) {
					throw new java.util.concurrent.RejectedExecutionException("signaling executor full");
				}
				if (message.getType() == SignalType.OFFER) {
					outboundStartedAfterRejectThrow.countDown();
				}
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				rejectSinks.add(listener);
				return () -> rejectSinks.remove(listener);
			}
		};

		try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, throwingRejectSig)
				.userId(bob.getId())
				.deviceIdentity(bob)
				.config(loopbackConfig())
				.incomingOfferHandler(offer -> offer.reject(1))
				.build()) {
			String sid3 = StringUtils.random(16);
			SignalMessage offer3 = SignalMessage.builder(SignalType.OFFER, sid3)
					.iceCredentials("ufrag3", "password3333333333333333")
					.certFingerprint(fp)
					.tieBreaker(30L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			// Rejection send throws synchronously, yet inbound reservation must be released.
			rejectSinks.get(0).accept(alice.getId(), offer3);
			awaitManagerContext(bobMgr);

			CompletableFuture<DataChannel> outbound = bobMgr.openChannel(alice.getId(), new DataChannelListener() {});
			assertTrue(outboundStartedAfterRejectThrow.await(5, TimeUnit.SECONDS),
					"openChannel() must not stall after rejection signaling.send() throws synchronously");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			assertThrows(CompletionException.class, outbound::join);
		}
	}

	@Test
	void queuedOfferRetainsRefreshedOfferSnapshotsAndSurvivesEnqueuePromotionRace() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
		Arrays.fill(fp, (byte) 0x55);

		// 1. Refreshed cumulative OFFER snapshot arriving while queued must merge candidates + eoc.
		List<BiConsumer<Id, SignalMessage>> bobSinks = new CopyOnWriteArrayList<>();
		SignalingChannel manualSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				bobSinks.add(listener);
				return () -> bobSinks.remove(listener);
			}
		};

		String sid1 = StringUtils.random(16);
		String sid2 = StringUtils.random(16);
		CompletableFuture<SignalMessage> promotedOffer2 = new CompletableFuture<>();

		try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, manualSig)
				.userId(bob.getId())
				.deviceIdentity(bob)
				.config(loopbackConfig())
				.incomingOfferHandler(offer -> {
					if (Objects.equals(sid2, offer.getSessionId())) {
						promotedOffer2.complete(offer.getSignalMessage());
					}
					offer.accept(new DataChannelListener() {});
				})
				.build()) {
			BiConsumer<Id, SignalMessage> sink = bobSinks.get(0);
			SignalMessage offer1 = SignalMessage.builder(SignalType.OFFER, sid1)
					.iceCredentials("ufrag1", "password1111111111111111")
					.certFingerprint(fp)
					.tieBreaker(10L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();
			SignalMessage offer2Initial = SignalMessage.builder(SignalType.OFFER, sid2)
					.iceCredentials("ufrag2", "password2222222222222222")
					.certFingerprint(fp)
					.tieBreaker(20L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();
			SignalCandidate cand = new SignalCandidate(1, CandidateType.HOST,
					io.bosonnetwork.ice.TransportType.UDP, 2130706431L,
					new InetSocketAddress(InetAddress.getByName("192.0.2.99"), 54321));
			SignalMessage offer2Refreshed = SignalMessage.builder(SignalType.OFFER, sid2)
					.iceCredentials("ufrag2", "password2222222222222222")
					.certFingerprint(fp)
					.addCandidate(cand)
					.endOfCandidates(true)
					.tieBreaker(20L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			sink.accept(alice.getId(), offer1);
			sink.accept(alice.getId(), offer2Initial);
			sink.accept(alice.getId(), offer2Refreshed);
			sink.accept(alice.getId(), SignalMessage.builder(SignalType.CLOSE, sid1).reasonCode(0).build());

			SignalMessage got = promotedOffer2.get(5, TimeUnit.SECONDS);
			assertEquals(1, got.getCandidates().size(),
					"Refreshed OFFER snapshot must merge candidates into queued offer before promotion");
			assertTrue(got.isEndOfCandidates(),
					"Refreshed OFFER snapshot must preserve endOfCandidates into queued offer");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 2. Concurrent enqueue of offerB while offerA finishes must never drop offerB.
		List<BiConsumer<Id, SignalMessage>> raceSinks = new CopyOnWriteArrayList<>();
		SignalingChannel raceSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				raceSinks.add(listener);
				return () -> raceSinks.remove(listener);
			}
		};

		for (int i = 0; i < 20; i++) {
			String sidA = StringUtils.random(16);
			String sidB = StringUtils.random(16);
			CompletableFuture<Boolean> sawB = new CompletableFuture<>();
			raceSinks.clear();

			try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, raceSig)
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						if (Objects.equals(sidB, offer.getSessionId())) {
							sawB.complete(true);
						}
						offer.accept(new DataChannelListener() {});
					})
					.build()) {
				BiConsumer<Id, SignalMessage> sink = raceSinks.get(0);
				long nowSec = System.currentTimeMillis() / 1000L;
				SignalMessage offerA = SignalMessage.builder(SignalType.OFFER, sidA)
						.iceCredentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
						.certFingerprint(fp)
						.tieBreaker(100L + i)
						.createdAt(nowSec)
						.build();
				SignalMessage offerB = SignalMessage.builder(SignalType.OFFER, sidB)
						.iceCredentials("ufragB", "passwordBBBBBBBBBBBBBBBB")
						.certFingerprint(fp)
						.tieBreaker(200L + i)
						.createdAt(nowSec)
						.build();

				sink.accept(alice.getId(), offerA);
				CountDownLatch go = new CountDownLatch(1);
				CompletableFuture<Void> tCloseA = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(alice.getId(), SignalMessage.builder(SignalType.CLOSE, sidA).reasonCode(0).build());
				});
				CompletableFuture<Void> tOfferB = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(alice.getId(), offerB);
				});
				go.countDown();
				CompletableFuture.allOf(tCloseA, tOfferB).get(5, TimeUnit.SECONDS);
				assertTrue(sawB.get(5, TimeUnit.SECONDS),
						"Queued offerB must never be dropped when enqueue races with offerA completion (iter=" + i + ")");

				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		}

		// 3. Retransmitted empty OFFER arriving while a queued entry already has CANDIDATES + eoc
		//    must preserve those queued candidates even when racing with promotion.
		SignalCandidate queuedCand = new SignalCandidate(1, CandidateType.HOST,
				io.bosonnetwork.ice.TransportType.UDP, 2130706431L,
				new InetSocketAddress(InetAddress.getByName("192.0.2.101"), 55555));
		for (int i = 0; i < 20; i++) {
			String sidA = StringUtils.random(16);
			String sidB = StringUtils.random(16);
			CompletableFuture<SignalMessage> admittedB = new CompletableFuture<>();
			raceSinks.clear();

			try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, raceSig)
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						if (Objects.equals(sidB, offer.getSessionId())) {
							admittedB.complete(offer.getSignalMessage());
						}
						offer.accept(new DataChannelListener() {});
					})
					.build()) {
				BiConsumer<Id, SignalMessage> sink = raceSinks.get(0);
				long nowSec = System.currentTimeMillis() / 1000L;
				SignalMessage offerA = SignalMessage.builder(SignalType.OFFER, sidA)
						.iceCredentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
						.certFingerprint(fp)
						.tieBreaker(300L + i)
						.createdAt(nowSec)
						.build();
				SignalMessage offerBEmpty = SignalMessage.builder(SignalType.OFFER, sidB)
						.iceCredentials("ufragB", "passwordBBBBBBBBBBBBBBBB")
						.certFingerprint(fp)
						.tieBreaker(400L + i)
						.createdAt(nowSec)
						.build();
				SignalMessage candsB = SignalMessage.builder(SignalType.CANDIDATES, sidB)
						.addCandidate(queuedCand)
						.endOfCandidates(true)
						.build();

				sink.accept(alice.getId(), offerA);
				sink.accept(alice.getId(), offerBEmpty);
				sink.accept(alice.getId(), candsB);

				CountDownLatch go = new CountDownLatch(1);
				CompletableFuture<Void> tCloseA = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(alice.getId(), SignalMessage.builder(SignalType.CLOSE, sidA).reasonCode(0).build());
				});
				CompletableFuture<Void> tRetransmitB = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(alice.getId(), offerBEmpty);
				});
				go.countDown();
				CompletableFuture.allOf(tCloseA, tRetransmitB).get(5, TimeUnit.SECONDS);

				SignalMessage gotB = admittedB.get(5, TimeUnit.SECONDS);
				assertEquals(1, gotB.getCandidates().size(),
						"Retransmitted empty OFFER must not discard queued CANDIDATES during promotion (iter=" + i + ")");
				assertTrue(gotB.isEndOfCandidates(),
						"Retransmitted empty OFFER must not discard queued endOfCandidates (iter=" + i + ")");

				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		}
	}

	@Test
	void sessionIdsAreUniqueAndIceServerShortcutWiresAndClosesOwnedProvider() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		SignalingChannel noopSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				return () -> {};
			}
		};

		try (DataChannelManager mgr = DataChannelManager.builder(vertx, noopSig)
				.userId(alice.getId())
				.deviceIdentity(alice)
				.iceServer(Id.random(), "http://127.0.0.1:1/turn")
				.build()) {
			java.util.Set<String> ids = new java.util.HashSet<>();
			for (int i = 0; i < 100; i++) {
				String sid = mgr.newSessionId();
				assertTrue(sid.length() >= SignalMessage.MIN_SESSION_ID_LENGTH
						&& sid.length() <= SignalMessage.MAX_SESSION_ID_LENGTH);
				assertTrue(ids.add(sid), "Duplicate session ID generated: " + sid);
			}
			mgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void congestionControlAlgorithmsConnectAndTransferData() throws Exception {
		byte[] payload = new byte[64 * 1024];
		new Random(20261214L).nextBytes(payload);
		byte[] expectedHash = sha256(payload);

		CongestionControl[] algos = CongestionControl.values();
		for (int i = 0; i < algos.length; i++) {
			CongestionControl aliceAlgo = algos[i];
			CongestionControl bobAlgo = algos[(i + 1) % algos.length];
			CryptoIdentity alice = new CryptoIdentity();
			CryptoIdentity bob = new CryptoIdentity();
			InMemorySignalingBus bus = newBus();

			DataChannelConfig aliceCfg = loopbackConfig().toBuilder()
					.congestionControl(aliceAlgo)
					.build();
			DataChannelConfig bobCfg = loopbackConfig().toBuilder()
					.congestionControl(bobAlgo)
					.build();

			try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
					.userId(alice.getId())
					.deviceIdentity(alice)
					.config(aliceCfg)
					.build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
						.userId(bob.getId())
						.deviceIdentity(bob)
						.config(bobCfg)
						.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
							@Override
							public void onStream(DataChannel channel, DataStream stream) {
								stream.pipeTo(stream);
							}
						}))
						.build()) {

				DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {})
						.get(15, TimeUnit.SECONDS);
				assertEquals(ChannelState.CONNECTED, aliceCh.getState());

				DataStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
				CompletableFuture<byte[]> echoed = readAllStream(stream);
				await(stream.end(Buffer.buffer(payload)), 10, TimeUnit.SECONDS);

				assertArrayEquals(expectedHash, sha256(echoed.get(15, TimeUnit.SECONDS)),
						"Echoed payload mismatch for congestion control " + aliceAlgo + " <-> " + bobAlgo);

				aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
				aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		}
	}

	@Test
	void perChannelAlpnAndBidirectionalAppDataExchange() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		byte[] offerAppData = "tunnel:forward:127.0.0.1:8080".getBytes(StandardCharsets.UTF_8);
		byte[] answerAppData = "bound:127.0.0.1:54321".getBytes(StandardCharsets.UTF_8);
		CompletableFuture<DataChannel> bobTunnelChFut = new CompletableFuture<>();
		CompletableFuture<DataChannel> bobDefaultChFut = new CompletableFuture<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						if ("boson-tunnel/1".equals(offer.getAlpn())) {
							DataChannelConfig tunnelCfg = offer.getDefaultConfig().toBuilder()
									.alpn("boson-tunnel/1")
									.congestionControl(CongestionControl.BBR2)
									.build();
							offer.accept(tunnelCfg, new DataChannelListener() {
								@Override
								public void onStream(DataChannel ch, DataStream stream) {
									stream.pipeTo(stream);
								}
							}, answerAppData).whenComplete((ch, err) -> {
								if (err != null) {
									bobTunnelChFut.completeExceptionally(err);
								} else {
									bobTunnelChFut.complete(ch);
								}
							});
						} else {
							offer.accept(new DataChannelListener() {
								@Override
								public void onStream(DataChannel ch, DataStream stream) {
									stream.pipeTo(stream);
								}
							}).whenComplete((ch, err) -> {
								if (err != null) {
									bobDefaultChFut.completeExceptionally(err);
								} else {
									bobDefaultChFut.complete(ch);
								}
							});
						}
					})
					.build()) {

			DataChannel aliceTunnelCh = aliceMgr.openChannel(
					bob.getId(), "boson-tunnel/1", offerAppData, new DataChannelListener() {})
					.get(15, TimeUnit.SECONDS);
			DataChannel bobTunnelCh = bobTunnelChFut.get(15, TimeUnit.SECONDS);

			assertEquals("boson-tunnel/1", aliceTunnelCh.getAlpn());
			assertEquals("boson-tunnel/1", bobTunnelCh.getAlpn());
			assertArrayEquals(offerAppData, aliceTunnelCh.getLocalAppData());
			assertArrayEquals(answerAppData, aliceTunnelCh.getRemoteAppData());
			assertArrayEquals(answerAppData, bobTunnelCh.getLocalAppData());
			assertArrayEquals(offerAppData, bobTunnelCh.getRemoteAppData());

			// A second channel on the same manager uses the default ALPN and null appData.
			DataChannel aliceDefaultCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {})
					.get(15, TimeUnit.SECONDS);
			DataChannel bobDefaultCh = bobDefaultChFut.get(15, TimeUnit.SECONDS);
			assertEquals(DataChannelConfig.DEFAULT_ALPN, aliceDefaultCh.getAlpn());
			assertEquals(DataChannelConfig.DEFAULT_ALPN, bobDefaultCh.getAlpn());
			assertNull(aliceDefaultCh.getLocalAppData());
			assertNull(aliceDefaultCh.getRemoteAppData());
			assertNull(bobDefaultCh.getLocalAppData());
			assertNull(bobDefaultCh.getRemoteAppData());

			DataStream s1 = aliceTunnelCh.openStream().get(5, TimeUnit.SECONDS);
			CompletableFuture<byte[]> r1 = readAllStream(s1);
			await(s1.end(Buffer.buffer("via-tunnel")), 5, TimeUnit.SECONDS);
			assertEquals("via-tunnel", new String(r1.get(5, TimeUnit.SECONDS), StandardCharsets.UTF_8));

			DataStream s2 = aliceDefaultCh.openStream().get(5, TimeUnit.SECONDS);
			CompletableFuture<byte[]> r2 = readAllStream(s2);
			await(s2.end(Buffer.buffer("via-default")), 5, TimeUnit.SECONDS);
			assertEquals("via-default", new String(r2.get(5, TimeUnit.SECONDS), StandardCharsets.UTF_8));

			// Oversized appData fails eagerly without creating a channel.
			assertThrows(IllegalArgumentException.class, () -> aliceMgr.openChannel(
					bob.getId(), "boson-tunnel/1", new byte[SignalMessage.MAX_APP_DATA_BYTES + 1],
					new DataChannelListener() {}));

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void asyncIncomingOfferDelaysIceUntilAcceptedAndRejectsWithoutIce() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		AtomicInteger bobIceFetchCount = new AtomicInteger();
		IceServerProvider bobIceProvider = () -> {
			bobIceFetchCount.incrementAndGet();
			return CompletableFuture.completedFuture(List.of());
		};

		AtomicReference<CompletableFuture<IncomingOffer>> nextOfferRef = new AtomicReference<>(new CompletableFuture<>());
		byte[] offerAppData = "req-1".getBytes(StandardCharsets.UTF_8);
		byte[] answerAppData = "ok-1".getBytes(StandardCharsets.UTF_8);

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.iceServerProvider(bobIceProvider)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> nextOfferRef.get().complete(offer))
					.build()) {

			// 1. Async acceptance: Bob receives offer and trickled candidates without starting ICE until accepted.
			CompletableFuture<DataChannel> aliceChFut = aliceMgr.openChannel(
					bob.getId(), "boson-tunnel/1", offerAppData, new DataChannelListener() {});
			IncomingOffer offer1 = nextOfferRef.get().get(5, TimeUnit.SECONDS);
			assertTrue(offer1.isPending());
			assertFalse(offer1.isCancelled());
			assertEquals("boson-tunnel/1", offer1.getAlpn());
			assertArrayEquals(offerAppData, offer1.getAppData());

			// Wait briefly to allow Alice's trickled candidates to arrive while offer1 is pending.
			Thread.sleep(200);
			assertEquals(0, bobIceFetchCount.get(),
					"Bob must not start ICE/TURN gathering before offer.accept() is invoked");
			assertFalse(aliceChFut.isDone());

			DataChannelConfig bobTunnelCfg = offer1.getDefaultConfig().toBuilder().alpn("boson-tunnel/1").build();
			CompletableFuture<DataChannel> bobChFut = offer1.accept(bobTunnelCfg, new DataChannelListener() {
				@Override
				public void onStream(DataChannel ch, DataStream stream) {
					stream.pipeTo(stream);
				}
			}, answerAppData);

			DataChannel aliceCh = aliceChFut.get(15, TimeUnit.SECONDS);
			DataChannel bobCh = bobChFut.get(15, TimeUnit.SECONDS);
			assertEquals(1, bobIceFetchCount.get());
			assertFalse(offer1.isPending());
			assertArrayEquals(answerAppData, aliceCh.getRemoteAppData());
			assertArrayEquals(offerAppData, bobCh.getRemoteAppData());

			// Second accept() on an already-accepted offer must fail cleanly without disrupting the channel.
			CompletionException dupAccept = assertThrows(CompletionException.class,
					() -> offer1.accept(bobTunnelCfg, new DataChannelListener() {}, null).join());
			assertInstanceOf(ChannelException.class, dupAccept.getCause());
			assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) dupAccept.getCause()).getCode());

			DataStream s = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			CompletableFuture<byte[]> echoed = readAllStream(s);
			await(s.end(Buffer.buffer("after-async-accept")), 5, TimeUnit.SECONDS);
			assertEquals("after-async-accept", new String(echoed.get(5, TimeUnit.SECONDS), StandardCharsets.UTF_8));

			// 2. Async rejection with custom reason code: zero ICE/TURN activity on Bob, REJECTED(42) on Alice.
			nextOfferRef.set(new CompletableFuture<>());
			CompletableFuture<DataChannel> aliceRejectedFut = aliceMgr.openChannel(
					bob.getId(), "boson-tunnel/1", "req-2".getBytes(StandardCharsets.UTF_8),
					new DataChannelListener() {});
			IncomingOffer offer2 = nextOfferRef.get().get(5, TimeUnit.SECONDS);
			Thread.sleep(100);
			assertEquals(1, bobIceFetchCount.get(), "Pending offer2 must not start ICE before decision");

			assertThrows(IllegalArgumentException.class, () -> offer2.reject(0));
			offer2.reject(42);
			CompletionException rejEx = assertThrows(CompletionException.class, aliceRejectedFut::join);
			assertInstanceOf(ChannelException.class, rejEx.getCause());
			ChannelException rejCe = (ChannelException) rejEx.getCause();
			assertEquals(ChannelException.ErrorCode.REJECTED, rejCe.getCode());
			assertEquals(42L, rejCe.getApplicationErrorCode());
			assertEquals(1, bobIceFetchCount.get(), "Rejected offer must never start ICE/TURN on acceptor");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void pendingIncomingOfferCancelsOnRemoteCloseTimeoutAndManagerClose() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		AtomicReference<CompletableFuture<IncomingOffer>> nextOfferRef = new AtomicReference<>(new CompletableFuture<>());

		// 1. Remote timeout/CLOSE cancels pending IncomingOffer and releases Bob's peer slot.
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> nextOfferRef.get().complete(offer))
					.build()) {

			DataChannelConfig shortAliceCfg = loopbackConfig().toBuilder()
					.connectTimeout(Duration.ofMillis(350))
					.build();
			CompletableFuture<DataChannel> timedOutOpen = aliceMgr.openChannel(
					bob.getId(), shortAliceCfg, new DataChannelListener() {});
			IncomingOffer offer1 = nextOfferRef.get().get(5, TimeUnit.SECONDS);
			CountDownLatch cancelledLatch = new CountDownLatch(1);
			offer1.onCancelled(cancelledLatch::countDown);

			CompletionException timeoutEx = assertThrows(CompletionException.class, timedOutOpen::join);
			assertInstanceOf(ChannelException.class, timeoutEx.getCause());
			assertEquals(ChannelException.ErrorCode.TIMEOUT, ((ChannelException) timeoutEx.getCause()).getCode());
			assertTrue(cancelledLatch.await(5, TimeUnit.SECONDS),
					"Remote CLOSE on timeout must trigger IncomingOffer.onCancelled()");
			assertTrue(offer1.isCancelled());
			assertFalse(offer1.isPending());

			// Late onCancelled() registration on an already-cancelled offer still runs promptly.
			CountDownLatch lateCancelLatch = new CountDownLatch(1);
			offer1.onCancelled(lateCancelLatch::countDown);
			assertTrue(lateCancelLatch.await(5, TimeUnit.SECONDS));

			// Accepting a cancelled offer must fail with CLOSED.
			CompletionException lateAccept = assertThrows(CompletionException.class,
					() -> offer1.accept(new DataChannelListener() {}).join());
			assertInstanceOf(ChannelException.class, lateAccept.getCause());
			assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) lateAccept.getCause()).getCode());

			// Peer slot must be freed: a subsequent offer connects normally.
			nextOfferRef.set(new CompletableFuture<>());
			CompletableFuture<DataChannel> followUpAlice = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			IncomingOffer offer2 = nextOfferRef.get().get(5, TimeUnit.SECONDS);
			CompletableFuture<DataChannel> followUpBob = offer2.accept(new DataChannelListener() {});
			assertEquals(ChannelState.CONNECTED, followUpAlice.get(15, TimeUnit.SECONDS).getState());
			assertEquals(ChannelState.CONNECTED, followUpBob.get(15, TimeUnit.SECONDS).getState());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 2. Local offerAdmissionTimeout cancels abandoned pending offer, rejects initiator, and frees peer slot.
		InMemorySignalingBus bus2 = newBus();
		AtomicReference<CompletableFuture<IncomingOffer>> nextOfferRef2 = new AtomicReference<>(new CompletableFuture<>());
		DataChannelConfig bobShortAdmission = loopbackConfig().toBuilder()
				.offerAdmissionTimeout(Duration.ofMillis(250))
				.build();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus2.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus2.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(bobShortAdmission)
					.incomingOfferHandler(offer -> nextOfferRef2.get().complete(offer))
					.build()) {

			CompletableFuture<DataChannel> aliceOpen = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			IncomingOffer abandoned = nextOfferRef2.get().get(5, TimeUnit.SECONDS);
			CountDownLatch admissionExpired = new CountDownLatch(1);
			abandoned.onCancelled(admissionExpired::countDown);

			assertTrue(admissionExpired.await(5, TimeUnit.SECONDS),
					"Local offerAdmissionTimeout must trigger IncomingOffer.onCancelled()");
			assertTrue(abandoned.isCancelled());
			CompletionException rejEx = assertThrows(CompletionException.class, aliceOpen::join);
			assertInstanceOf(ChannelException.class, rejEx.getCause());
			assertEquals(ChannelException.ErrorCode.REJECTED, ((ChannelException) rejEx.getCause()).getCode());

			// Next offer succeeds when accepted promptly.
			nextOfferRef2.set(new CompletableFuture<>());
			CompletableFuture<DataChannel> aliceNext = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			IncomingOffer offerNext = nextOfferRef2.get().get(5, TimeUnit.SECONDS);
			CompletableFuture<DataChannel> bobNext = offerNext.accept(new DataChannelListener() {});
			assertEquals(ChannelState.CONNECTED, aliceNext.get(15, TimeUnit.SECONDS).getState());
			assertEquals(ChannelState.CONNECTED, bobNext.get(15, TimeUnit.SECONDS).getState());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 3. Manager closeAll() cancels any pending IncomingOffer.
		InMemorySignalingBus bus3 = newBus();
		CompletableFuture<IncomingOffer> pendingAtClose = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus3.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus3.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(pendingAtClose::complete)
					.build()) {

			CompletableFuture<DataChannel> aliceOpen = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			IncomingOffer pending = pendingAtClose.get(5, TimeUnit.SECONDS);
			CountDownLatch cancelledByClose = new CountDownLatch(1);
			pending.onCancelled(cancelledByClose::countDown);

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			assertTrue(cancelledByClose.await(5, TimeUnit.SECONDS),
					"closeAll() must cancel pending IncomingOffer");
			assertTrue(pending.isCancelled());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			assertThrows(CompletionException.class, aliceOpen::join);
		}
	}

	@Test
	void nonCollapsibleGlareSerializesDifferentAlpnsAndAppDataThroughIncomingHandler() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		// 1. Simultaneous opens with different ALPNs must NOT collapse; both must go through incomingOfferHandler.
		CountDownLatch bothOffersSent = new CountDownLatch(2);
		AtomicInteger offersReleased = new AtomicInteger();
		InMemorySignalingBus bus1 = newBus((from, msg) -> {
			if (msg.getType() == SignalType.OFFER && offersReleased.incrementAndGet() <= 2) {
				bothOffersSent.countDown();
				try {
					bothOffersSent.await(5, TimeUnit.SECONDS);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			}
			return msg;
		});

		AtomicInteger aliceIncomingCount = new AtomicInteger();
		AtomicInteger bobIncomingCount = new AtomicInteger();
		CompletableFuture<DataChannel> aliceAcceptedBob = new CompletableFuture<>();
		CompletableFuture<DataChannel> bobAcceptedAlice = new CompletableFuture<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus1.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.incomingOfferHandler(offer -> {
					aliceIncomingCount.incrementAndGet();
					DataChannelConfig cfg = offer.getDefaultConfig().toBuilder().alpn(offer.getAlpn()).build();
					offer.accept(cfg, new DataChannelListener() {
						@Override
						public void onStream(DataChannel ch, DataStream stream) {
							stream.pipeTo(stream);
						}
					}, null).whenComplete((ch, err) -> {
						if (err != null) {
							aliceAcceptedBob.completeExceptionally(err);
						} else {
							aliceAcceptedBob.complete(ch);
						}
					});
				})
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus1.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						bobIncomingCount.incrementAndGet();
						DataChannelConfig cfg = offer.getDefaultConfig().toBuilder().alpn(offer.getAlpn()).build();
						offer.accept(cfg, new DataChannelListener() {
							@Override
							public void onStream(DataChannel ch, DataStream stream) {
								stream.pipeTo(stream);
							}
						}, null).whenComplete((ch, err) -> {
							if (err != null) {
								bobAcceptedAlice.completeExceptionally(err);
							} else {
								bobAcceptedAlice.complete(ch);
							}
						});
					})
					.build()) {

			CompletableFuture<DataChannel> aliceOut = aliceMgr.openChannel(
					bob.getId(), "boson-alpha/1", null, new DataChannelListener() {});
			CompletableFuture<DataChannel> bobOut = bobMgr.openChannel(
					alice.getId(), "boson-beta/1", null, new DataChannelListener() {});

			DataChannel aCh = aliceOut.get(20, TimeUnit.SECONDS);
			DataChannel bCh = bobOut.get(20, TimeUnit.SECONDS);
			DataChannel aIn = aliceAcceptedBob.get(20, TimeUnit.SECONDS);
			DataChannel bIn = bobAcceptedAlice.get(20, TimeUnit.SECONDS);

			assertEquals("boson-alpha/1", aCh.getAlpn());
			assertEquals("boson-alpha/1", bIn.getAlpn());
			assertEquals("boson-beta/1", bCh.getAlpn());
			assertEquals("boson-beta/1", aIn.getAlpn());
			assertNotEquals(aCh.getSessionId(), bCh.getSessionId(),
					"Different ALPN glare must establish two distinct channels");
			assertEquals(1, aliceIncomingCount.get());
			assertEquals(1, bobIncomingCount.get());

			DataStream sA = aCh.openStream().get(5, TimeUnit.SECONDS);
			CompletableFuture<byte[]> rA = readAllStream(sA);
			await(sA.end(Buffer.buffer("alpha")), 5, TimeUnit.SECONDS);
			assertEquals("alpha", new String(rA.get(5, TimeUnit.SECONDS), StandardCharsets.UTF_8));

			DataStream sB = bCh.openStream().get(5, TimeUnit.SECONDS);
			CompletableFuture<byte[]> rB = readAllStream(sB);
			await(sB.end(Buffer.buffer("beta")), 5, TimeUnit.SECONDS);
			assertEquals("beta", new String(rB.get(5, TimeUnit.SECONDS), StandardCharsets.UTF_8));

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 2. Simultaneous opens with same ALPN + appData where Bob rejects Alice's offer while Alice accepts Bob's:
		//    explicit consent must not be bypassed, and Bob's follow-up offer after rejecting Alice must succeed.
		CountDownLatch bothAppOffersSent = new CountDownLatch(2);
		AtomicInteger appOffersReleased = new AtomicInteger();
		InMemorySignalingBus bus2 = newBus((from, msg) -> {
			if (msg.getType() == SignalType.OFFER && appOffersReleased.incrementAndGet() <= 2) {
				bothAppOffersSent.countDown();
				try {
					bothAppOffersSent.await(5, TimeUnit.SECONDS);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			}
			return msg;
		});

		byte[] aliceReq = "alice-tunnel-req".getBytes(StandardCharsets.UTF_8);
		byte[] bobReq = "bob-tunnel-req".getBytes(StandardCharsets.UTF_8);
		byte[] aliceAns = "alice-accepted-bob".getBytes(StandardCharsets.UTF_8);
		CompletableFuture<DataChannel> aliceAccepted = new CompletableFuture<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus2.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.incomingOfferHandler(offer -> {
					assertArrayEquals(bobReq, offer.getAppData());
					DataChannelConfig cfg = offer.getDefaultConfig().toBuilder().alpn(offer.getAlpn()).build();
					offer.accept(cfg, new DataChannelListener() {}, aliceAns).whenComplete((ch, err) -> {
						if (err != null) {
							aliceAccepted.completeExceptionally(err);
						} else {
							aliceAccepted.complete(ch);
						}
					});
				})
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus2.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						assertArrayEquals(aliceReq, offer.getAppData());
						offer.reject(7);
					})
					.build()) {

			CompletableFuture<DataChannel> aliceOut = aliceMgr.openChannel(
					bob.getId(), "boson-tunnel/1", aliceReq, new DataChannelListener() {});
			CompletableFuture<DataChannel> bobOut = bobMgr.openChannel(
					alice.getId(), "boson-tunnel/1", bobReq, new DataChannelListener() {});

			CompletionException aliceEx = assertThrows(CompletionException.class, aliceOut::join);
			assertInstanceOf(ChannelException.class, aliceEx.getCause());
			ChannelException aliceCe = (ChannelException) aliceEx.getCause();
			assertEquals(ChannelException.ErrorCode.REJECTED, aliceCe.getCode());
			assertEquals(7L, aliceCe.getApplicationErrorCode());

			DataChannel bobCh = bobOut.get(20, TimeUnit.SECONDS);
			DataChannel aliceIn = aliceAccepted.get(20, TimeUnit.SECONDS);
			assertEquals("boson-tunnel/1", bobCh.getAlpn());
			assertArrayEquals(bobReq, bobCh.getLocalAppData());
			assertArrayEquals(aliceAns, bobCh.getRemoteAppData());
			assertArrayEquals(bobReq, aliceIn.getRemoteAppData());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void refreshedOfferDoesNotReopenRejectedOrCancelledAdmission() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		List<BiConsumer<Id, SignalMessage>> bobSinks = new CopyOnWriteArrayList<>();
		List<SignalMessage> bobSent = new CopyOnWriteArrayList<>();
		SignalingChannel manualSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				bobSent.add(message);
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				bobSinks.add(listener);
				return () -> bobSinks.remove(listener);
			}
		};

		String sidRejected = StringUtils.random(16);
		String sidCancelled = StringUtils.random(16);
		String sidFresh = StringUtils.random(16);
		byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
		Arrays.fill(fp, (byte) 0x6A);

		AtomicInteger rejectedCalls = new AtomicInteger();
		AtomicInteger cancelledCalls = new AtomicInteger();
		AtomicInteger freshCalls = new AtomicInteger();
		CountDownLatch cancelledHookFired = new CountDownLatch(1);
		CountDownLatch freshSeen = new CountDownLatch(1);

		try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, manualSig)
				.userId(bob.getId())
				.deviceIdentity(bob)
				.config(loopbackConfig())
				.incomingOfferHandler(offer -> {
					if (sidRejected.equals(offer.getSessionId())) {
						rejectedCalls.incrementAndGet();
						offer.reject(2);
					} else if (sidCancelled.equals(offer.getSessionId())) {
						cancelledCalls.incrementAndGet();
						offer.onCancelled(cancelledHookFired::countDown);
					} else if (sidFresh.equals(offer.getSessionId())) {
						freshCalls.incrementAndGet();
						offer.reject(3);
						freshSeen.countDown();
					}
				})
				.build()) {
			BiConsumer<Id, SignalMessage> sink = bobSinks.get(0);
			long nowSec = System.currentTimeMillis() / 1000L;
			SignalCandidate cand = new SignalCandidate(1, CandidateType.HOST,
					io.bosonnetwork.ice.TransportType.UDP, 2130706431L,
					new InetSocketAddress(InetAddress.getByName("192.0.2.45"), 45678));

			// 1. Initial OFFER rejected -> refreshed cumulative OFFER snapshot must NOT re-invoke handler.
			SignalMessage offer1Initial = SignalMessage.builder(SignalType.OFFER, sidRejected)
					.iceCredentials("ufragR1", "passwordR111111111111111")
					.certFingerprint(fp)
					.tieBreaker(10L)
					.createdAt(nowSec)
					.build();
			SignalMessage offer1Refreshed = offer1Initial.toBuilder()
					.addCandidate(cand)
					.endOfCandidates(true)
					.build();

			sink.accept(alice.getId(), offer1Initial);
			awaitManagerContext(bobMgr);
			assertEquals(1, rejectedCalls.get());

			sink.accept(alice.getId(), offer1Refreshed);
			awaitManagerContext(bobMgr);
			assertEquals(1, rejectedCalls.get(),
					"Refreshed cumulative OFFER snapshot must not reopen rejected admission");

			// 2. Pending OFFER cancelled by remote CLOSE -> delayed refreshed OFFER must NOT reopen admission.
			SignalMessage offer2Initial = SignalMessage.builder(SignalType.OFFER, sidCancelled)
					.iceCredentials("ufragC2", "passwordC222222222222222")
					.certFingerprint(fp)
					.tieBreaker(20L)
					.createdAt(nowSec)
					.build();
			SignalMessage offer2Refreshed = offer2Initial.toBuilder()
					.addCandidate(cand)
					.endOfCandidates(true)
					.build();

			sink.accept(alice.getId(), offer2Initial);
			awaitManagerContext(bobMgr);
			assertEquals(1, cancelledCalls.get());

			sink.accept(alice.getId(), SignalMessage.builder(SignalType.CLOSE, sidCancelled).reasonCode(0).build());
			assertTrue(cancelledHookFired.await(5, TimeUnit.SECONDS));

			sink.accept(alice.getId(), offer2Refreshed);
			awaitManagerContext(bobMgr);
			assertEquals(1, cancelledCalls.get(),
					"Refreshed OFFER snapshot must not reopen a cancelled admission");

			// 3. A distinct new session from the same peer still admits normally.
			SignalMessage offer3 = SignalMessage.builder(SignalType.OFFER, sidFresh)
					.iceCredentials("ufragF3", "passwordF333333333333333")
					.certFingerprint(fp)
					.tieBreaker(30L)
					.createdAt(nowSec)
					.build();
			sink.accept(alice.getId(), offer3);
			assertTrue(freshSeen.await(5, TimeUnit.SECONDS));
			assertEquals(1, freshCalls.get());

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void cancellingOpenChannelAbortsPendingOfferAndFreesPeerSlot() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		AtomicReference<IncomingOffer> firstOfferRef = new AtomicReference<>();
		CountDownLatch firstOfferReceived = new CountDownLatch(1);
		CountDownLatch firstOfferCancelled = new CountDownLatch(1);
		AtomicInteger offerCount = new AtomicInteger();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						if (offerCount.incrementAndGet() == 1) {
							firstOfferRef.set(offer);
							offer.onCancelled(firstOfferCancelled::countDown);
							firstOfferReceived.countDown();
						} else {
							offer.accept(new DataChannelListener() {});
						}
					})
					.build()) {
			CompletableFuture<DataChannel> cancelledOpen = aliceMgr.openChannel(
					bob.getId(), new DataChannelListener() {});
			assertTrue(firstOfferReceived.await(5, TimeUnit.SECONDS));

			assertTrue(cancelledOpen.cancel(true));
			assertTrue(firstOfferCancelled.await(5, TimeUnit.SECONDS),
					"Cancelling openChannel() must signal CLOSE and cancel remote IncomingOffer");

			IncomingOffer firstOffer = firstOfferRef.get();
			assertNotNull(firstOffer);
			assertTrue(firstOffer.isCancelled());
			assertThrows(CompletionException.class, () -> firstOffer.accept(new DataChannelListener() {}).join());
			assertTrue(bobMgr.getActiveChannels().isEmpty());

			// Subsequent openChannel() to the same peer must proceed without stalling.
			DataChannel ch2 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {})
					.get(15, TimeUnit.SECONDS);
			assertEquals(ChannelState.CONNECTED, ch2.getState());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void cancelledOpenSendsCloseBeforeReplacementOfferStarts() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		SignalingChannel rawAliceSig = bus.endpoint(alice.getId());
		List<SignalMessage> aliceSent = new CopyOnWriteArrayList<>();
		CountDownLatch firstCloseStarted = new CountDownLatch(1);
		CompletableFuture<Void> releaseFirstClose = new CompletableFuture<>();
		AtomicReference<String> firstSessionId = new AtomicReference<>();

		SignalingChannel gatedAliceSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				aliceSent.add(message);
				if (message.getType() == SignalType.OFFER) {
					firstSessionId.compareAndSet(null, message.getSessionId());
				}
				if (message.getType() == SignalType.CLOSE
						&& Objects.equals(firstSessionId.get(), message.getSessionId())) {
					firstCloseStarted.countDown();
					return releaseFirstClose.thenCompose(ignored -> rawAliceSig.send(remotePeerId, message));
				}
				return rawAliceSig.send(remotePeerId, message);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				return rawAliceSig.onMessage(listener);
			}
		};

		CountDownLatch firstOfferReceived = new CountDownLatch(1);
		CountDownLatch firstOfferCancelled = new CountDownLatch(1);
		AtomicInteger bobOffersSeen = new AtomicInteger();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, gatedAliceSig)
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						if (bobOffersSeen.incrementAndGet() == 1) {
							offer.onCancelled(firstOfferCancelled::countDown);
							firstOfferReceived.countDown();
						} else {
							offer.accept(new DataChannelListener() {});
						}
					})
					.build()) {
			CompletableFuture<DataChannel> open1 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			assertTrue(firstOfferReceived.await(5, TimeUnit.SECONDS));

			// Queue a replacement open immediately and cancel the first one.
			CompletableFuture<DataChannel> open2 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			assertTrue(open1.cancel(true));
			assertTrue(firstCloseStarted.await(5, TimeUnit.SECONDS),
					"Cancelling open1 must initiate signaling CLOSE(sid1)");

			// While CLOSE(sid1) has not finished sending, peer slot must stay reserved so OFFER(sid2) cannot overtake it.
			Thread.sleep(150);
			awaitManagerContext(aliceMgr);
			long distinctOffersSent = aliceSent.stream()
					.filter(m -> m.getType() == SignalType.OFFER)
					.map(SignalMessage::getSessionId)
					.distinct()
					.count();
			assertEquals(1L, distinctOffersSent,
					"Replacement OFFER must not start before cancellation CLOSE completes");

			// Release CLOSE(sid1): Bob cancels offer1, Alice starts OFFER(sid2) strictly afterward, and open2 connects.
			releaseFirstClose.complete(null);
			assertTrue(firstOfferCancelled.await(5, TimeUnit.SECONDS),
					"Receiver must observe cancellation of offer1 before offer2");
			DataChannel ch2 = open2.get(15, TimeUnit.SECONDS);
			assertEquals(ChannelState.CONNECTED, ch2.getState());

			int firstCloseIdx = -1;
			int secondOfferIdx = -1;
			for (int i = 0; i < aliceSent.size(); i++) {
				SignalMessage m = aliceSent.get(i);
				if (firstCloseIdx < 0 && m.getType() == SignalType.CLOSE
						&& Objects.equals(firstSessionId.get(), m.getSessionId())) {
					firstCloseIdx = i;
				}
				if (secondOfferIdx < 0 && m.getType() == SignalType.OFFER
						&& !Objects.equals(firstSessionId.get(), m.getSessionId())) {
					secondOfferIdx = i;
				}
			}
			assertTrue(firstCloseIdx >= 0 && secondOfferIdx > firstCloseIdx,
					"CLOSE(sid1) must be sent strictly before replacement OFFER(sid2)");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void stalledCancellationCloseDoesNotHoldPeerQueueIndefinitely() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		SignalingChannel rawAliceSig = bus.endpoint(alice.getId());
		AtomicReference<String> firstSessionId = new AtomicReference<>();
		CountDownLatch stalledCloseSent = new CountDownLatch(1);
		SignalingChannel stalledCloseSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				if (message.getType() == SignalType.OFFER) {
					firstSessionId.compareAndSet(null, message.getSessionId());
				}
				if (message.getType() == SignalType.CLOSE
						&& Objects.equals(firstSessionId.get(), message.getSessionId())) {
					stalledCloseSent.countDown();
					// Simulate a stalled signaling transport that never completes CLOSE(sid1).
					return new CompletableFuture<>();
				}
				return rawAliceSig.send(remotePeerId, message);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				return rawAliceSig.onMessage(listener);
			}
		};

		DataChannelConfig shortCloseWaitCfg = loopbackConfig().toBuilder()
				.connectTimeout(Duration.ofMillis(400))
				.build();
		DataChannelConfig shortAdmissionCfg = loopbackConfig().toBuilder()
				.offerAdmissionTimeout(Duration.ofMillis(200))
				.build();

		CountDownLatch firstOfferReceived = new CountDownLatch(1);
		AtomicInteger bobOffersSeen = new AtomicInteger();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, stalledCloseSig)
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(shortAdmissionCfg)
					.incomingOfferHandler(offer -> {
						if (bobOffersSeen.incrementAndGet() == 1) {
							// Leave offer1 pending until Bob's offerAdmissionTimeout expires.
							firstOfferReceived.countDown();
						} else {
							offer.accept(new DataChannelListener() {});
						}
					})
					.build()) {
			CompletableFuture<DataChannel> open1 = aliceMgr.openChannel(
					bob.getId(), shortCloseWaitCfg, new DataChannelListener() {});
			assertTrue(firstOfferReceived.await(5, TimeUnit.SECONDS));

			CompletableFuture<DataChannel> open2 = aliceMgr.openChannel(
					bob.getId(), loopbackConfig(), new DataChannelListener() {});
			assertTrue(open1.cancel(true));
			assertTrue(stalledCloseSent.await(5, TimeUnit.SECONDS));

			// Even though CLOSE(sid1) never settles, the bounded signaling-close wait must release
			// the peer slot so open2 starts and connects cleanly.
			DataChannel ch2 = open2.get(15, TimeUnit.SECONDS);
			assertEquals(ChannelState.CONNECTED, ch2.getState());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void peerStopSendingUnderBackpressureFailsPendingWriteWithErrorCode() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(16 * 1024L)
				.initialMaxStreamData(16 * 1024L)
				.streamReadBufferBytes(16 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<DataStream> bobStreamFut = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(tightConfig)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							stream.pause();
							bobStreamFut.complete(stream);
						}
					}))
					.build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream tx = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);

			// Fill both stream and connection flow-control windows (16 KiB) while Bob is paused,
			// then queue an additional blocked write that must park waiting on capacity.
			byte[] block = new byte[16 * 1024];
			new Random(101L).nextBytes(block);
			await(tx.write(Buffer.buffer(block)), 5, TimeUnit.SECONDS);
			Future<Void> blockedWrite = tx.write(Buffer.buffer(block));
			Future<Void> secondBlocked = tx.write(Buffer.buffer(block));

			DataStream rx = bobStreamFut.get(10, TimeUnit.SECONDS);
			Thread.sleep(100);
			assertFalse(blockedWrite.isComplete(), "Write must remain parked while flow-control window is full");

			// Bob sends STOP_SENDING(0x55) without advancing the flow-control window.
			await(rx.reset(0x55L), 5, TimeUnit.SECONDS);

			ExecutionException err = assertThrows(ExecutionException.class, () -> await(blockedWrite, 5, TimeUnit.SECONDS));
			ChannelException ce = assertInstanceOf(ChannelException.class, err.getCause());
			assertEquals(ChannelException.ErrorCode.STREAM_RESET, ce.getCode());
			assertEquals(0x55L, ce.getApplicationErrorCode());

			ExecutionException err2 = assertThrows(ExecutionException.class, () -> await(secondBlocked, 5, TimeUnit.SECONDS));
			assertInstanceOf(ChannelException.class, err2.getCause());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void zeroByteFinSucceedsWhenFlowControlWindowIsExhausted() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(16 * 1024L)
				.initialMaxStreamData(16 * 1024L)
				.streamReadBufferBytes(16 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<DataStream> bobStreamFut = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(tightConfig)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							stream.pause();
							bobStreamFut.complete(stream);
						}
					}))
					.build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream tx = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);

			// Exhaust the entire 16 KiB stream and connection window while Bob is paused.
			byte[] payload = new byte[16 * 1024];
			new Random(202L).nextBytes(payload);
			await(tx.write(Buffer.buffer(payload)), 5, TimeUnit.SECONDS);
			DataStream rx = bobStreamFut.get(10, TimeUnit.SECONDS);
			Thread.sleep(100);

			// Zero-byte FIN does not consume flow-control credit and must succeed immediately even
			// while data capacity is zero.
			await(tx.end(), 5, TimeUnit.SECONDS);

			CompletableFuture<byte[]> received = readAllStream(rx);
			rx.resume();
			assertArrayEquals(payload, received.get(10, TimeUnit.SECONDS));

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void parkedStreamWakesWhenAvailableCapacityIsBelowFourKiB() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		// 64 KiB connection window and 16 KiB per-stream window: previously armed a 4 KiB
		// stream write watermark (min(4096, 16 KiB / 4) = 4096), which stalled a parked stream
		// whenever usable send capacity recovered to a positive value below 4 KiB (such as
		// CUBIC's 2,400-byte minimum CWND or a connection window with 2 KiB remaining).
		DataChannelConfig config = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(64 * 1024L)
				.initialMaxStreamData(16 * 1024L)
				.streamReadBufferBytes(64 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		Map<Long, DataStream> bobStreams = new ConcurrentHashMap<>();
		CountDownLatch fourStreamsOpened = new CountDownLatch(4);
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(config)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(config)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							stream.pause();
							bobStreams.put(stream.getId(), stream);
							fourStreamsOpened.countDown();
						}
					}))
					.build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);

			// 1. Exhaust target stream's 16 KiB stream window and leave 16 KiB parked on Alice.
			DataStream targetTx = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] targetPayload = new byte[32 * 1024];
			new Random(404L).nextBytes(targetPayload);
			Future<Void> targetEndFut = targetTx.end(Buffer.buffer(targetPayload));

			// 2. Consume 46 KiB of the remaining 48 KiB connection MAX_DATA across 3 paused streams,
			//    leaving exactly 2 KiB (2,048 B < 4,096 B) of connection send capacity.
			DataStream filler1 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			DataStream filler2 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			DataStream filler3 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			await(filler1.end(Buffer.buffer(new byte[16 * 1024])), 5, TimeUnit.SECONDS);
			await(filler2.end(Buffer.buffer(new byte[16 * 1024])), 5, TimeUnit.SECONDS);
			await(filler3.end(Buffer.buffer(new byte[14 * 1024])), 5, TimeUnit.SECONDS);

			assertTrue(fourStreamsOpened.await(10, TimeUnit.SECONDS), "All 4 streams should arrive at Bob");
			DataStream targetRx = bobStreams.get(targetTx.getId());
			assertNotNull(targetRx);

			// 3. Resume ONLY targetRx: Bob drains its initial 16 KiB and emits MAX_STREAM_DATA (+16 KiB),
			//    while total connection consumption (16 KiB < 32 KiB) keeps connection MAX_DATA at 64 KiB.
			//    Alice now has min(tx_cap=2048, stream_cap=16384) = 2048 B usable capacity on targetTx
			//    and must wake targetTx to make progress beyond 16 KiB before fillers are resumed.
			Buffer targetReceived = Buffer.buffer(targetPayload.length);
			CountDownLatch progressedPastInitialWindow = new CountDownLatch(1);
			CompletableFuture<byte[]> targetDone = new CompletableFuture<>();
			targetRx.exceptionHandler(targetDone::completeExceptionally)
					.endHandler(v -> targetDone.complete(targetReceived.getBytes()))
					.handler(buf -> {
						targetReceived.appendBuffer(buf);
						if (targetReceived.length() > 16 * 1024) {
							progressedPastInitialWindow.countDown();
						}
					});
			targetRx.resume();

			assertTrue(progressedPastInitialWindow.await(5, TimeUnit.SECONDS),
					"Parked stream must wake and make progress when usable capacity (2 KiB) is positive");

			// 4. Resume the 3 filler streams so connection MAX_DATA opens and targetTx finishes cleanly.
			for (Map.Entry<Long, DataStream> entry : bobStreams.entrySet()) {
				if (entry.getKey() != targetTx.getId()) {
					entry.getValue().handler(buf -> {}).resume();
				}
			}

			await(targetEndFut, 10, TimeUnit.SECONDS);
			assertArrayEquals(targetPayload, targetDone.get(10, TimeUnit.SECONDS));

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void parkedStreamWakesWhenExactlyOneByteOfStreamCreditRemains() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		// Upstream quiche 0.30.1 Stream::is_writable() checks (off_back + send_lowat) < max_off
		// (strict '<'). With send_lowat=1 and exactly 1 byte of stream credit remaining
		// (16,383 of 16,384 sent), quiche omits the stream from streamWritableNext() even after
		// connection MAX_DATA reopens. DataChannel must still deliver the final byte and FIN.
		DataChannelConfig config = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(64 * 1024L)
				.initialMaxStreamData(16 * 1024L)
				.streamReadBufferBytes(64 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		Map<Long, DataStream> bobStreams = new ConcurrentHashMap<>();
		CountDownLatch fiveStreamsOpened = new CountDownLatch(5);
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(config)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(config)
					.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							stream.pause();
							bobStreams.put(stream.getId(), stream);
							fiveStreamsOpened.countDown();
						}
					}))
					.build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);

			// 1. Write 16,383 bytes on targetTx, leaving exactly 1 byte of its 16 KiB stream window.
			DataStream targetTx = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] prefix = new byte[16 * 1024 - 1];
			new Random(505L).nextBytes(prefix);
			byte lastByte = 0x7f;
			await(targetTx.write(Buffer.buffer(prefix)), 5, TimeUnit.SECONDS);

			// 2. Exhaust the remaining 49,153 bytes of Bob's 64 KiB connection MAX_DATA across 4 paused streams.
			DataStream filler1 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			DataStream filler2 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			DataStream filler3 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			DataStream filler4 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			await(filler1.end(Buffer.buffer(new byte[16 * 1024])), 5, TimeUnit.SECONDS);
			await(filler2.end(Buffer.buffer(new byte[16 * 1024])), 5, TimeUnit.SECONDS);
			await(filler3.end(Buffer.buffer(new byte[16 * 1024])), 5, TimeUnit.SECONDS);
			await(filler4.end(Buffer.buffer(new byte[1])), 5, TimeUnit.SECONDS);

			assertTrue(fiveStreamsOpened.await(10, TimeUnit.SECONDS), "All 5 streams should arrive at Bob");

			// 3. Queue the final 1 byte + FIN on targetTx while connection MAX_DATA is 0 and
			//    targetTx has exactly 1 byte of stream credit left.
			Future<Void> finalByteAndFin = targetTx.end(Buffer.buffer(new byte[]{lastByte}));

			// 4. Resume ONLY the 4 fillers (keeping targetRx paused so Bob emits MAX_DATA, not MAX_STREAM_DATA).
			//    Once connection credit reopens, Alice must accept the final byte and FIN on targetTx.
			for (Map.Entry<Long, DataStream> entry : bobStreams.entrySet()) {
				if (entry.getKey() != targetTx.getId()) {
					entry.getValue().handler(buf -> {}).resume();
				}
			}

			await(finalByteAndFin, 5, TimeUnit.SECONDS);

			// 5. Resume targetRx and verify all 16,384 bytes + EOF arrived intact.
			DataStream targetRx = bobStreams.get(targetTx.getId());
			assertNotNull(targetRx);
			CompletableFuture<byte[]> received = readAllStream(targetRx);
			targetRx.resume();
			byte[] got = received.get(10, TimeUnit.SECONDS);
			byte[] expected = new byte[16 * 1024];
			System.arraycopy(prefix, 0, expected, 0, prefix.length);
			expected[expected.length - 1] = lastByte;
			assertArrayEquals(expected, got);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void debugLogsCoverIceServersCandidatesPathAndRedactCredentials() throws Exception {
		Logger dcLogger = (Logger) LoggerFactory.getLogger(DataChannel.class);
		Level previousLevel = dcLogger.getLevel();
		List<String> messages = new CopyOnWriteArrayList<>();
		AppenderBase<ILoggingEvent> appender = new AppenderBase<>() {
			@Override
			protected void append(ILoggingEvent eventObject) {
				messages.add(eventObject.getFormattedMessage());
			}
		};
		appender.start();
		dcLogger.addAppender(appender);
		dcLogger.setLevel(Level.DEBUG);

		try {
			CryptoIdentity alice = new CryptoIdentity();
			CryptoIdentity bob = new CryptoIdentity();
			InMemorySignalingBus bus = newBus();

			String secretUser = "secret-turn-user";
			String secretPass = "secret-turn-password";
			InetAddress localIp = localNonLoopbackIpv4();
			try (LocalTurnUdpServer turn = LocalTurnUdpServer.start(vertx, localIp, "boson-realm", secretUser, secretPass)) {
				IceServer turnServer = IceServer.turn(localIp.getHostAddress(), turn.getPort(),
						TransportType.UDP, secretUser, secretPass);

				DataChannelConfig aliceRelayOnly = DataChannelConfig.builder()
						.connectTimeout(Duration.ofSeconds(15))
						.enableHostCandidates(false)
						.build();
				DataChannelConfig bobHostOnly = loopbackConfig();

				try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
						.userId(alice.getId())
						.deviceIdentity(alice)
						.iceServerProvider(IceServerProvider.of(List.of(turnServer)))
						.config(aliceRelayOnly)
						.build();
					DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
							.userId(bob.getId())
							.deviceIdentity(bob)
							.config(bobHostOnly)
							.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {}))
							.build()) {

					DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {})
							.get(15, TimeUnit.SECONDS);
					aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
					bobMgr.closeAll().get(5, TimeUnit.SECONDS);
				}
			}

			assertTrue(messages.stream().anyMatch(m -> m.contains("ICE servers for ") && m.contains("turn:")),
					"Expected ICE servers debug log");
			assertTrue(messages.stream().anyMatch(m -> m.contains("Starting ICE gathering for ")
							&& m.contains("role=controlling") && m.contains("TurnServer[UDP ")),
					"Expected ICE gathering start debug log with resolved TURN server");
			assertTrue(messages.stream().anyMatch(m -> m.contains("ICE local candidate for ")
							&& m.contains("type=RELAYED") && m.contains("(related=")),
					"Expected gathered local RELAYED candidate debug log with related address");
			assertTrue(messages.stream().anyMatch(m -> m.contains("ICE local candidate gathering complete for ")),
					"Expected local candidate gathering completion debug log");
			assertTrue(messages.stream().anyMatch(m -> m.contains("ICE remote candidate for ")),
					"Expected remote candidate debug log");
			assertTrue(messages.stream().anyMatch(m -> m.contains("ICE remote end-of-candidates for ")),
					"Expected remote end-of-candidates debug log");
			assertTrue(messages.stream().anyMatch(m -> m.contains("ICE selected pair for ")
							&& m.contains("(path=relayed (RELAYED/TURN-UDP <-> ")),
					"Expected selected pair debug log with relayed path summary");
			assertTrue(messages.stream().anyMatch(m -> m.contains("DataChannel connected to ")
							&& m.contains("path=relayed (RELAYED/TURN-UDP <-> ")
							&& m.contains("rtt=") && m.contains("cc=")),
					"Expected connected summary debug log with path, RTT, and congestion control");
			assertTrue(messages.stream().anyMatch(m -> m.contains("Closing DataChannel to ")),
					"Expected channel close debug log");
			assertTrue(messages.stream().anyMatch(m -> m.contains("DataChannel summary for ")),
					"Expected QUIC transfer summary debug log on close");

			for (String m : messages) {
				assertFalse(m.contains(secretUser), "TURN username must never appear in logs: " + m);
				assertFalse(m.contains(secretPass), "TURN password must never appear in logs: " + m);
			}
		} finally {
			dcLogger.detachAppender(appender);
			appender.stop();
			dcLogger.setLevel(previousLevel);
		}
	}

	@Test
	void debugLogsRedactTurnFailureReasonAndBoundRemoteCandidateTracking() throws Exception {
		Logger dcLogger = (Logger) LoggerFactory.getLogger(DataChannel.class);
		Level previousLevel = dcLogger.getLevel();
		List<String> messages = new CopyOnWriteArrayList<>();
		AppenderBase<ILoggingEvent> appender = new AppenderBase<>() {
			@Override
			protected void append(ILoggingEvent eventObject) {
				messages.add(eventObject.getFormattedMessage());
			}
		};
		appender.start();
		dcLogger.addAppender(appender);
		dcLogger.setLevel(Level.DEBUG);

		try {
			CryptoIdentity alice = new CryptoIdentity();
			CryptoIdentity bob = new CryptoIdentity();
			InMemorySignalingBus bus = newBus();

			// 1. Failing TURN credential fetch must log structured error code without raw HTTP body.
			String sensitiveBody = "sensitive-turn-body-secret-12345";
			IceServerProvider failingProvider = () -> CompletableFuture.failedFuture(
					new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
							"TURN credential endpoint returned HTTP 500: " + sensitiveBody));
			try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
					.userId(alice.getId())
					.deviceIdentity(alice)
					.iceServerProvider(failingProvider)
					.config(loopbackConfig())
					.build()) {
				CompletionException ex = assertThrows(CompletionException.class,
						() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
				assertInstanceOf(ChannelException.class, ex.getCause());
				assertEquals(ChannelException.ErrorCode.TURN_ERROR, ((ChannelException) ex.getCause()).getCode());
				aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			}

			assertTrue(messages.stream().anyMatch(m -> m.contains("Closing DataChannel to ")
							&& m.contains("code=TURN_ERROR")),
					"Expected structured TURN_ERROR close debug log");
			for (String m : messages) {
				assertFalse(m.contains(sensitiveBody),
						"Raw TURN failure body must never appear in debug logs: " + m);
			}

			// 2. Remote candidate debug tracking is bounded and ignores late post-EOC candidates.
			messages.clear();
			InMemorySignalingBus bus2 = newBus();
			SignalingChannel bobEndpoint = bus2.endpoint(bob.getId());
			CompletableFuture<DataChannel> bobChannelFuture = new CompletableFuture<>();
			try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus2.endpoint(alice.getId()))
					.userId(alice.getId())
					.deviceIdentity(alice)
					.config(loopbackConfig())
					.build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bobEndpoint)
						.userId(bob.getId())
						.deviceIdentity(bob)
						.config(loopbackConfig())
						.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {})
								.thenAccept(bobChannelFuture::complete))
						.build()) {

				DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {})
						.get(15, TimeUnit.SECONDS);
				DataChannel bobCh = bobChannelFuture.get(15, TimeUnit.SECONDS);

				// After EOC, late distinct candidates must not be logged or retained.
				InetAddress lateIp = InetAddress.getByName("198.51.100.99");
				SignalCandidate lateCandidate = new SignalCandidate(1, CandidateType.HOST, TransportType.UDP,
						100L, new InetSocketAddress(lateIp, 54321));
				bobCh.handleSignal(SignalMessage.builder(SignalType.CANDIDATES, bobCh.getSessionId())
						.candidates(List.of(lateCandidate))
						.build());
				CountDownLatch bobDrained = new CountDownLatch(1);
				bobCh.runOnContext(bobDrained::countDown);
				assertTrue(bobDrained.await(5, TimeUnit.SECONDS));

				assertFalse(messages.stream().anyMatch(m -> m.contains("198.51.100.99:54321")),
						"Late candidate after remote end-of-candidates must not be logged");

				// Also verify pre-EOC flood is capped at 64 entries.
				messages.clear();
				CompletableFuture<Void> floodAccepted = new CompletableFuture<>();
				CryptoIdentity carol = new CryptoIdentity();
				InMemorySignalingBus bus3 = newBus();
				try (DataChannelManager carolMgr = DataChannelManager.builder(vertx, bus3.endpoint(carol.getId()))
						.userId(carol.getId())
						.deviceIdentity(carol)
						.config(loopbackConfig())
						.incomingOfferHandler(offer -> {
							offer.accept(new DataChannelListener() {});
							floodAccepted.complete(null);
						})
						.build()) {
					List<SignalCandidate> firstBatch = new java.util.ArrayList<>(40);
					List<SignalCandidate> secondBatch = new java.util.ArrayList<>(40);
					InetAddress floodIp = InetAddress.getByName("198.51.100.10");
					for (int i = 0; i < 40; i++) {
						firstBatch.add(new SignalCandidate(1, CandidateType.HOST, TransportType.UDP,
								1000L + i, new InetSocketAddress(floodIp, 20000 + i)));
						secondBatch.add(new SignalCandidate(1, CandidateType.HOST, TransportType.UDP,
								2000L + i, new InetSocketAddress(floodIp, 21000 + i)));
					}
					String floodSessionId = StringUtils.random(16);
					SignalingChannel aliceFloodEp = bus3.endpoint(alice.getId());
					SignalMessage floodOffer = SignalMessage.builder(SignalType.OFFER, floodSessionId)
							.iceCredentials("ufrag1234", "password1234567890123456")
							.certFingerprint(new byte[32])
							.candidates(firstBatch)
							.endOfCandidates(false)
							.tieBreaker(1L)
							.createdAt(System.currentTimeMillis() / 1000L)
							.build();
					aliceFloodEp.send(carol.getId(), floodOffer).get(5, TimeUnit.SECONDS);
					floodAccepted.get(5, TimeUnit.SECONDS);
					aliceFloodEp.send(carol.getId(), SignalMessage.builder(SignalType.CANDIDATES, floodSessionId)
							.candidates(secondBatch)
							.endOfCandidates(false)
							.build()).get(5, TimeUnit.SECONDS);

					// Wait for Carol's ICE agent startup to process the queued candidates.
					long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
					while (System.nanoTime() < deadline) {
						if (messages.stream().anyMatch(m ->
								m.contains("Reached remote ICE candidate debug log limit (64)"))) {
							break;
						}
						Thread.sleep(20);
					}
					long remoteCandCount = messages.stream()
							.filter(m -> m.contains("ICE remote candidate for "))
							.count();
					assertEquals(64L, remoteCandCount, "Remote candidate debug logs must be capped at 64");
					assertTrue(messages.stream().anyMatch(m ->
									m.contains("Reached remote ICE candidate debug log limit (64)")),
							"Expected remote candidate debug log limit notice");
					carolMgr.closeAll().get(5, TimeUnit.SECONDS);
				}

				aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
				aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		} finally {
			dcLogger.detachAppender(appender);
			appender.stop();
			dcLogger.setLevel(previousLevel);
		}
	}

	// ---- Test helpers ---------------------------------------------------------------------------

	private static void awaitManagerContext(DataChannelManager manager) throws InterruptedException {
		CountDownLatch drained = new CountDownLatch(1);
		manager.runOnContext(drained::countDown);
		assertTrue(drained.await(5, TimeUnit.SECONDS), "Timed out waiting for DataChannelManager context");
	}

	private static CompletableFuture<byte[]> readAllStream(DataStream stream) {
		Buffer out = Buffer.buffer();
		CompletableFuture<byte[]> result = new CompletableFuture<>();
		stream.exceptionHandler(result::completeExceptionally)
				.endHandler(v -> result.complete(out.getBytes()))
				.handler(out::appendBuffer);
		return result;
	}

	private static byte[] sha256(byte[] data) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(data);
		} catch (Exception e) {
			throw new AssertionError(e);
		}
	}

	/**
	 * Real loopback UDP RFC 8656 TURN server supporting Allocate (401 + 200), CreatePermission,
	 * ChannelBind, Send/Data Indications, ChannelData, and Refresh(Lifetime=0) DELETE.
	 */
	private static final class LocalTurnUdpServer implements AutoCloseable {
		private static final int MAGIC_COOKIE = 0x2112A442;

		private final DatagramSocket serverSocket;
		private final DatagramSocket relaySocket;
		private final InetSocketAddress relayAddr;
		private final String realm;
		private final String nonce = "boson-datachannel-test-nonce";
		private final byte[] key;

		private final AtomicReference<InetSocketAddress> allocatedClient = new AtomicReference<>();
		private final Map<Integer, InetSocketAddress> channels = new ConcurrentHashMap<>();
		private final Map<InetSocketAddress, Integer> peerToChannel = new ConcurrentHashMap<>();
		private final AtomicBoolean deleted = new AtomicBoolean();
		private final CountDownLatch deleteLatch = new CountDownLatch(1);

		private LocalTurnUdpServer(DatagramSocket serverSocket, DatagramSocket relaySocket,
				InetAddress bindIp, String realm, String user, String pass) throws Exception {
			this.serverSocket = serverSocket;
			this.relaySocket = relaySocket;
			this.relayAddr = new InetSocketAddress(bindIp,
					relaySocket.localAddress().port());
			this.realm = realm;
			MessageDigest md5 = MessageDigest.getInstance("MD5");
			this.key = md5.digest((user + ":" + realm + ":" + pass).getBytes(StandardCharsets.UTF_8));

			serverSocket.handler(pkt -> {
				try {
					InetSocketAddress client = new InetSocketAddress(
							InetAddress.getByName(pkt.sender().hostAddress()), pkt.sender().port());
					handleClientPacket(client, pkt.data().getBytes());
				} catch (Exception ignored) {
				}
			});

			relaySocket.handler(pkt -> {
				try {
					InetSocketAddress peer = new InetSocketAddress(
							InetAddress.getByName(pkt.sender().hostAddress()), pkt.sender().port());
					handlePeerPacket(peer, pkt.data().getBytes());
				} catch (Exception ignored) {
				}
			});
		}

		static LocalTurnUdpServer start(Vertx vertx, InetAddress bindIp,
				String realm, String user, String pass) throws Exception {
			String host = bindIp.getHostAddress();
			DatagramSocket srv = vertx.createDatagramSocket();
			srv.listen(0, host).toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
			DatagramSocket rly = vertx.createDatagramSocket();
			rly.listen(0, host).toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
			return new LocalTurnUdpServer(srv, rly, bindIp, realm, user, pass);
		}

		int getPort() {
			return serverSocket.localAddress().port();
		}

		boolean awaitDelete(long timeout, TimeUnit unit) throws InterruptedException {
			return deleteLatch.await(timeout, unit) && deleted.get();
		}

		private void handleClientPacket(InetSocketAddress clientAddr, byte[] raw) throws Exception {
			if (raw.length >= 4 && (raw[0] & 0xC0) == 0x40) {
				int ch = ((raw[0] & 0xFF) << 8) | (raw[1] & 0xFF);
				int len = ((raw[2] & 0xFF) << 8) | (raw[3] & 0xFF);
				InetSocketAddress peer = channels.get(ch);
				if (peer != null && raw.length >= 4 + len) {
					byte[] payload = new byte[len];
					System.arraycopy(raw, 4, payload, 0, len);
					relaySocket.send(Buffer.buffer(payload), peer.getPort(), peer.getAddress().getHostAddress());
				}
				return;
			}
			if (raw.length < 20) {
				return;
			}
			int msgType = ((raw[0] & 0xFF) << 8) | (raw[1] & 0xFF);
			byte[] txId = new byte[12];
			System.arraycopy(raw, 8, txId, 0, 12);
			Map<Integer, byte[]> attrs = parseAttrs(raw);

			if (msgType == 0x0016) { // Send Indication
				InetSocketAddress peer = decodeXorAddr(attrs.get(0x0012));
				byte[] data = attrs.get(0x0013);
				if (peer != null && data != null) {
					relaySocket.send(Buffer.buffer(data), peer.getPort(), peer.getAddress().getHostAddress());
				}
				return;
			}

			byte[] reply = null;
			if (msgType == 0x0003) { // Allocate
				if (!attrs.containsKey(0x0008)) {
					ByteArrayOutputStream errAttrs = new ByteArrayOutputStream();
					writeAttr(errAttrs, 0x0009, new byte[]{0, 0, 4, 1, 'U', 'n', 'a', 'u', 't', 'h'});
					writeAttr(errAttrs, 0x0014, realm.getBytes(StandardCharsets.UTF_8));
					writeAttr(errAttrs, 0x0015, nonce.getBytes(StandardCharsets.UTF_8));
					reply = buildStun(0x0113, txId, errAttrs.toByteArray(), false);
				} else {
					allocatedClient.set(clientAddr);
					ByteArrayOutputStream ok = new ByteArrayOutputStream();
					writeAttr(ok, 0x0016, encodeXorAddr(relayAddr));
					writeAttr(ok, 0x000D, intBytes(600));
					writeAttr(ok, 0x0020, encodeXorAddr(clientAddr));
					reply = buildStun(0x0103, txId, ok.toByteArray(), true);
				}
			} else if (msgType == 0x0008) { // CreatePermission
				reply = buildStun(0x0108, txId, new byte[0], true);
			} else if (msgType == 0x0009) { // ChannelBind
				byte[] chBytes = attrs.get(0x000C);
				InetSocketAddress peer = decodeXorAddr(attrs.get(0x0012));
				if (chBytes != null && chBytes.length >= 2 && peer != null) {
					int ch = ((chBytes[0] & 0xFF) << 8) | (chBytes[1] & 0xFF);
					channels.put(ch, peer);
					peerToChannel.put(peer, ch);
				}
				reply = buildStun(0x0109, txId, new byte[0], true);
			} else if (msgType == 0x0004) { // Refresh
				byte[] lt = attrs.get(0x000D);
				int lifetime = (lt != null && lt.length == 4) ? ByteBuffer.wrap(lt).getInt() : 600;
				if (lifetime == 0) {
					deleted.set(true);
					deleteLatch.countDown();
				}
				ByteArrayOutputStream ok = new ByteArrayOutputStream();
				writeAttr(ok, 0x000D, intBytes(lifetime));
				reply = buildStun(0x0104, txId, ok.toByteArray(), true);
			}

			if (reply != null) {
				serverSocket.send(Buffer.buffer(reply), clientAddr.getPort(),
						clientAddr.getAddress().getHostAddress());
			}
		}

		private void handlePeerPacket(InetSocketAddress peerAddr, byte[] payload) throws Exception {
			InetSocketAddress client = allocatedClient.get();
			if (client == null) {
				return;
			}
			Integer ch = peerToChannel.get(peerAddr);
			byte[] wrapped;
			if (ch != null) {
				ByteBuffer bb = ByteBuffer.allocate(4 + payload.length);
				bb.putShort((short) ch.intValue());
				bb.putShort((short) payload.length);
				bb.put(payload);
				wrapped = bb.array();
			} else {
				byte[] txId = new byte[12];
				txId[0] = 0x55;
				ByteArrayOutputStream attrs = new ByteArrayOutputStream();
				writeAttr(attrs, 0x0012, encodeXorAddr(peerAddr));
				writeAttr(attrs, 0x0013, payload);
				wrapped = buildStun(0x0017, txId, attrs.toByteArray(), false);
			}
			serverSocket.send(Buffer.buffer(wrapped), client.getPort(), client.getAddress().getHostAddress());
		}

		private byte[] buildStun(int type, byte[] txId, byte[] body, boolean sign) throws Exception {
			int msgLen = body.length + (sign ? 24 : 0);
			ByteBuffer bb = ByteBuffer.allocate(20 + msgLen);
			bb.putShort((short) type);
			bb.putShort((short) msgLen);
			bb.putInt(MAGIC_COOKIE);
			bb.put(txId);
			bb.put(body);
			if (sign) {
				Mac mac = Mac.getInstance("HmacSHA1");
				mac.init(new SecretKeySpec(key, "HmacSHA1"));
				mac.update(bb.array(), 0, 20 + body.length);
				byte[] digest = mac.doFinal();
				bb.putShort((short) 0x0008);
				bb.putShort((short) 20);
				bb.put(digest);
			}
			return bb.array();
		}

		private static Map<Integer, byte[]> parseAttrs(byte[] raw) {
			Map<Integer, byte[]> out = new ConcurrentHashMap<>();
			int msgLen = ((raw[2] & 0xFF) << 8) | (raw[3] & 0xFF);
			int pos = 20;
			int end = Math.min(raw.length, 20 + msgLen);
			while (pos + 4 <= end) {
				int attrType = ((raw[pos] & 0xFF) << 8) | (raw[pos + 1] & 0xFF);
				int attrLen = ((raw[pos + 2] & 0xFF) << 8) | (raw[pos + 3] & 0xFF);
				pos += 4;
				if (pos + attrLen > end) {
					break;
				}
				byte[] val = new byte[attrLen];
				System.arraycopy(raw, pos, val, 0, attrLen);
				out.putIfAbsent(attrType, val);
				pos += (attrLen + 3) & ~3;
			}
			return out;
		}

		private static void writeAttr(ByteArrayOutputStream out, int type, byte[] value) {
			out.write((type >>> 8) & 0xFF);
			out.write(type & 0xFF);
			out.write((value.length >>> 8) & 0xFF);
			out.write(value.length & 0xFF);
			out.write(value, 0, value.length);
			int pad = (4 - (value.length % 4)) % 4;
			for (int i = 0; i < pad; i++) {
				out.write(0);
			}
		}

		private static byte[] intBytes(int v) {
			return ByteBuffer.allocate(4).putInt(v).array();
		}

		private static byte[] encodeXorAddr(InetSocketAddress addr) {
			byte[] ip = addr.getAddress().getAddress();
			int xPort = addr.getPort() ^ (MAGIC_COOKIE >>> 16);
			ByteBuffer bb = ByteBuffer.allocate(8);
			bb.put((byte) 0);
			bb.put((byte) 1);
			bb.putShort((short) xPort);
			byte[] cookie = intBytes(MAGIC_COOKIE);
			for (int i = 0; i < 4; i++) {
				bb.put((byte) (ip[i] ^ cookie[i]));
			}
			return bb.array();
		}

		private static InetSocketAddress decodeXorAddr(byte[] val) throws Exception {
			if (val == null || val.length < 8 || val[1] != 1) {
				return null;
			}
			int xPort = ((val[2] & 0xFF) << 8) | (val[3] & 0xFF);
			int port = xPort ^ (MAGIC_COOKIE >>> 16);
			byte[] cookie = intBytes(MAGIC_COOKIE);
			byte[] ip = new byte[4];
			for (int i = 0; i < 4; i++) {
				ip[i] = (byte) (val[4 + i] ^ cookie[i]);
			}
			return new InetSocketAddress(InetAddress.getByAddress(ip), port);
		}

		@Override
		public void close() {
			serverSocket.close();
			relaySocket.close();
		}
	}
}
