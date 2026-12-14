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

package io.bosonnetwork.datachannel.tunnel;

import static io.bosonnetwork.datachannel.DataChannelTestSupport.await;
import static io.bosonnetwork.datachannel.DataChannelTestSupport.localNonLoopbackIpv4;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.datachannel.ChannelException;
import io.bosonnetwork.datachannel.CongestionControl;
import io.bosonnetwork.datachannel.DataChannel;
import io.bosonnetwork.datachannel.DataChannelConfig;
import io.bosonnetwork.datachannel.DataChannelListener;
import io.bosonnetwork.datachannel.DataChannelManager;
import io.bosonnetwork.datachannel.DataChannelTestSupport.InMemorySignalingBus;
import io.bosonnetwork.datachannel.DataStream;
import io.bosonnetwork.datachannel.IceServerProvider;
import io.bosonnetwork.datachannel.IncomingOffer;
import io.bosonnetwork.datachannel.SignalMessage;
import io.bosonnetwork.datachannel.SignalType;

class TunnelIntegrationTest {
	private Vertx vertx;
	private final List<InMemorySignalingBus> buses = new ArrayList<>();

	@BeforeEach
	void setUp() {
		vertx = Vertx.vertx();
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

	private InMemorySignalingBus newBus(
			java.util.function.BiFunction<Id, SignalMessage, SignalMessage> interceptor) {
		InMemorySignalingBus bus = new InMemorySignalingBus(interceptor);
		buses.add(bus);
		return bus;
	}

	private static DataChannelConfig loopbackConfig() {
		return DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
	}

	@Test
	void forwardPortForwardingStreamsMultipleConcurrentTcpConnections() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		NetServer backendEcho = vertx.createNetServer();
		backendEcho.connectHandler(sock -> sock.pipeTo(sock));
		int backendPort = await(backendEcho.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS).actualPort();
		TunnelEndpoint backendEndpoint = TunnelEndpoint.localhost(backendPort);

		TunnelPolicy bobPolicy = TunnelPolicy.builder()
				.allowForward(alice.getId(), backendEndpoint)
				.build();
		CompletableFuture<Tunnel> bobTunnelFut = new CompletableFuture<>();

		NetClient client = vertx.createNetClient();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(Tunnel.incomingOfferHandler(vertx, bobPolicy, bobTunnelFut::complete))
					.build()) {

			Tunnel aliceTunnel = Tunnel.openForward(
					vertx, aliceMgr, bob.getId(),
					TunnelEndpoint.ephemeralLocalhost(),
					backendEndpoint).get(15, TimeUnit.SECONDS);
			Tunnel bobTunnel = bobTunnelFut.get(15, TimeUnit.SECONDS);

			assertEquals(TunnelMode.FORWARD, aliceTunnel.getMode());
			assertEquals(TunnelMode.FORWARD, bobTunnel.getMode());
			assertEquals(Tunnel.ALPN, aliceTunnel.getChannel().getAlpn());
			assertTrue(aliceTunnel.getLocalEndpoint().getPort() > 0);
			assertEquals(backendEndpoint, aliceTunnel.getRemoteEndpoint());
			assertEquals(backendEndpoint, bobTunnel.getLocalEndpoint());
			assertNull(bobTunnel.getRemoteEndpoint());

			// Pump 4 concurrent TCP connections with 128 KiB each through the forward tunnel.
			int clientCount = 4;
			int payloadBytes = 128 * 1024;
			List<CompletableFuture<Void>> transfers = new ArrayList<>();
			for (int i = 0; i < clientCount; i++) {
				byte[] payload = new byte[payloadBytes];
				new Random(1000L + i).nextBytes(payload);
				transfers.add(verifyTcpEcho(client, aliceTunnel.getLocalEndpoint(), payload));
			}
			CompletableFuture.allOf(transfers.toArray(new CompletableFuture<?>[0])).get(20, TimeUnit.SECONDS);

			awaitZeroActiveConnections(aliceTunnel);
			awaitZeroActiveConnections(bobTunnel);

			// Closing Alice's tunnel closes both ends cleanly.
			CompletableFuture<Void> bobClosed = bobTunnel.whenClosed();
			aliceTunnel.closeAsync().get(5, TimeUnit.SECONDS);
			bobClosed.get(5, TimeUnit.SECONDS);
			assertTrue(aliceTunnel.isClosed());
			assertTrue(bobTunnel.isClosed());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		} finally {
			await(client.close(), 5, TimeUnit.SECONDS);
			await(backendEcho.close(), 5, TimeUnit.SECONDS);
		}
	}

	@Test
	void reversePortForwardingWithEphemeralPortReturnsBoundEndpointAndForwardsTraffic() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		NetServer aliceLocalService = vertx.createNetServer();
		aliceLocalService.connectHandler(sock -> sock.pipeTo(sock));
		int aliceServicePort = await(aliceLocalService.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS)
				.actualPort();
		TunnelEndpoint aliceTarget = TunnelEndpoint.localhost(aliceServicePort);

		TunnelPolicy bobPolicy = TunnelPolicy.builder()
				.allowReverse(alice.getId(), TunnelEndpoint.ephemeralLocalhost())
				.channelConfig(loopbackConfig().toBuilder().congestionControl(CongestionControl.BBR2).build())
				.build();
		CompletableFuture<Tunnel> bobTunnelFut = new CompletableFuture<>();

		NetClient bobLocalClient = vertx.createNetClient();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(Tunnel.incomingOfferHandler(vertx, bobPolicy, bobTunnelFut::complete))
					.build()) {

			Tunnel aliceTunnel = Tunnel.openReverse(
					vertx, aliceMgr, bob.getId(),
					aliceTarget,
					TunnelEndpoint.ephemeralLocalhost()).get(15, TimeUnit.SECONDS);
			Tunnel bobTunnel = bobTunnelFut.get(15, TimeUnit.SECONDS);

			assertEquals(TunnelMode.REVERSE, aliceTunnel.getMode());
			assertEquals(TunnelMode.REVERSE, bobTunnel.getMode());
			assertEquals(aliceTarget, aliceTunnel.getLocalEndpoint());
			assertNotNull(aliceTunnel.getRemoteEndpoint());
			assertTrue(aliceTunnel.getRemoteEndpoint().getPort() > 0,
					"Answer appData must return Bob's concrete OS-assigned ephemeral port");
			assertEquals(bobTunnel.getLocalEndpoint(), aliceTunnel.getRemoteEndpoint());

			// Two concurrent TCP clients on Bob's side reach Alice's local service via the reverse tunnel.
			byte[] payload1 = new byte[128 * 1024];
			byte[] payload2 = new byte[128 * 1024];
			new Random(2001L).nextBytes(payload1);
			new Random(2002L).nextBytes(payload2);
			CompletableFuture.allOf(
					verifyTcpEcho(bobLocalClient, aliceTunnel.getRemoteEndpoint(), payload1),
					verifyTcpEcho(bobLocalClient, aliceTunnel.getRemoteEndpoint(), payload2)
			).get(20, TimeUnit.SECONDS);

			awaitZeroActiveConnections(aliceTunnel);
			awaitZeroActiveConnections(bobTunnel);

			CompletableFuture<Void> aliceClosed = aliceTunnel.whenClosed();
			bobTunnel.closeAsync().get(5, TimeUnit.SECONDS);
			aliceClosed.get(5, TimeUnit.SECONDS);
			assertTrue(aliceTunnel.isClosed());
			assertTrue(bobTunnel.isClosed());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		} finally {
			await(bobLocalClient.close(), 5, TimeUnit.SECONDS);
			await(aliceLocalService.close(), 5, TimeUnit.SECONDS);
		}
	}

	@Test
	void interactiveAsyncAuthorizationApprovesRejectsWithoutIceAndDismissesOnCancel() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		NetServer backendEcho = vertx.createNetServer();
		backendEcho.connectHandler(sock -> sock.pipeTo(sock));
		int backendPort = await(backendEcho.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS).actualPort();
		TunnelEndpoint backendEndpoint = TunnelEndpoint.localhost(backendPort);

		AtomicInteger bobIceFetches = new AtomicInteger();
		IceServerProvider bobIceProvider = () -> {
			bobIceFetches.incrementAndGet();
			return CompletableFuture.completedFuture(List.of());
		};

		AtomicReference<CompletableFuture<TunnelRequest>> nextReqRef = new AtomicReference<>(new CompletableFuture<>());
		AtomicReference<CompletableFuture<TunnelDecision>> nextDecisionRef = new AtomicReference<>(new CompletableFuture<>());
		TunnelAuthorizer interactiveAuthorizer = request -> {
			nextReqRef.get().complete(request);
			return nextDecisionRef.get();
		};
		CompletableFuture<Tunnel> bobAcceptedTunnel = new CompletableFuture<>();

		NetClient client = vertx.createNetClient();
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
					.incomingOfferHandler(Tunnel.incomingOfferHandler(vertx, interactiveAuthorizer,
							bobAcceptedTunnel::complete))
					.build()) {

			// 1. Async approval: Alice omits remoteTarget; Bob sees request, waits, then approves with backendEndpoint.
			CompletableFuture<Tunnel> aliceFut = Tunnel.openForward(
					vertx, aliceMgr, bob.getId(), TunnelEndpoint.ephemeralLocalhost(), null);
			TunnelRequest req1 = nextReqRef.get().get(5, TimeUnit.SECONDS);
			assertEquals(alice.getId(), req1.getRemotePeerId());
			assertEquals(TunnelMode.FORWARD, req1.getMode());
			assertNull(req1.getRequestedEndpoint());
			assertFalse(req1.isCancelled());

			Thread.sleep(150);
			assertEquals(0, bobIceFetches.get(), "Bob must not start ICE/TURN before interactive approval");
			assertFalse(aliceFut.isDone());

			nextDecisionRef.get().complete(TunnelDecision.approve(backendEndpoint));
			Tunnel aliceTunnel = aliceFut.get(15, TimeUnit.SECONDS);
			Tunnel bobTunnel = bobAcceptedTunnel.get(15, TimeUnit.SECONDS);
			assertEquals(1, bobIceFetches.get());

			verifyTcpEcho(client, aliceTunnel.getLocalEndpoint(),
					"interactive-approved".getBytes(StandardCharsets.UTF_8)).get(10, TimeUnit.SECONDS);
			aliceTunnel.closeAsync().get(5, TimeUnit.SECONDS);
			bobTunnel.whenClosed().get(5, TimeUnit.SECONDS);

			// 2. Async rejection: Bob declines with custom reason code 99 without ever touching ICE/TURN.
			nextReqRef.set(new CompletableFuture<>());
			nextDecisionRef.set(new CompletableFuture<>());
			CompletableFuture<Tunnel> rejectedFut = Tunnel.openReverse(
					vertx, aliceMgr, bob.getId(), backendEndpoint, TunnelEndpoint.localhost(9000));
			TunnelRequest req2 = nextReqRef.get().get(5, TimeUnit.SECONDS);
			assertEquals(TunnelMode.REVERSE, req2.getMode());
			assertEquals(TunnelEndpoint.localhost(9000), req2.getRequestedEndpoint());
			Thread.sleep(100);
			assertEquals(1, bobIceFetches.get(), "Pending prompt must not trigger ICE/TURN");

			nextDecisionRef.get().complete(TunnelDecision.reject(99));
			CompletionException rejEx = assertThrows(CompletionException.class, rejectedFut::join);
			assertInstanceOf(ChannelException.class, rejEx.getCause());
			ChannelException rejCe = (ChannelException) rejEx.getCause();
			assertEquals(ChannelException.ErrorCode.REJECTED, rejCe.getCode());
			assertEquals(99L, rejCe.getApplicationErrorCode());
			assertEquals(1, bobIceFetches.get(), "Rejected tunnel must never start ICE/TURN on acceptor");

			// 3. Initiator timeout cancels the pending interactive prompt via request.onCancelled().
			nextReqRef.set(new CompletableFuture<>());
			nextDecisionRef.set(new CompletableFuture<>());
			DataChannelConfig shortAliceCfg = loopbackConfig().toBuilder()
					.connectTimeout(Duration.ofMillis(350))
					.build();
			CompletableFuture<Tunnel> timedOutFut = Tunnel.openForward(
					vertx, aliceMgr, bob.getId(), TunnelEndpoint.ephemeralLocalhost(),
					backendEndpoint, shortAliceCfg);
			TunnelRequest req3 = nextReqRef.get().get(5, TimeUnit.SECONDS);
			CountDownLatch promptDismissed = new CountDownLatch(1);
			req3.onCancelled(promptDismissed::countDown);

			CompletionException timeoutEx = assertThrows(CompletionException.class, timedOutFut::join);
			assertInstanceOf(ChannelException.class, timeoutEx.getCause());
			assertEquals(ChannelException.ErrorCode.TIMEOUT, ((ChannelException) timeoutEx.getCause()).getCode());
			assertTrue(promptDismissed.await(5, TimeUnit.SECONDS),
					"Initiator timeout must fire TunnelRequest.onCancelled() to dismiss the prompt");
			assertTrue(req3.isCancelled());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		} finally {
			await(client.close(), 5, TimeUnit.SECONDS);
			await(backendEcho.close(), 5, TimeUnit.SECONDS);
		}
	}

	@Test
	void dialFailureResetsStreamAndReverseBindConflictRejectsWithReasonBindFailed() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		// Find an unused port on localhost (bind ephemeral and immediately close) to force connection refused.
		NetServer tempClosed = vertx.createNetServer();
		tempClosed.connectHandler(NetSocket::close);
		int closedPort = await(tempClosed.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS).actualPort();
		await(tempClosed.close(), 5, TimeUnit.SECONDS);
		TunnelEndpoint unreachableTarget = TunnelEndpoint.localhost(closedPort);

		// Keep a busy server bound so reverse bind on that exact port triggers EADDRINUSE.
		NetServer busyServer = vertx.createNetServer();
		busyServer.connectHandler(NetSocket::close);
		int busyPort = await(busyServer.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS).actualPort();
		TunnelEndpoint busyEndpoint = TunnelEndpoint.localhost(busyPort);

		AtomicInteger bobIceFetches = new AtomicInteger();
		IceServerProvider bobIceProvider = () -> {
			bobIceFetches.incrementAndGet();
			return CompletableFuture.completedFuture(List.of());
		};

		TunnelPolicy bobPolicy = TunnelPolicy.builder()
				.allowForward(alice.getId(), unreachableTarget)
				.allowReverse(alice.getId(), busyEndpoint)
				.build();

		NetClient client = vertx.createNetClient();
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
					.incomingOfferHandler(Tunnel.incomingOfferHandler(vertx, bobPolicy))
					.build()) {

			// 1. Reverse bind conflict rejects with REASON_BIND_FAILED before starting ICE/TURN.
			CompletionException bindEx = assertThrows(CompletionException.class, () -> Tunnel.openReverse(
					vertx, aliceMgr, bob.getId(), TunnelEndpoint.localhost(8080), busyEndpoint).join());
			assertInstanceOf(ChannelException.class, bindEx.getCause());
			ChannelException bindCe = (ChannelException) bindEx.getCause();
			assertEquals(ChannelException.ErrorCode.REJECTED, bindCe.getCode());
			assertEquals(Tunnel.REASON_BIND_FAILED, bindCe.getApplicationErrorCode());
			assertEquals(0, bobIceFetches.get(), "Failed reverse bind must reject before starting ICE/TURN");

			// 2. Forward dial failure resets only the stream and closes the frontend socket; tunnel stays healthy.
			Tunnel fwdTunnel = Tunnel.openForward(
					vertx, aliceMgr, bob.getId(), TunnelEndpoint.ephemeralLocalhost(), unreachableTarget)
					.get(15, TimeUnit.SECONDS);

			NetSocket frontend = await(
					client.connect(fwdTunnel.getLocalEndpoint().getPort(), fwdTunnel.getLocalEndpoint().getHost()),
					5, TimeUnit.SECONDS);
			CountDownLatch frontendClosed = new CountDownLatch(1);
			frontend.closeHandler(v -> frontendClosed.countDown());
			frontend.write(Buffer.buffer("trigger"));

			assertTrue(frontendClosed.await(10, TimeUnit.SECONDS),
					"Frontend TCP socket must close promptly when remote upstream dial fails");
			assertFalse(fwdTunnel.isClosed(), "Single upstream dial failure must not tear down the Tunnel");
			awaitZeroActiveConnections(fwdTunnel);

			fwdTunnel.closeAsync().get(5, TimeUnit.SECONDS);
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		} finally {
			await(client.close(), 5, TimeUnit.SECONDS);
			await(busyServer.close(), 5, TimeUnit.SECONDS);
		}
	}

	@Test
	void tunnelCoexistsWithRegularDataChannelOnSharedManagerIncludingGlare() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		CountDownLatch bothOffersSent = new CountDownLatch(2);
		AtomicInteger offersReleased = new AtomicInteger();
		InMemorySignalingBus bus = newBus((from, msg) -> {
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

		NetServer backendEcho = vertx.createNetServer();
		backendEcho.connectHandler(sock -> sock.pipeTo(sock));
		int backendPort = await(backendEcho.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS).actualPort();
		TunnelEndpoint backendEndpoint = TunnelEndpoint.localhost(backendPort);

		TunnelPolicy bobPolicy = TunnelPolicy.builder()
				.allowForward(alice.getId(), backendEndpoint)
				.build();
		CompletableFuture<Tunnel> bobTunnelFut = new CompletableFuture<>();
		Consumer<IncomingOffer> bobTunnelHandler = Tunnel.incomingOfferHandler(vertx, bobPolicy, bobTunnelFut::complete);
		CompletableFuture<DataChannel> aliceRegularInFut = new CompletableFuture<>();

		NetClient client = vertx.createNetClient();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.incomingOfferHandler(offer -> offer.accept(new DataChannelListener() {
					@Override
					public void onStream(DataChannel ch, DataStream stream) {
						stream.pipeTo(stream);
					}
				}).whenComplete((ch, err) -> {
					if (err != null) {
						aliceRegularInFut.completeExceptionally(err);
					} else {
						aliceRegularInFut.complete(ch);
					}
				}))
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingOfferHandler(offer -> {
						if (Tunnel.ALPN.equals(offer.getAlpn())) {
							bobTunnelHandler.accept(offer);
						} else {
							offer.accept(new DataChannelListener() {});
						}
					})
					.build()) {

			// Simultaneously: Alice opens a Tunnel ("boson-tunnel/1") while Bob opens a regular DataChannel ("boson-dc/1").
			CompletableFuture<Tunnel> aliceTunnelFut = Tunnel.openForward(
					vertx, aliceMgr, bob.getId(), TunnelEndpoint.ephemeralLocalhost(), backendEndpoint);
			CompletableFuture<DataChannel> bobRegularFut = bobMgr.openChannel(
					alice.getId(), new DataChannelListener() {});

			Tunnel aliceTunnel = aliceTunnelFut.get(20, TimeUnit.SECONDS);
			Tunnel bobTunnel = bobTunnelFut.get(20, TimeUnit.SECONDS);
			DataChannel bobRegular = bobRegularFut.get(20, TimeUnit.SECONDS);
			DataChannel aliceRegularIn = aliceRegularInFut.get(20, TimeUnit.SECONDS);

			assertEquals(Tunnel.ALPN, aliceTunnel.getChannel().getAlpn());
			assertEquals(DataChannelConfig.DEFAULT_ALPN, bobRegular.getAlpn());
			assertEquals(DataChannelConfig.DEFAULT_ALPN, aliceRegularIn.getAlpn());

			// Both the Tunnel and the regular DataChannel transfer data cleanly.
			verifyTcpEcho(client, aliceTunnel.getLocalEndpoint(),
					"coexisting-tunnel-data".getBytes(StandardCharsets.UTF_8)).get(10, TimeUnit.SECONDS);

			DataStream regularStream = bobRegular.openStream().get(5, TimeUnit.SECONDS);
			Buffer received = Buffer.buffer();
			CompletableFuture<String> regularEcho = new CompletableFuture<>();
			regularStream.exceptionHandler(regularEcho::completeExceptionally)
					.endHandler(v -> regularEcho.complete(received.toString(StandardCharsets.UTF_8)))
					.handler(received::appendBuffer);
			await(regularStream.end(Buffer.buffer("coexisting-regular-data")), 5, TimeUnit.SECONDS);
			assertEquals("coexisting-regular-data", regularEcho.get(10, TimeUnit.SECONDS));

			aliceTunnel.closeAsync().get(5, TimeUnit.SECONDS);
			bobTunnel.whenClosed().get(5, TimeUnit.SECONDS);
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		} finally {
			await(client.close(), 5, TimeUnit.SECONDS);
			await(backendEcho.close(), 5, TimeUnit.SECONDS);
		}
	}

	private static CompletableFuture<Void> verifyTcpEcho(NetClient client, TunnelEndpoint endpoint, byte[] payload) {
		byte[] expectedHash = sha256(payload);
		CompletableFuture<Void> done = new CompletableFuture<>();
		client.connect(endpoint.getPort(), endpoint.getHost()).onComplete(ar -> {
			if (ar.failed()) {
				done.completeExceptionally(ar.cause());
				return;
			}
			NetSocket sock = ar.result();
			Buffer echoed = Buffer.buffer(payload.length);
			sock.exceptionHandler(done::completeExceptionally);
			sock.handler(buf -> {
				echoed.appendBuffer(buf);
				if (echoed.length() >= payload.length) {
					byte[] actualHash = sha256(echoed.getBytes());
					sock.close().onComplete(ignored -> {
						try {
							assertArrayEquals(expectedHash, actualHash, "TCP tunnel echo payload mismatch");
							done.complete(null);
						} catch (Throwable t) {
							done.completeExceptionally(t);
						}
					});
				}
			});
			int chunkSize = 16 * 1024;
			writeChunks(sock, payload, 0, chunkSize, done);
		});
		return done;
	}

	private static void writeChunks(NetSocket sock, byte[] payload, int offset, int chunkSize,
			CompletableFuture<Void> done) {
		if (offset >= payload.length) {
			return;
		}
		int len = Math.min(chunkSize, payload.length - offset);
		Buffer chunk = Buffer.buffer(len);
		chunk.appendBytes(payload, offset, len);
		sock.write(chunk).onComplete(ar -> {
			if (ar.failed()) {
				done.completeExceptionally(ar.cause());
				return;
			}
			writeChunks(sock, payload, offset + len, chunkSize, done);
		});
	}

	private static void awaitZeroActiveConnections(Tunnel tunnel) throws InterruptedException {
		long deadline = System.currentTimeMillis() + 5000L;
		while (tunnel.getActiveConnectionCount() > 0 && System.currentTimeMillis() < deadline) {
			Thread.sleep(20);
		}
		assertEquals(0, tunnel.getActiveConnectionCount(),
				"Expected all forwarded connections to be cleaned up");
	}

	private static byte[] sha256(byte[] data) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(data);
		} catch (Exception e) {
			throw new AssertionError(e);
		}
	}
}
