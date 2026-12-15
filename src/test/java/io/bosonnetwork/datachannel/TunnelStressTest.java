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

import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import io.vertx.core.Future;
import io.vertx.core.Handler;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;

import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.crypto.Hash;
import io.bosonnetwork.datachannel.DataChannelTestSupport.InMemorySignalingBus;
import io.bosonnetwork.datachannel.tunnel.Tunnel;
import io.bosonnetwork.datachannel.tunnel.TunnelEndpoint;
import io.bosonnetwork.datachannel.tunnel.TunnelMode;
import io.bosonnetwork.datachannel.tunnel.TunnelPolicy;
import io.bosonnetwork.utils.MonotonicClock;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static io.bosonnetwork.datachannel.DataChannelTestSupport.await;
import static io.bosonnetwork.datachannel.DataChannelTestSupport.localNonLoopbackIpv4;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("stress")
class TunnelStressTest {
	private static final int CONCURRENT_CONNECTIONS = 64;
	private static final int TOTAL_CONNECTIONS = 1024;
	private static final int KIB = 1024;
	private static final int MIB = KIB * KIB;
	private static final int WRITE_CHUNK_BYTES = 32 * KIB;
	private static final int PROGRESS_BATCH_INTERVAL = 4;
	private static final int LATENCY_WARMUP_CONNECTIONS = 8;
	private static final int LATENCY_SAMPLES = 256;
	private static final int THROUGHPUT_BLOCK_BYTES = MIB;
	private static final long THROUGHPUT_BYTES = 512L * MIB;
	private static final long SEED = 0x54756E6E656CL;

	private Vertx vertx;

	@BeforeEach
	void setUp() {
		vertx = Vertx.vertx();
	}

	@AfterEach
	void tearDown() throws Exception {
		await(vertx.close(), 10, TimeUnit.SECONDS);
	}

	@ParameterizedTest(name = "{0}")
	@EnumSource(TunnelMode.class)
	@Timeout(value = 10, unit = TimeUnit.MINUTES)
	void stressConcurrentTcpConnections(TunnelMode mode) throws Exception {
		long start = MonotonicClock.elapsedNanos();
		System.out.printf("[TunnelStressTest/%s] Starting %d connections, %d concurrent%n",
				mode, TOTAL_CONNECTIONS, CONCURRENT_CONNECTIONS);

		withTunnel(mode, stressConfig(), socket -> socket.pipeTo(socket),
				(client, listener, initiator, acceptor) -> runTransfers(mode, client, listener, initiator, acceptor, start));
	}

	@ParameterizedTest(name = "{0}")
	@EnumSource(TunnelMode.class)
	@Timeout(value = 5, unit = TimeUnit.MINUTES)
	void measureConnectionLatency(TunnelMode mode) throws Exception {
		BlockingQueue<Long> backendCloses = new LinkedBlockingQueue<>();
		long[] openNanos = new long[LATENCY_SAMPLES];
		long[] closeNanos = new long[LATENCY_SAMPLES];

		withTunnel(mode, defaultConfig(), socket -> {
			socket.closeHandler(ignored -> backendCloses.add(MonotonicClock.elapsedNanos()));
			socket.pipeTo(socket);
		}, (client, listener, initiator, acceptor) -> {
			for (int i = 0; i < LATENCY_WARMUP_CONNECTIONS + LATENCY_SAMPLES; i++) {
				byte[] marker = Buffer.buffer(Integer.BYTES).appendInt(i).getBytes();
				byte[] hash = Hash.sha256(marker);
				String description = mode + " latency connection " + (i + 1);
				long openStarted = MonotonicClock.elapsedNanos();
				NetSocket socket = await(client.connect(listener.getPort(), listener.getHost()), 10, TimeUnit.SECONDS);
				// The first echo confirms that the QUIC stream and the backend TCP connection are ready.
				long opened = await(verifyEcho(socket, marker, hash, description)
						.map(ignored -> MonotonicClock.elapsedNanos()), 10, TimeUnit.SECONDS);

				long closeStarted = MonotonicClock.elapsedNanos();
				long clientClosed = await(socket.close().map(ignored -> MonotonicClock.elapsedNanos()), 10, TimeUnit.SECONDS);
				Long backendClosed = backendCloses.poll(10, TimeUnit.SECONDS);
				assertNotNull(backendClosed, "Backend did not close for " + description);
				assertTrue(backendClosed >= closeStarted, "Backend closed early for " + description);
				awaitDrained(initiator);
				awaitDrained(acceptor);

				if (i >= LATENCY_WARMUP_CONNECTIONS) {
					int sample = i - LATENCY_WARMUP_CONNECTIONS;
					openNanos[sample] = opened - openStarted;
					closeNanos[sample] = Math.max(clientClosed, backendClosed) - closeStarted;
				}
			}
		});

		reportLatency(mode, "TCP connect to first echo", openNanos);
		reportLatency(mode, "TCP close at both endpoints", closeNanos);
	}

	@ParameterizedTest(name = "{0}")
	@EnumSource(TunnelMode.class)
	@Timeout(value = 5, unit = TimeUnit.MINUTES)
	void measureSingleConnectionThroughput(TunnelMode mode) throws Exception {
		byte[] block = new byte[THROUGHPUT_BLOCK_BYTES];
		new Random(SEED).nextBytes(block);
		byte[] warmupHash = Hash.sha256(block);
		MessageDigest expectedDigest = Hash.sha256();
		for (long remaining = THROUGHPUT_BYTES; remaining > 0; remaining -= block.length) {
			expectedDigest.update(block, 0, (int) Math.min(block.length, remaining));
		}
		byte[] expectedHash = expectedDigest.digest();

		withTunnel(mode, defaultConfig(), socket -> socket.pipeTo(socket), (client, listener, initiator, acceptor) -> {
			NetSocket socket = await(client.connect(listener.getPort(), listener.getHost()), 10, TimeUnit.SECONDS);
			await(verifyEcho(socket, block, warmupHash, mode + " throughput warmup"), 30, TimeUnit.SECONDS);
			assertOpenConnections(initiator, 1);
			assertOpenConnections(acceptor, 1);

			long start = MonotonicClock.elapsedNanos();
			long end = await(verifyEcho(socket, block, THROUGHPUT_BYTES, expectedHash, mode + " single connection")
					.map(ignored -> MonotonicClock.elapsedNanos()), 4, TimeUnit.MINUTES);
			double seconds = (end - start) / (double) TimeUnit.SECONDS.toNanos(1);
			double payloadMiB = THROUGHPUT_BYTES / (double) MIB;
			double payloadRate = payloadMiB / seconds;

			await(socket.close(), 10, TimeUnit.SECONDS);
			awaitDrained(initiator);
			awaitDrained(acceptor);
			System.out.printf(Locale.ROOT,
					"[TunnelStressTest/%s] Single TCP connection: %.0f MiB echoed in %.3f s, %.2f MiB/s payload, %.2f MiB/s round trip%n",
					mode, payloadMiB, seconds, payloadRate, 2 * payloadRate);
		});
	}

	private static void reportLatency(TunnelMode mode, String operation, long[] samples) {
		Arrays.sort(samples);
		int middle = samples.length / 2;
		double median = samples.length % 2 == 0
				? (samples[middle - 1] + (double) samples[middle]) / 2
				: samples[middle];
		long nanosPerMillis = TimeUnit.MILLISECONDS.toNanos(1);
		System.out.printf(Locale.ROOT,
				"[TunnelStressTest/%s] %s (%d samples): min %.3f ms, median %.3f ms, max %.3f ms%n",
				mode, operation, samples.length, samples[0] / (double) nanosPerMillis, median / nanosPerMillis,
				samples[samples.length - 1] / (double) nanosPerMillis);
	}

	@FunctionalInterface
	private interface TunnelWorkload {
		void run(NetClient client, TunnelEndpoint listener, Tunnel initiator, Tunnel acceptor) throws Exception;
	}

	private static DataChannelConfig stressConfig() throws Exception {
		return DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.maxBidiStreams(2L * CONCURRENT_CONNECTIONS)
				.initialMaxData(MIB)
				.initialMaxStreamData(128 * KIB)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
	}

	private static DataChannelConfig defaultConfig() throws Exception {
		return DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
	}

	private void withTunnel(TunnelMode mode, DataChannelConfig config, Handler<NetSocket> backend,
			TunnelWorkload workload) throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		NetServer echoServer = vertx.createNetServer().connectHandler(backend);
		NetClient client = vertx.createNetClient();
		try (InMemorySignalingBus bus = new InMemorySignalingBus()) {
			int echoPort = await(echoServer.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS).actualPort();
			TunnelEndpoint target = TunnelEndpoint.localhost(echoPort);
			TunnelEndpoint bind = TunnelEndpoint.ephemeralLocalhost();
			TunnelPolicy policy = switch (mode) {
				case FORWARD -> TunnelPolicy.builder().allowForward(alice.getId(), target).build();
				case REVERSE -> TunnelPolicy.builder().allowReverse(alice.getId(), bind).build();
			};
			CompletableFuture<Tunnel> accepted = new CompletableFuture<>();
			try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
						.userId(alice.getId()).deviceIdentity(alice).config(config).build();
					DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
							.userId(bob.getId()).deviceIdentity(bob).config(config)
							.incomingOfferHandler(Tunnel.incomingOfferHandler(vertx, policy, accepted::complete))
							.build()) {
				CompletableFuture<Tunnel> opening = switch (mode) {
					case FORWARD -> Tunnel.openForward(vertx, aliceMgr, bob.getId(), bind, target);
					case REVERSE -> Tunnel.openReverse(vertx, aliceMgr, bob.getId(), target, bind);
				};
				try (Tunnel initiator = opening.get(20, TimeUnit.SECONDS);
						Tunnel acceptor = accepted.get(20, TimeUnit.SECONDS)) {
					TunnelEndpoint listener = mode == TunnelMode.FORWARD
							? initiator.getLocalEndpoint() : initiator.getRemoteEndpoint();
					assertNotNull(listener, "Tunnel must publish its listener endpoint");

					workload.run(client, listener, initiator, acceptor);
					initiator.closeAsync().get(10, TimeUnit.SECONDS);
					acceptor.whenClosed().get(10, TimeUnit.SECONDS);
				}
				aliceMgr.closeAll().get(10, TimeUnit.SECONDS);
				bobMgr.closeAll().get(10, TimeUnit.SECONDS);
			}
		} finally {
			await(Future.join(client.close(), echoServer.close()), 10, TimeUnit.SECONDS);
		}
	}

	private static void runTransfers(TunnelMode mode, NetClient client, TunnelEndpoint listener,
			Tunnel initiator, Tunnel acceptor, long start) throws Exception {
		Random random = new Random(SEED);
		long verifiedBytes = 0L;
		for (int offset = 0; offset < TOTAL_CONNECTIONS; offset += CONCURRENT_CONNECTIONS) {
			int count = Math.min(CONCURRENT_CONNECTIONS, TOTAL_CONNECTIONS - offset);
			List<Future<NetSocket>> connects = new ArrayList<>(count);
			for (int i = 0; i < count; i++) {
				connects.add(client.connect(listener.getPort(), listener.getHost()));
			}
			List<NetSocket> sockets = await(Future.all(connects), 15, TimeUnit.SECONDS).list();

			List<Future<Void>> transfers = new ArrayList<>(count);
			for (int i = 0; i < count; i++) {
				int connection = offset + i + 1;
				// Include several multi-MiB transfers in each batch alongside shorter transfers.
				int size = connection % 16 == 0 ? random.nextInt(2 * MIB, 3 * MIB + 1)
						: random.nextInt(256 * KIB, MIB + 1);
				byte[] payload = new byte[size];
				random.nextBytes(payload);
				transfers.add(verifyEcho(sockets.get(i), payload, Hash.sha256(payload), mode + " connection " + connection));
				verifiedBytes += 2L * size;
			}
			await(Future.all(transfers), 60, TimeUnit.SECONDS);

			// Keep each connection open through verification so the full batch occupies QUIC streams.
			assertOpenConnections(initiator, count);
			assertOpenConnections(acceptor, count);
			List<Future<Void>> closes = sockets.stream().map(NetSocket::close).toList();
			await(Future.join(closes), 10, TimeUnit.SECONDS);
			awaitDrained(initiator);
			awaitDrained(acceptor);

			int completed = offset + count;
			if (completed % (PROGRESS_BATCH_INTERVAL * CONCURRENT_CONNECTIONS) == 0
					|| completed == TOTAL_CONNECTIONS) {
				long seconds = TimeUnit.NANOSECONDS.toSeconds(MonotonicClock.elapsedNanos() - start);
				System.out.printf("[TunnelStressTest/%s] Verified %d/%d connections (%d MiB round trip, %d s elapsed)%n",
						mode, completed, TOTAL_CONNECTIONS, verifiedBytes / MIB, seconds);
			}
		}
	}

	private static Future<Void> verifyEcho(NetSocket socket, byte[] payload, byte[] expectedHash, String description) {
		return verifyEcho(socket, payload, payload.length, expectedHash, description);
	}

	private static Future<Void> verifyEcho(NetSocket socket, byte[] pattern, long totalBytes,
			byte[] expectedHash, String description) {
		MessageDigest digest = Hash.sha256();
		AtomicLong received = new AtomicLong();
		Promise<Void> echoed = Promise.promise();
		Promise<Void> written = Promise.promise();

		socket.exceptionHandler(err -> {
			socket.drainHandler(null);
			echoed.tryFail(err);
			written.tryFail(err);
		}).closeHandler(ignored -> {
			socket.drainHandler(null);
			String msg = "TCP closed early on " + description;
			echoed.tryFail(msg);
			written.tryFail(msg);
		}).handler(chunk -> {
			byte[] bytes = chunk.getBytes();
			long total = received.addAndGet(bytes.length);
			if (total > totalBytes) {
				socket.drainHandler(null);
				echoed.tryFail("Unexpected extra bytes on " + description);
				return;
			}
			digest.update(bytes);
			if (total == totalBytes) {
				if (MessageDigest.isEqual(expectedHash, digest.digest())) {
					echoed.tryComplete();
				} else {
					echoed.tryFail("SHA-256 mismatch on " + description);
				}
			}
		});

		if (totalBytes == 0L) {
			written.tryComplete();
			echoed.tryComplete();
			return Future.succeededFuture();
		}

		// Send the first chunk to hop onto the socket's event loop, then pump remaining chunks
		// under NetSocket writeQueueFull()/drainHandler() backpressure without deep Future chains.
		int firstLength = (int) Math.min(WRITE_CHUNK_BYTES, Math.min(totalBytes, pattern.length));
		Buffer firstChunk = Buffer.buffer(firstLength).appendBytes(pattern, 0, firstLength);
		if (firstLength == totalBytes) {
			socket.write(firstChunk).onComplete(written);
			return Future.all(written.future(), echoed.future()).mapEmpty();
		}

		long[] sent = {firstLength};
		Runnable pump = new Runnable() {
			@Override
			public void run() {
				while (sent[0] < totalBytes && !echoed.future().isComplete() && !written.future().isComplete()) {
					if (socket.writeQueueFull()) {
						return;
					}
					int patternOffset = (int) (sent[0] % pattern.length);
					int length = (int) Math.min(WRITE_CHUNK_BYTES,
							Math.min(totalBytes - sent[0], pattern.length - patternOffset));
					sent[0] += length;
					Buffer chunk = Buffer.buffer(length).appendBytes(pattern, patternOffset, length);
					Future<Void> writeFuture = socket.write(chunk);
					if (sent[0] >= totalBytes) {
						socket.drainHandler(null);
						writeFuture.onComplete(written);
						return;
					}
					writeFuture.onFailure(written::tryFail);
				}
				if (echoed.future().isComplete() || written.future().isComplete()) {
					socket.drainHandler(null);
				}
			}
		};

		socket.write(firstChunk).onComplete(ar -> {
			if (ar.failed()) {
				written.tryFail(ar.cause());
				return;
			}
			socket.drainHandler(ignored -> pump.run());
			pump.run();
		});

		return Future.all(written.future(), echoed.future()).mapEmpty();
	}

	private static void assertOpenConnections(Tunnel tunnel, int expected) throws Exception {
		assertEquals(expected, tunnel.getActiveConnectionCount(), "Active TCP connections");
		assertEquals(expected, await(tunnel.getChannel().trackedStreamCount(), 5, TimeUnit.SECONDS), "Tracked QUIC streams");
	}

	private static void awaitDrained(Tunnel tunnel) throws Exception {
		long deadline = MonotonicClock.elapsedMillis() + 10_000;
		do {
			if (tunnel.getActiveConnectionCount() == 0
					&& await(tunnel.getChannel().trackedStreamCount(), 5, TimeUnit.SECONDS) == 0) {
				return;
			}
			Thread.sleep(20);
		} while (MonotonicClock.elapsedMillis() < deadline);
		assertOpenConnections(tunnel, 0);
	}
}
