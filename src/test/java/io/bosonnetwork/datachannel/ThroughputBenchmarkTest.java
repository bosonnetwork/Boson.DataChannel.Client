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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.crypto.Hash;
import io.bosonnetwork.datachannel.DataChannelTestSupport.InMemorySignalingBus;
import io.bosonnetwork.datachannel.tunnel.Tunnel;
import io.bosonnetwork.datachannel.tunnel.TunnelEndpoint;
import io.bosonnetwork.datachannel.tunnel.TunnelPolicy;
import io.bosonnetwork.quiche.Stats;
import io.bosonnetwork.utils.MonotonicClock;

import static io.bosonnetwork.datachannel.DataChannelTestSupport.await;
import static io.bosonnetwork.datachannel.DataChannelTestSupport.localNonLoopbackIpv4;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * Opt-in throughput benchmark suite comparing direct TCP echo, bare {@link DataStream} echo,
 * single-connection {@link Tunnel} transfers, and 64-connection concurrent {@link Tunnel} batches
 * with SHA-256 verification and QUIC transport statistics.
 *
 * <p>Run via the {@code benchmark} Maven profile (disables {@code -Xcheck:jni}):
 * <pre>{@code
 * mvn -pl clients/data-channel -am test -Pbenchmark -Dgpg.skip=true
 * }</pre>
 *
 * <p>Optional system properties:
 * <ul>
 *   <li>{@code -Dboson.benchmark.trials=3} — trials per short workload</li>
 *   <li>{@code -Dboson.benchmark.sustained.trials=1} — trials for the 512 MiB sustained run</li>
 * </ul>
 */
@Tag("benchmark")
class ThroughputBenchmarkTest {
	private static final int KIB = 1024;
	private static final int MIB = KIB * KIB;
	private static final int WRITE_CHUNK_BYTES = 32 * KIB;
	private static final int BLOCK_BYTES = MIB;
	private static final long SHORT_BYTES = 64L * MIB;
	private static final long SUSTAINED_BYTES = 512L * MIB;
	private static final int CONCURRENT_CONNECTIONS = 64;
	private static final long SEED = 0x54756E6E656CL;
	private static final int SHORT_TRIALS = Integer.getInteger("boson.benchmark.trials", 3);
	private static final int SUSTAINED_TRIALS = Integer.getInteger("boson.benchmark.sustained.trials", 1);

	private Vertx vertx;

	@BeforeEach
	void setUp() {
		vertx = Vertx.vertx();
	}

	@AfterEach
	void tearDown() throws Exception {
		await(vertx.close(), 10, TimeUnit.SECONDS);
	}

	@Test
	@Timeout(value = 10, unit = TimeUnit.MINUTES)
	void benchmarkShortWorkloads() throws Exception {
		byte[] block = new byte[BLOCK_BYTES];
		new Random(SEED).nextBytes(block);
		byte[] warmupHash = Hash.sha256(block);
		byte[] shortHash = repeatedHash(block, SHORT_BYTES);

		System.out.printf(Locale.ROOT,
				"=== DataChannel Throughput Benchmark (short trials=%d) ===%n", SHORT_TRIALS);

		runTrials("direct-tcp-64MiB", SHORT_TRIALS,
				() -> measureDirectTcp(block, warmupHash, SHORT_BYTES, shortHash));
		// Note: bare-stream runs SHA-256 verification inline on the initiator DataChannel event loop.
		runTrials("bare-stream-64MiB-default", SHORT_TRIALS,
				() -> measureBareDataStream(block, warmupHash, SHORT_BYTES, shortHash));
		runTrials("tunnel-1conn-64MiB-default", SHORT_TRIALS,
				() -> measureSingleTunnel(block, warmupHash, SHORT_BYTES, shortHash));
		runTrials("tunnel-64conn-default", SHORT_TRIALS,
				() -> measureConcurrentTunnel(defaultConfig(2L * CONCURRENT_CONNECTIONS)));
		runTrials("tunnel-64conn-tight", SHORT_TRIALS,
				() -> measureConcurrentTunnel(tightConfig()));
	}

	@Test
	@Timeout(value = 10, unit = TimeUnit.MINUTES)
	void benchmarkSustainedSingleConnection() throws Exception {
		byte[] block = new byte[BLOCK_BYTES];
		new Random(SEED).nextBytes(block);
		byte[] warmupHash = Hash.sha256(block);
		byte[] sustainedHash = repeatedHash(block, SUSTAINED_BYTES);

		System.out.printf(Locale.ROOT,
				"=== DataChannel Sustained 512 MiB Benchmark (trials=%d) ===%n", SUSTAINED_TRIALS);
		runTrials("tunnel-1conn-512MiB-default", SUSTAINED_TRIALS,
				() -> measureSingleTunnel(block, warmupHash, SUSTAINED_BYTES, sustainedHash));
	}

	@FunctionalInterface
	private interface TrialRunner {
		TrialResult run() throws Exception;
	}

	@FunctionalInterface
	private interface StatGetter {
		long get(Stats stats);
	}

	private static final class TrialResult {
		final double payloadMiB;
		final double seconds;
		final String detail;

		TrialResult(double payloadMiB, double seconds, String detail) {
			this.payloadMiB = payloadMiB;
			this.seconds = seconds;
			this.detail = detail;
		}

		double payloadRate() {
			return payloadMiB / seconds;
		}

		double roundTripRate() {
			return (2.0 * payloadMiB) / seconds;
		}
	}

	private static void runTrials(String name, int trials, TrialRunner runner) throws Exception {
		double[] rtRates = new double[trials];
		String lastDetail = "";
		for (int i = 0; i < trials; i++) {
			TrialResult res = runner.run();
			rtRates[i] = res.roundTripRate();
			lastDetail = res.detail;
			System.out.printf(Locale.ROOT,
					"  [%s #%d] %.2f MiB payload in %.3fs -> %.2f MiB/s payload (%.2f MiB/s RT)%s%n",
					name, i + 1, res.payloadMiB, res.seconds, res.payloadRate(), res.roundTripRate(),
					res.detail.isEmpty() ? "" : " | " + res.detail);
		}
		Arrays.sort(rtRates);
		double median = trials % 2 == 0
				? (rtRates[trials / 2 - 1] + rtRates[trials / 2]) / 2.0
				: rtRates[trials / 2];
		System.out.printf(Locale.ROOT,
				"=> [%s] MEDIAN %.2f MiB/s RT (%.2f MiB/s payload), min %.2f, max %.2f%s%n",
				name, median, median / 2.0, rtRates[0], rtRates[trials - 1],
				lastDetail.isEmpty() ? "" : " | last: " + lastDetail);
	}

	private TrialResult measureDirectTcp(byte[] block, byte[] warmupHash, long totalBytes, byte[] expectedHash)
			throws Exception {
		NetServer echoServer = vertx.createNetServer().connectHandler(socket -> socket.pipeTo(socket));
		NetClient client = vertx.createNetClient();
		try {
			int port = await(echoServer.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS).actualPort();
			NetSocket socket = await(client.connect(port, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS);
			await(verifyTcpEcho(socket, block, block.length, warmupHash, "tcp warmup"), 30, TimeUnit.SECONDS);

			long start = MonotonicClock.elapsedNanos();
			long end = await(verifyTcpEcho(socket, block, totalBytes, expectedHash, "tcp bench")
					.map(ignored -> MonotonicClock.elapsedNanos()), 4, TimeUnit.MINUTES);
			await(socket.close(), 10, TimeUnit.SECONDS);
			return new TrialResult(totalBytes / (double) MIB, (end - start) / 1e9, "");
		} finally {
			await(Future.join(client.close(), echoServer.close()), 10, TimeUnit.SECONDS);
		}
	}

	private TrialResult measureBareDataStream(byte[] block, byte[] warmupHash, long totalBytes, byte[] expectedHash)
			throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		DataChannelConfig config = defaultConfig(128);
		CompletableFuture<DataChannel> bobChannelFuture = new CompletableFuture<>();
		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onStateChanged(DataChannel channel, ChannelState state) {
				if (state == ChannelState.CONNECTED) {
					bobChannelFuture.complete(channel);
				}
			}

			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				stream.pipeTo(stream);
			}
		};

		try (InMemorySignalingBus bus = new InMemorySignalingBus();
				DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
						.userId(alice.getId()).deviceIdentity(alice).config(config).build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
						.userId(bob.getId()).deviceIdentity(bob).config(config)
						.incomingOfferHandler(offer -> offer.accept(bobListener))
						.build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {})
					.get(20, TimeUnit.SECONDS);
			DataChannel bobCh = bobChannelFuture.get(20, TimeUnit.SECONDS);
			DataStream stream = aliceCh.openStream().get(10, TimeUnit.SECONDS);

			await(verifyStreamEcho(stream, block, block.length, warmupHash, "stream warmup"), 30, TimeUnit.SECONDS);
			Stats aBefore = await(aliceCh.quicStats(), 5, TimeUnit.SECONDS);
			Stats bBefore = await(bobCh.quicStats(), 5, TimeUnit.SECONDS);

			long start = MonotonicClock.elapsedNanos();
			long end = await(verifyStreamEcho(stream, block, totalBytes, expectedHash, "stream bench")
					.map(ignored -> MonotonicClock.elapsedNanos()), 4, TimeUnit.MINUTES);
			Stats aAfter = await(aliceCh.quicStats(), 5, TimeUnit.SECONDS);
			Stats bAfter = await(bobCh.quicStats(), 5, TimeUnit.SECONDS);

			await(stream.end(), 10, TimeUnit.SECONDS);
			aliceMgr.closeAll().get(10, TimeUnit.SECONDS);
			bobMgr.closeAll().get(10, TimeUnit.SECONDS);
			return new TrialResult(totalBytes / (double) MIB, (end - start) / 1e9,
					formatStatsDiff(aBefore, aAfter, bBefore, bAfter));
		}
	}

	private TrialResult measureSingleTunnel(byte[] block, byte[] warmupHash, long totalBytes, byte[] expectedHash)
			throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		DataChannelConfig config = defaultConfig(128);
		NetServer echoServer = vertx.createNetServer().connectHandler(socket -> socket.pipeTo(socket));
		NetClient client = vertx.createNetClient();
		try (InMemorySignalingBus bus = new InMemorySignalingBus()) {
			int echoPort = await(echoServer.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS).actualPort();
			TunnelEndpoint target = TunnelEndpoint.localhost(echoPort);
			TunnelEndpoint bind = TunnelEndpoint.ephemeralLocalhost();
			TunnelPolicy policy = TunnelPolicy.builder().allowForward(alice.getId(), target).build();
			CompletableFuture<Tunnel> accepted = new CompletableFuture<>();
			try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
						.userId(alice.getId()).deviceIdentity(alice).config(config).build();
					DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
							.userId(bob.getId()).deviceIdentity(bob).config(config)
							.incomingOfferHandler(Tunnel.incomingOfferHandler(vertx, policy, accepted::complete))
							.build()) {
				try (Tunnel initiator = Tunnel.openForward(vertx, aliceMgr, bob.getId(), bind, target)
							.get(20, TimeUnit.SECONDS);
						Tunnel acceptor = accepted.get(20, TimeUnit.SECONDS)) {
					TunnelEndpoint listener = initiator.getLocalEndpoint();
					assertNotNull(listener);
					NetSocket socket = await(client.connect(listener.getPort(), listener.getHost()),
							10, TimeUnit.SECONDS);
					await(verifyTcpEcho(socket, block, block.length, warmupHash, "tunnel warmup"),
							30, TimeUnit.SECONDS);

					Stats aBefore = await(initiator.getChannel().quicStats(), 5, TimeUnit.SECONDS);
					Stats bBefore = await(acceptor.getChannel().quicStats(), 5, TimeUnit.SECONDS);
					long start = MonotonicClock.elapsedNanos();
					long end = await(verifyTcpEcho(socket, block, totalBytes, expectedHash, "tunnel bench")
							.map(ignored -> MonotonicClock.elapsedNanos()), 4, TimeUnit.MINUTES);
					Stats aAfter = await(initiator.getChannel().quicStats(), 5, TimeUnit.SECONDS);
					Stats bAfter = await(acceptor.getChannel().quicStats(), 5, TimeUnit.SECONDS);

					await(socket.close(), 10, TimeUnit.SECONDS);
					initiator.closeAsync().get(10, TimeUnit.SECONDS);
					acceptor.whenClosed().get(10, TimeUnit.SECONDS);
					return new TrialResult(totalBytes / (double) MIB, (end - start) / 1e9,
							formatStatsDiff(aBefore, aAfter, bBefore, bAfter));
				} finally {
					aliceMgr.closeAll().get(10, TimeUnit.SECONDS);
					bobMgr.closeAll().get(10, TimeUnit.SECONDS);
				}
			}
		} finally {
			await(Future.join(client.close(), echoServer.close()), 10, TimeUnit.SECONDS);
		}
	}

	private TrialResult measureConcurrentTunnel(DataChannelConfig config) throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		NetServer echoServer = vertx.createNetServer().connectHandler(socket -> socket.pipeTo(socket));
		NetClient client = vertx.createNetClient();
		Random random = new Random(SEED);
		byte[][] payloads = new byte[CONCURRENT_CONNECTIONS][];
		byte[][] hashes = new byte[CONCURRENT_CONNECTIONS][];
		long totalPayload = 0L;
		for (int i = 0; i < CONCURRENT_CONNECTIONS; i++) {
			int size = (i + 1) % 16 == 0 ? random.nextInt(2 * MIB, 3 * MIB + 1)
					: random.nextInt(256 * KIB, MIB + 1);
			payloads[i] = new byte[size];
			random.nextBytes(payloads[i]);
			hashes[i] = Hash.sha256(payloads[i]);
			totalPayload += size;
		}

		try (InMemorySignalingBus bus = new InMemorySignalingBus()) {
			int echoPort = await(echoServer.listen(0, TunnelEndpoint.LOCALHOST), 5, TimeUnit.SECONDS).actualPort();
			TunnelEndpoint target = TunnelEndpoint.localhost(echoPort);
			TunnelEndpoint bind = TunnelEndpoint.ephemeralLocalhost();
			TunnelPolicy policy = TunnelPolicy.builder().allowForward(alice.getId(), target).build();
			CompletableFuture<Tunnel> accepted = new CompletableFuture<>();
			try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
						.userId(alice.getId()).deviceIdentity(alice).config(config).build();
					DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
							.userId(bob.getId()).deviceIdentity(bob).config(config)
							.incomingOfferHandler(Tunnel.incomingOfferHandler(vertx, policy, accepted::complete))
							.build()) {
				try (Tunnel initiator = Tunnel.openForward(vertx, aliceMgr, bob.getId(), bind, target)
							.get(20, TimeUnit.SECONDS);
						Tunnel acceptor = accepted.get(20, TimeUnit.SECONDS)) {
					TunnelEndpoint listener = initiator.getLocalEndpoint();
					assertNotNull(listener);

					Stats aBefore = await(initiator.getChannel().quicStats(), 5, TimeUnit.SECONDS);
					Stats bBefore = await(acceptor.getChannel().quicStats(), 5, TimeUnit.SECONDS);

					long dialStart = MonotonicClock.elapsedNanos();
					List<Future<NetSocket>> connects = new ArrayList<>(CONCURRENT_CONNECTIONS);
					for (int i = 0; i < CONCURRENT_CONNECTIONS; i++) {
						connects.add(client.connect(listener.getPort(), listener.getHost()));
					}
					List<NetSocket> sockets = await(Future.all(connects), 15, TimeUnit.SECONDS).list();
					long xferStart = MonotonicClock.elapsedNanos();

					List<Future<Void>> transfers = new ArrayList<>(CONCURRENT_CONNECTIONS);
					for (int i = 0; i < CONCURRENT_CONNECTIONS; i++) {
						transfers.add(verifyTcpEcho(sockets.get(i), payloads[i], payloads[i].length,
								hashes[i], "conn-" + i));
					}
					await(Future.all(transfers), 120, TimeUnit.SECONDS);
					long xferEnd = MonotonicClock.elapsedNanos();
					assertEquals(CONCURRENT_CONNECTIONS, initiator.getActiveConnectionCount());

					Stats aAfter = await(initiator.getChannel().quicStats(), 5, TimeUnit.SECONDS);
					Stats bAfter = await(acceptor.getChannel().quicStats(), 5, TimeUnit.SECONDS);

					List<Future<Void>> closes = sockets.stream().map(NetSocket::close).toList();
					await(Future.join(closes), 10, TimeUnit.SECONDS);
					long closeEnd = MonotonicClock.elapsedNanos();

					initiator.closeAsync().get(10, TimeUnit.SECONDS);
					acceptor.whenClosed().get(10, TimeUnit.SECONDS);

					double dialMs = (xferStart - dialStart) / 1e6;
					double xferSec = (xferEnd - xferStart) / 1e9;
					double closeMs = (closeEnd - xferEnd) / 1e6;
					String detail = String.format(Locale.ROOT, "dial=%.1fms close=%.1fms %s",
							dialMs, closeMs, formatStatsDiff(aBefore, aAfter, bBefore, bAfter));
					return new TrialResult(totalPayload / (double) MIB, xferSec, detail);
				} finally {
					aliceMgr.closeAll().get(10, TimeUnit.SECONDS);
					bobMgr.closeAll().get(10, TimeUnit.SECONDS);
				}
			}
		} finally {
			await(Future.join(client.close(), echoServer.close()), 10, TimeUnit.SECONDS);
		}
	}

	private static String formatStatsDiff(Stats a0, Stats a1, Stats b0, Stats b1) {
		long sent = diff(a0, a1, s -> s.sent) + diff(b0, b1, s -> s.sent);
		long sentBytes = diff(a0, a1, s -> s.sentBytes) + diff(b0, b1, s -> s.sentBytes);
		long lost = diff(a0, a1, s -> s.lost) + diff(b0, b1, s -> s.lost);
		long retrans = diff(a0, a1, s -> s.retrans) + diff(b0, b1, s -> s.retrans);
		long dataBlocked = diff(a0, a1, s -> s.dataBlockedSentCount)
				+ diff(b0, b1, s -> s.dataBlockedSentCount);
		long streamBlocked = diff(a0, a1, s -> s.streamDataBlockedSentCount)
				+ diff(b0, b1, s -> s.streamDataBlockedSentCount);
		double avgBytes = sent > 0 ? sentBytes / (double) sent : 0.0;
		return String.format(Locale.ROOT,
				"qSent=%d(avg=%.0fB) lost=%d retrans=%d dataBlk=%d streamBlk=%d",
				sent, avgBytes, lost, retrans, dataBlocked, streamBlocked);
	}

	private static long diff(Stats before, Stats after, StatGetter getter) {
		if (before == null || after == null) {
			return 0L;
		}
		return getter.get(after) - getter.get(before);
	}

	private static DataChannelConfig defaultConfig(long maxBidi) throws Exception {
		return DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.maxBidiStreams(maxBidi)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
	}

	private static DataChannelConfig tightConfig() throws Exception {
		return DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.maxBidiStreams(2L * CONCURRENT_CONNECTIONS)
				.initialMaxData(MIB)
				.initialMaxStreamData(128 * KIB)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
	}

	private static byte[] repeatedHash(byte[] block, long totalBytes) {
		MessageDigest digest = Hash.sha256();
		for (long remaining = totalBytes; remaining > 0; remaining -= block.length) {
			digest.update(block, 0, (int) Math.min(block.length, remaining));
		}
		return digest.digest();
	}

	private static Future<Void> verifyTcpEcho(NetSocket socket, byte[] pattern, long totalBytes,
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

	private static Future<Void> verifyStreamEcho(DataStream stream, byte[] pattern, long totalBytes,
			byte[] expectedHash, String description) {
		MessageDigest digest = Hash.sha256();
		AtomicLong received = new AtomicLong();
		Promise<Void> echoed = Promise.promise();
		Promise<Void> written = Promise.promise();

		stream.exceptionHandler(err -> {
			stream.drainHandler(null);
			echoed.tryFail(err);
			written.tryFail(err);
		}).endHandler(ignored -> {
			stream.drainHandler(null);
			if (!echoed.future().isComplete()) {
				echoed.tryFail("Stream ended early on " + description);
			}
		}).handler(chunk -> {
			byte[] bytes = chunk.getBytes();
			long total = received.addAndGet(bytes.length);
			if (total > totalBytes) {
				stream.drainHandler(null);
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

		int firstLength = (int) Math.min(WRITE_CHUNK_BYTES, Math.min(totalBytes, pattern.length));
		Buffer firstChunk = Buffer.buffer(firstLength).appendBytes(pattern, 0, firstLength);
		if (firstLength == totalBytes) {
			stream.write(firstChunk).onComplete(written);
			return Future.all(written.future(), echoed.future()).mapEmpty();
		}

		long[] sent = {firstLength};
		Runnable pump = new Runnable() {
			@Override
			public void run() {
				while (sent[0] < totalBytes && !echoed.future().isComplete() && !written.future().isComplete()) {
					if (stream.writeQueueFull()) {
						return;
					}
					int patternOffset = (int) (sent[0] % pattern.length);
					int length = (int) Math.min(WRITE_CHUNK_BYTES,
							Math.min(totalBytes - sent[0], pattern.length - patternOffset));
					sent[0] += length;
					Buffer chunk = Buffer.buffer(length).appendBytes(pattern, patternOffset, length);
					Future<Void> writeFuture = stream.write(chunk);
					if (sent[0] >= totalBytes) {
						stream.drainHandler(null);
						writeFuture.onComplete(written);
						return;
					}
					writeFuture.onFailure(written::tryFail);
				}
				if (echoed.future().isComplete() || written.future().isComplete()) {
					stream.drainHandler(null);
				}
			}
		};

		stream.write(firstChunk).onComplete(ar -> {
			if (ar.failed()) {
				written.tryFail(ar.cause());
				return;
			}
			stream.drainHandler(ignored -> pump.run());
			pump.run();
		});

		return Future.all(written.future(), echoed.future()).mapEmpty();
	}
}
