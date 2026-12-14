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
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import io.vertx.core.Future;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.crypto.Hash;
import io.bosonnetwork.datachannel.DataChannelTestSupport.InMemorySignalingBus;
import io.bosonnetwork.utils.MonotonicClock;

import static io.bosonnetwork.datachannel.DataChannelTestSupport.await;
import static io.bosonnetwork.datachannel.DataChannelTestSupport.localNonLoopbackIpv4;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("stress")
class DataChannelStressTest {
	private static final int KIB = 1024;
	private static final int MIB = 1024 * KIB;
	private static final int WRITE_CHUNK_BYTES = 32 * KIB;
	private static final int PROGRESS_BATCH_INTERVAL = 8;
	private static final long SEED = 0x426F736F6EL;

	private Vertx vertx;

	@BeforeEach
	void setUp() {
		vertx = Vertx.vertx();
	}

	@AfterEach
	void tearDown() throws Exception {
		await(vertx.close(), 5, TimeUnit.SECONDS);
	}

	@Test
	@Timeout(value = 5, unit = TimeUnit.MINUTES)
	void stressConcurrentStreamTransfersAndCreditReuse() throws Exception {
		int batches = 64;
		int streamsPerTypePerPeer = 16;
		int streamsPerPeer = 2 * streamsPerTypePerPeer;
		int streamsPerBatch = 2 * streamsPerPeer;
		int totalStreams = batches * streamsPerBatch;
		long startNanos = MonotonicClock.elapsedNanos();
		System.out.printf("[DataChannelStressTest] Starting %d streams across %d batches%n", totalStreams, batches);

		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		Random sizes = new Random(SEED);
		Random content = new Random(SEED + 1);
		DataChannelConfig config = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.maxBidiStreams(streamsPerPeer)
				.maxUniStreams(streamsPerPeer)
				.initialMaxData(512 * KIB)
				.initialMaxStreamData(128 * KIB)
				.streamReadBufferBytes(64 * KIB)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		Map<Long, CompletableFuture<DataStream>> incoming = new ConcurrentHashMap<>();
		CompletableFuture<Void> failed = new CompletableFuture<>();
		CompletableFuture<DataChannel> bobConnected = new CompletableFuture<>();
		DataChannelListener listener = new DataChannelListener() {
			@Override
			public void onStateChanged(DataChannel channel, @NonNull ChannelState state) {
				if (state == ChannelState.CONNECTED && !channel.isOfferer()) {
					bobConnected.complete(channel);
				}
			}

			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				CompletableFuture<DataStream> expected = incoming.remove(stream.getId());
				if (expected == null || stream.isLocalInitiated()) {
					failed.completeExceptionally(new AssertionError("Unexpected incoming stream " + stream));
				} else {
					expected.complete(stream);
				}
			}

			@Override
			public void onClosed(DataChannel channel, Throwable cause) {
				if (cause != null) {
					failed.completeExceptionally(cause);
				}
			}
		};

		try (InMemorySignalingBus bus = new InMemorySignalingBus();
				DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
					.userId(alice.getId()).deviceIdentity(alice).config(config).build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
						.userId(bob.getId()).deviceIdentity(bob).config(config)
						.incomingOfferHandler(offer -> offer.accept(listener)).build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), listener).get(15, TimeUnit.SECONDS);
			DataChannel bobCh = bobConnected.get(5, TimeUnit.SECONDS);
			Set<Long> streamIds = new HashSet<>();
			for (int batch = 0; batch < batches; batch++) {
				List<CompletableFuture<DataStream>> opens = new ArrayList<>(streamsPerBatch);
				for (int i = 0; i < streamsPerTypePerPeer; i++) {
					opens.add(aliceCh.openStream());
					opens.add(aliceCh.openUnidirectionalStream());
					opens.add(bobCh.openStream());
					opens.add(bobCh.openUnidirectionalStream());
				}
				awaitStressBatch(opens, failed, "opening batch " + batch);
				assertEquals(streamsPerPeer, await(aliceCh.trackedStreamCount(), 5, TimeUnit.SECONDS));
				assertEquals(streamsPerPeer, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS));

				List<CompletableFuture<?>> transfers = new ArrayList<>();
				for (CompletableFuture<DataStream> open : opens) {
					DataStream sender = open.join();
					assertTrue(streamIds.add(sender.getId()), "Reused stream ID " + sender.getId());
					DataChannel receiver = sender.getChannel() == aliceCh ? bobCh : aliceCh;
					CompletableFuture<DataStream> arrival = new CompletableFuture<>();
					incoming.put(sender.getId(), arrival);
					CompletableFuture<DataStream> peer = arrival.thenApply(stream -> {
						assertSame(receiver, stream.getChannel(), "Receiving channel for " + sender);
						assertEquals(sender.isBidirectional(), stream.isBidirectional(), "Direction for " + sender);
						return stream;
					});

					byte[] payload = randomPayload(sizes, content);
					byte[] expectedHash = Hash.sha256(payload);
					transfers.add(peer.thenCompose(DataChannelStressTest::readStreamDigest)
							.thenAccept(actual -> assertStreamDigest(payload.length, expectedHash, actual, sender + " outbound")));

					if (sender.isBidirectional()) {
						byte[] reply = randomPayload(sizes, content);
						byte[] expectedReplyHash = Hash.sha256(reply);
						transfers.add(readStreamDigest(sender)
								.thenAccept(actual -> assertStreamDigest(reply.length, expectedReplyHash, actual, sender + " reply")));
						transfers.add(peer.thenCompose(stream -> writeStressPayload(stream, reply)));
					}
					transfers.add(writeStressPayload(sender, payload));
				}
				awaitStressBatch(transfers, failed, "transferring batch " + batch);
				assertTrue(incoming.isEmpty(), "Missing peer streams in batch " + batch);
				assertEquals(0, await(aliceCh.trackedStreamCount(), 5, TimeUnit.SECONDS), "Alice's streams after batch " + batch);
				assertEquals(0, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS), "Bob's streams after batch " + batch);

				int completedBatches = batch + 1;
				if (completedBatches % PROGRESS_BATCH_INTERVAL == 0 && completedBatches < batches) {
					long elapsedSeconds = TimeUnit.NANOSECONDS.toSeconds(MonotonicClock.elapsedNanos() - startNanos);
					System.out.printf("[DataChannelStressTest] Verified %d/%d streams (%d/%d batches, %d s elapsed)%n",
							streamIds.size(), totalStreams, completedBatches, batches, elapsedSeconds);
				}
			}

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			if (failed.isDone()) {
				failed.join();
			}
		}
		long elapsedSeconds = TimeUnit.NANOSECONDS.toSeconds(MonotonicClock.elapsedNanos() - startNanos);
		System.out.printf("[DataChannelStressTest] Completed %d streams in %d s%n", totalStreams, elapsedSeconds);
	}

	private static byte[] randomPayload(Random sizes, Random content) {
		// Keep short transfers common while exercising multi-MiB transfers on the same connection.
		int percentile = sizes.nextInt(100);
		int bytes;
		if (percentile < 67) {
			bytes = sizes.nextInt(1, 32 * KIB + 1);
		} else if (percentile < 95) {
			bytes = sizes.nextInt(32 * KIB + 1, 256 * KIB + 1);
		} else if (percentile < 99) {
			bytes = sizes.nextInt(256 * KIB + 1, 2 * MIB + 1);
		} else {
			bytes = sizes.nextInt(2 * MIB + 1, 8 * MIB + 1);
		}
		byte[] payload = new byte[bytes];
		content.nextBytes(payload);
		return payload;
	}

	private static CompletableFuture<Void> writeStressPayload(DataStream stream, byte[] payload) {
		Future<Void> writes = Future.succeededFuture();
		for (int offset = 0; offset < payload.length; offset += WRITE_CHUNK_BYTES) {
			int start = offset;
			int length = Math.min(WRITE_CHUNK_BYTES, payload.length - start);
			writes = writes.compose(ignored -> {
				Buffer chunk = Buffer.buffer(length).appendBytes(payload, start, length);
				return start + length == payload.length ? stream.end(chunk) : stream.write(chunk);
			});
		}
		return writes.toCompletionStage().toCompletableFuture();
	}

	private record StreamDigest(int bytes, byte[] hash) {}

	private static CompletableFuture<StreamDigest> readStreamDigest(DataStream stream) {
		MessageDigest digest = Hash.sha256();
		AtomicInteger bytes = new AtomicInteger();
		CompletableFuture<StreamDigest> result = new CompletableFuture<>();
		stream.exceptionHandler(result::completeExceptionally)
				.endHandler(ignored -> result.complete(new StreamDigest(bytes.get(), digest.digest())))
				.handler(chunk -> {
					digest.update(chunk.getBytes());
					bytes.addAndGet(chunk.length());
				});
		return result;
	}

	private static void assertStreamDigest(int bytes, byte[] hash, StreamDigest actual, String description) {
		assertEquals(bytes, actual.bytes(), "Byte count for " + description);
		assertArrayEquals(hash, actual.hash(), "SHA-256 for " + description);
	}

	private static void awaitStressBatch(List<? extends CompletableFuture<?>> operations,
			CompletableFuture<Void> failed, String description) throws Exception {
		for (CompletableFuture<?> operation : operations) {
			operation.whenComplete((ignored, error) -> {
				if (error != null) {
					failed.completeExceptionally(error);
				}
			});
		}
		try {
			CompletableFuture.anyOf(CompletableFuture.allOf(operations.toArray(CompletableFuture<?>[]::new)), failed)
					.get(60, TimeUnit.SECONDS);
		} catch (TimeoutException e) {
			throw new AssertionError("Timed out " + description, e);
		}
	}
}
