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

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;

import io.vertx.core.Future;

import io.bosonnetwork.Id;

public final class DataChannelTestSupport {
	private DataChannelTestSupport() {}

	public static InetAddress localNonLoopbackIpv4() {
		try {
			var ifaces = NetworkInterface.getNetworkInterfaces();
			while (ifaces.hasMoreElements()) {
				var iface = ifaces.nextElement();
				if (!iface.isUp() || iface.isLoopback() || iface.isPointToPoint() || iface.isVirtual()) {
					continue;
				}
				var addrs = iface.getInetAddresses();
				while (addrs.hasMoreElements()) {
					InetAddress addr = addrs.nextElement();
					if (addr instanceof java.net.Inet4Address
							&& !addr.isLoopbackAddress()
							&& !addr.isLinkLocalAddress()
							&& !addr.isMulticastAddress()) {
						return addr;
					}
				}
			}
			return InetAddress.getLoopbackAddress();
		} catch (Exception e) {
			throw new AssertionError(e);
		}
	}

	public static <T> T await(Future<T> future, long timeout, TimeUnit unit) throws Exception {
		return future.toCompletionStage().toCompletableFuture().get(timeout, unit);
	}

	/**
	 * In-memory signaling bus that serializes every message through {@link SignalCodec} on the wire
	 * and delivers asynchronously to simulate real network signaling.
	 */
	public static final class InMemorySignalingBus implements AutoCloseable {
		private final Map<Id, BiConsumer<Id, SignalMessage>> endpoints = new ConcurrentHashMap<>();
		private final Map<Id, ExecutorService> queues = new ConcurrentHashMap<>();
		private volatile BiFunction<Id, SignalMessage, SignalMessage> interceptor;

		public InMemorySignalingBus() {
			this(null);
		}

		public InMemorySignalingBus(BiFunction<Id, SignalMessage, SignalMessage> interceptor) {
			this.interceptor = interceptor;
		}

		public void setInterceptor(BiFunction<Id, SignalMessage, SignalMessage> interceptor) {
			this.interceptor = interceptor;
		}

		@Override
		public void close() {
			for (ExecutorService q : queues.values()) {
				q.shutdownNow();
			}
			queues.clear();
			endpoints.clear();
		}

		public SignalingChannel endpoint(Id localId) {
			return new SignalingChannel() {
				@Override
				public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
					byte[] wire;
					try {
						wire = SignalCodec.encode(message);
					} catch (ChannelException e) {
						return CompletableFuture.failedFuture(e);
					}
					ExecutorService q = queues.computeIfAbsent(remotePeerId,
							k -> Executors.newSingleThreadExecutor(r -> {
								Thread t = new Thread(r, "signal-bus");
								t.setDaemon(true);
								return t;
							}));
					q.execute(() -> {
						SignalMessage decoded;
						try {
							decoded = SignalCodec.decode(wire);
						} catch (ChannelException e) {
							throw new AssertionError(e);
						}
						BiFunction<Id, SignalMessage, SignalMessage> fn = interceptor;
						if (fn != null) {
							decoded = fn.apply(localId, decoded);
							if (decoded == null) {
								return;
							}
						}
						BiConsumer<Id, SignalMessage> handler = endpoints.get(remotePeerId);
						if (handler != null) {
							handler.accept(localId, decoded);
						}
					});
					return CompletableFuture.completedFuture(null);
				}

				@Override
				public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> handler) {
					endpoints.put(localId, handler);
					return () -> endpoints.remove(localId, handler);
				}
			};
		}
	}
}
