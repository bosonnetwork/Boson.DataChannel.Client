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

import java.net.BindException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.internal.VertxInternal;
import io.vertx.core.internal.net.NetServerInternal;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetClientOptions;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;
import io.vertx.core.net.impl.ServerID;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.Id;
import io.bosonnetwork.datachannel.ChannelException;
import io.bosonnetwork.datachannel.DataChannel;
import io.bosonnetwork.datachannel.DataChannelConfig;
import io.bosonnetwork.datachannel.DataChannelListener;
import io.bosonnetwork.datachannel.DataChannelManager;
import io.bosonnetwork.datachannel.DataStream;
import io.bosonnetwork.datachannel.IncomingOffer;
import io.bosonnetwork.vertx.ContextualFuture;
import io.bosonnetwork.vertx.VertxContext;

/**
 * End-to-end encrypted peer-to-peer TCP port-forwarding and reverse port-forwarding tunnel built on
 * top of {@link DataChannel} and {@link DataStream}.
 *
 * <p>Each {@code Tunnel} uses a single {@link DataChannel} negotiated with ALPN {@value #ALPN} and
 * maps each forwarded TCP connection 1:1 onto an independent bidirectional QUIC {@link DataStream},
 * piped bidirectionally with Vert.x backpressure ({@code NetSocket <-> DataStream}).
 *
 * <p>Tunnel initiation details (mode and optional requested endpoint) are carried inside signaling
 * {@code appData} so the answering peer can authorize the request via a preset {@link TunnelPolicy}
 * or an asynchronous interactive {@link TunnelAuthorizer} before starting ICE, TURN, or QUIC.
 * For {@link TunnelMode#REVERSE}, the answering peer binds its local TCP listener before sending
 * the {@code ANSWER} and returns the concrete bound endpoint (including OS-assigned ephemeral ports)
 * in the {@code ANSWER} {@code appData}.
 *
 * <p>Because Vert.x {@link NetSocket#end()} performs a full socket close rather than a TCP
 * half-close, forwarded connections intentionally use full-close semantics when either end closes.
 */
public final class Tunnel implements AutoCloseable {
	private static final Logger log = LoggerFactory.getLogger(Tunnel.class);

	/** QUIC ALPN protocol identifier used by Boson P2P tunnels. */
	public static final String ALPN = "boson-tunnel/1";

	/** Generic or user-denied rejection reason code sent in signaling {@code CLOSE}. */
	public static final int REASON_REJECTED = 1;

	/** Rejection reason code when the peer or requested endpoint is not authorized by policy. */
	public static final int REASON_UNAUTHORIZED = 2;

	/** Rejection reason code for non-tunnel ALPN or malformed tunnel signaling {@code appData}. */
	public static final int REASON_INVALID_REQUEST = 3;

	/** Rejection reason code when a reverse tunnel fails to bind its local TCP listener. */
	public static final int REASON_BIND_FAILED = 4;

	/** QUIC stream reset error code for unexpected unidirectional or unsupported streams. */
	public static final long STREAM_ERR_UNSUPPORTED = 1L;

	/** QUIC stream reset error code when dialing the local upstream TCP target fails. */
	public static final long STREAM_ERR_CONNECT_FAILED = 2L;

	/** QUIC stream reset error code for local TCP I/O or tunnel shutdown errors. */
	public static final long STREAM_ERR_IO = 3L;

	private static final int DEFAULT_DIAL_CONNECT_TIMEOUT_MS = 10_000;

	private final VertxContext context;
	private final Vertx vertx;
	private final TunnelMode mode;
	private final boolean listenerRole;
	private final Id remotePeerId;
	private final Promise<Void> closePromise;
	private final AtomicInteger activeConnections = new AtomicInteger();

	// Mutable endpoints and channel/socket state owned by context (volatile where read externally).
	private volatile TunnelEndpoint localEndpoint;
	private volatile @Nullable TunnelEndpoint remoteEndpoint;
	private volatile @Nullable DataChannel channel;
	private volatile boolean closed;

	private boolean closing;
	private @Nullable NetServer netServer;
	private @Nullable NetClient netClient;
	private final Set<NetSocket> pendingPreConnectSockets = new LinkedHashSet<>();
	private final Set<NetSocket> activeSockets = new LinkedHashSet<>();

	private Tunnel(Vertx vertx, TunnelMode mode, boolean listenerRole, Id remotePeerId,
			TunnelEndpoint localEndpoint, @Nullable TunnelEndpoint remoteEndpoint) {
		this.context = VertxContext.ofCurrentOrNew(Objects.requireNonNull(vertx, "vertx"));
		this.vertx = this.context.vertx();
		this.mode = Objects.requireNonNull(mode, "mode");
		this.listenerRole = listenerRole;
		this.remotePeerId = Objects.requireNonNull(remotePeerId, "remotePeerId");
		this.localEndpoint = Objects.requireNonNull(localEndpoint, "localEndpoint");
		this.remoteEndpoint = remoteEndpoint;
		this.closePromise = context.promise();
		if (!listenerRole) {
			NetClientOptions opts = new NetClientOptions()
					.setConnectTimeout(DEFAULT_DIAL_CONNECT_TIMEOUT_MS);
			this.netClient = this.vertx.createNetClient(opts);
		}
	}

	// ---- Outbound factory methods ---------------------------------------------------------------

	/**
	 * Opens a forward port-forwarding tunnel ({@link TunnelMode#FORWARD}, {@code -L} style) to
	 * {@code remotePeerId} using {@code manager}'s default configuration.
	 *
	 * <p>A local TCP listener is bound on {@code localBind} (port {@code 0} allocates an ephemeral
	 * port). Each accepted local TCP connection opens a bidirectional QUIC stream that the remote
	 * peer forwards to {@code remoteTarget} (or to its preset target if {@code remoteTarget} is
	 * {@code null}).
	 *
	 * @param vertx        Vert.x runtime
	 * @param manager      {@link DataChannelManager} coordinating peer sessions
	 * @param remotePeerId remote Boson peer ID
	 * @param localBind    local TCP bind address and port ({@code port 0..65535})
	 * @param remoteTarget optional target endpoint requested on the remote peer ({@code port 1..65535}),
	 *                     or {@code null} to let the remote peer's policy choose its preset target
	 * @return a future completing with the active {@link Tunnel}
	 */
	public static CompletableFuture<Tunnel> openForward(Vertx vertx, DataChannelManager manager,
			Id remotePeerId, TunnelEndpoint localBind, @Nullable TunnelEndpoint remoteTarget) {
		Objects.requireNonNull(manager, "manager");
		return openForward(vertx, manager, remotePeerId, localBind, remoteTarget, manager.getConfig());
	}

	/**
	 * Opens a forward port-forwarding tunnel ({@link TunnelMode#FORWARD}, {@code -L} style) to
	 * {@code remotePeerId} using an explicit {@link DataChannelConfig} (for example, to configure
	 * congestion control or a longer {@code connectTimeout} for interactive approval). The tunnel
	 * ALPN ({@value #ALPN}) is applied automatically.
	 *
	 * @param vertx         Vert.x runtime
	 * @param manager       {@link DataChannelManager} coordinating peer sessions
	 * @param remotePeerId  remote Boson peer ID
	 * @param localBind     local TCP bind address and port ({@code port 0..65535})
	 * @param remoteTarget  optional target endpoint requested on the remote peer ({@code port 1..65535}),
	 *                      or {@code null} to let the remote peer's policy choose its preset target
	 * @param channelConfig channel configuration override
	 * @return a future completing with the active {@link Tunnel}
	 */
	public static CompletableFuture<Tunnel> openForward(Vertx vertx, DataChannelManager manager,
			Id remotePeerId, TunnelEndpoint localBind, @Nullable TunnelEndpoint remoteTarget,
			DataChannelConfig channelConfig) {
		Objects.requireNonNull(vertx, "vertx");
		Objects.requireNonNull(manager, "manager");
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		Objects.requireNonNull(localBind, "localBind");
		Objects.requireNonNull(channelConfig, "channelConfig");
		if (remoteTarget != null) {
			remoteTarget.requireConnectable();
		}

		byte[] offerAppData;
		try {
			offerAppData = TunnelAppData.encodeOffer(TunnelMode.FORWARD, remoteTarget);
		} catch (ChannelException e) {
			return ContextualFuture.failedFuture(e);
		}

		DataChannelConfig effectiveConfig = channelConfig.toBuilder().alpn(ALPN).build();
		Tunnel tunnel = new Tunnel(vertx, TunnelMode.FORWARD, true, remotePeerId, localBind, remoteTarget);
		Promise<Tunnel> readyPromise = tunnel.context.promise();
		AtomicReference<@Nullable CompletableFuture<DataChannel>> channelFutureRef = new AtomicReference<>();
		CompletableFuture<Tunnel> result = ContextualFuture.ofCaller(readyPromise);
		result.whenComplete((ignored, err) -> {
			if (err != null) {
				CompletableFuture<DataChannel> chFut = channelFutureRef.get();
				if (chFut != null) {
					chFut.cancel(false);
				}
				tunnel.context.run(() -> {
					CompletableFuture<DataChannel> pendingChFut = channelFutureRef.get();
					if (pendingChFut != null) {
						pendingChFut.cancel(false);
					}
					tunnel.closeInternal(true);
				});
			}
		});

		tunnel.context.run(() -> tunnel.bindLocalListener(localBind).onComplete(bindAr -> {
			if (bindAr.failed()) {
				Throwable cause = bindAr.cause();
				tunnel.closeInternal(false);
				readyPromise.tryFail(cause instanceof ChannelException
						? cause
						: new ChannelException(ChannelException.ErrorCode.IO_ERROR,
								"Failed to bind local tunnel listener on " + localBind + ": " + cause.getMessage(), cause));
				return;
			}
			if (tunnel.closed || result.isCompletedExceptionally()) {
				tunnel.closeInternal(false);
				readyPromise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
						"Tunnel closed before becoming ready"));
				return;
			}
			CompletableFuture<DataChannel> openFuture = manager.openChannel(
					remotePeerId, effectiveConfig, offerAppData, tunnel.createChannelListener());
			channelFutureRef.set(openFuture);
			if (tunnel.closed || result.isCompletedExceptionally()) {
				openFuture.cancel(false);
				tunnel.closeInternal(false);
				readyPromise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
						"Tunnel closed before becoming ready"));
				return;
			}
			tunnel.context.toFuture(openFuture).onComplete(chAr -> {
				if (chAr.failed()) {
					tunnel.closeInternal(false);
					readyPromise.tryFail(unwrapCause(chAr.cause()));
					return;
				}
				DataChannel ch = chAr.result();
				if (tunnel.closed || ch.isClosed() || result.isCompletedExceptionally()) {
					ch.close(0L, "tunnel closed");
					tunnel.closeInternal(false);
					readyPromise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
							"Tunnel closed before becoming ready"));
					return;
				}
				tunnel.attachConnectedChannel(ch);
				readyPromise.tryComplete(tunnel);
			});
		}));

		return result;
	}

	/**
	 * Opens a reverse port-forwarding tunnel ({@link TunnelMode#REVERSE}, {@code -R} style) to
	 * {@code remotePeerId} using {@code manager}'s default configuration.
	 *
	 * <p>The remote peer binds a TCP listener on its side (optionally on an ephemeral port when
	 * {@code remoteBind} uses port {@code 0} or is {@code null}) and returns the actual bound
	 * endpoint in {@link #getRemoteEndpoint()}. Each connection accepted on the remote peer opens
	 * a bidirectional QUIC stream forwarded to {@code localTarget}.
	 *
	 * @param vertx        Vert.x runtime
	 * @param manager      {@link DataChannelManager} coordinating peer sessions
	 * @param remotePeerId remote Boson peer ID
	 * @param localTarget  local dialable target endpoint ({@code port 1..65535}) to expose
	 * @param remoteBind   optional bind address/port requested on the remote peer ({@code port 0..65535}),
	 *                     or {@code null} to let the remote peer's policy choose its preset bind endpoint
	 * @return a future completing with the active {@link Tunnel}
	 */
	public static CompletableFuture<Tunnel> openReverse(Vertx vertx, DataChannelManager manager,
			Id remotePeerId, TunnelEndpoint localTarget, @Nullable TunnelEndpoint remoteBind) {
		Objects.requireNonNull(manager, "manager");
		return openReverse(vertx, manager, remotePeerId, localTarget, remoteBind, manager.getConfig());
	}

	/**
	 * Opens a reverse port-forwarding tunnel ({@link TunnelMode#REVERSE}, {@code -R} style) to
	 * {@code remotePeerId} using an explicit {@link DataChannelConfig}. The tunnel ALPN
	 * ({@value #ALPN}) is applied automatically.
	 *
	 * @param vertx         Vert.x runtime
	 * @param manager       {@link DataChannelManager} coordinating peer sessions
	 * @param remotePeerId  remote Boson peer ID
	 * @param localTarget   local dialable target endpoint ({@code port 1..65535}) to expose
	 * @param remoteBind    optional bind address/port requested on the remote peer ({@code port 0..65535}),
	 *                      or {@code null} to let the remote peer's policy choose its preset bind endpoint
	 * @param channelConfig channel configuration override
	 * @return a future completing with the active {@link Tunnel}
	 */
	public static CompletableFuture<Tunnel> openReverse(Vertx vertx, DataChannelManager manager,
			Id remotePeerId, TunnelEndpoint localTarget, @Nullable TunnelEndpoint remoteBind,
			DataChannelConfig channelConfig) {
		Objects.requireNonNull(vertx, "vertx");
		Objects.requireNonNull(manager, "manager");
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		Objects.requireNonNull(localTarget, "localTarget").requireConnectable();
		Objects.requireNonNull(channelConfig, "channelConfig");

		byte[] offerAppData;
		try {
			offerAppData = TunnelAppData.encodeOffer(TunnelMode.REVERSE, remoteBind);
		} catch (ChannelException e) {
			return ContextualFuture.failedFuture(e);
		}

		DataChannelConfig effectiveConfig = channelConfig.toBuilder().alpn(ALPN).build();
		Tunnel tunnel = new Tunnel(vertx, TunnelMode.REVERSE, false, remotePeerId, localTarget, remoteBind);
		Promise<Tunnel> readyPromise = tunnel.context.promise();
		AtomicReference<@Nullable CompletableFuture<DataChannel>> channelFutureRef = new AtomicReference<>();
		CompletableFuture<Tunnel> result = ContextualFuture.ofCaller(readyPromise);
		result.whenComplete((ignored, err) -> {
			if (err != null) {
				CompletableFuture<DataChannel> chFut = channelFutureRef.get();
				if (chFut != null) {
					chFut.cancel(false);
				}
				tunnel.context.run(() -> {
					CompletableFuture<DataChannel> pendingChFut = channelFutureRef.get();
					if (pendingChFut != null) {
						pendingChFut.cancel(false);
					}
					tunnel.closeInternal(true);
				});
			}
		});

		tunnel.context.run(() -> {
			if (tunnel.closed || result.isCompletedExceptionally()) {
				tunnel.closeInternal(false);
				readyPromise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
						"Tunnel closed before becoming ready"));
				return;
			}
			CompletableFuture<DataChannel> openFuture = manager.openChannel(
					remotePeerId, effectiveConfig, offerAppData, tunnel.createChannelListener());
			channelFutureRef.set(openFuture);
			if (tunnel.closed || result.isCompletedExceptionally()) {
				openFuture.cancel(false);
				tunnel.closeInternal(false);
				readyPromise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
						"Tunnel closed before becoming ready"));
				return;
			}
			tunnel.context.toFuture(openFuture).onComplete(chAr -> {
				if (chAr.failed()) {
					tunnel.closeInternal(false);
					readyPromise.tryFail(unwrapCause(chAr.cause()));
					return;
				}
				DataChannel ch = chAr.result();
				if (tunnel.closed || ch.isClosed() || result.isCompletedExceptionally()) {
					ch.close(0L, "tunnel closed");
					tunnel.closeInternal(false);
					readyPromise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
							"Tunnel closed before becoming ready"));
					return;
				}
				byte[] answerBytes = ch.getRemoteAppData();
				if (answerBytes == null) {
					ch.close(0L, "missing tunnel answer appData");
					tunnel.closeInternal(false);
					readyPromise.tryFail(new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
							"Reverse tunnel ANSWER missing bound endpoint appData"));
					return;
				}
				TunnelAppData.Answer answer;
				try {
					answer = TunnelAppData.decodeAnswer(answerBytes);
				} catch (ChannelException e) {
					ch.close(0L, "invalid tunnel answer appData");
					tunnel.closeInternal(false);
					readyPromise.tryFail(e);
					return;
				}
				if (answer.boundEndpoint == null) {
					ch.close(0L, "missing reverse tunnel bound endpoint");
					tunnel.closeInternal(false);
					readyPromise.tryFail(new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
							"Reverse tunnel ANSWER missing confirmed bound endpoint"));
					return;
				}
				tunnel.remoteEndpoint = answer.boundEndpoint;
				tunnel.attachConnectedChannel(ch);
				readyPromise.tryComplete(tunnel);
			});
		});

		return result;
	}

	// ---- Inbound acceptor handler factory -------------------------------------------------------

	/**
	 * Creates an {@link IncomingOffer} handler for
	 * {@link DataChannelManager.Builder#incomingOfferHandler(Consumer)} that authorizes and
	 * accepts incoming {@link Tunnel} requests without invoking a callback on accepted tunnels.
	 *
	 * @param vertx      Vert.x runtime
	 * @param authorizer preset {@link TunnelPolicy} or async interactive {@link TunnelAuthorizer}
	 * @return incoming offer handler
	 */
	public static Consumer<IncomingOffer> incomingOfferHandler(Vertx vertx, TunnelAuthorizer authorizer) {
		return incomingOfferHandler(vertx, authorizer, null);
	}

	/**
	 * Creates an {@link IncomingOffer} handler for
	 * {@link DataChannelManager.Builder#incomingOfferHandler(Consumer)} that authorizes incoming
	 * {@link Tunnel} requests via {@code authorizer} before ICE/TURN/QUIC setup begins, and
	 * notifies {@code onAccepted} once each approved {@link Tunnel} connects.
	 *
	 * <p>When multiplexing multiple ALPNs on a single {@link DataChannelManager}, check
	 * {@link #ALPN}{@code .equals(offer.getAlpn())} before delegating to this handler; offers with
	 * a different ALPN passed directly to this handler are rejected with
	 * {@link #REASON_INVALID_REQUEST}.
	 *
	 * @param vertx      Vert.x runtime
	 * @param authorizer preset {@link TunnelPolicy} or async interactive {@link TunnelAuthorizer}
	 * @param onAccepted optional callback invoked once an approved tunnel is connected
	 * @return incoming offer handler
	 */
	public static Consumer<IncomingOffer> incomingOfferHandler(Vertx vertx,
			TunnelAuthorizer authorizer, @Nullable Consumer<Tunnel> onAccepted) {
		Objects.requireNonNull(vertx, "vertx");
		Objects.requireNonNull(authorizer, "authorizer");
		return offer -> handleIncomingOffer(vertx, offer, authorizer, onAccepted);
	}

	private static void handleIncomingOffer(Vertx vertx, IncomingOffer offer,
			TunnelAuthorizer authorizer, @Nullable Consumer<Tunnel> onAccepted) {
		if (!ALPN.equals(offer.getAlpn())) {
			offer.reject(REASON_INVALID_REQUEST);
			return;
		}
		byte[] rawAppData = offer.getAppData();
		if (rawAppData == null) {
			offer.reject(REASON_INVALID_REQUEST);
			return;
		}
		TunnelAppData.Offer parsed;
		try {
			parsed = TunnelAppData.decodeOffer(rawAppData);
		} catch (ChannelException e) {
			log.debug("Rejecting tunnel offer from {}: {}", offer.getRemotePeerId(), e.getMessage());
			offer.reject(REASON_INVALID_REQUEST);
			return;
		}

		TunnelRequest request = new TunnelRequest(offer, parsed.mode, parsed.requestedEndpoint);
		CompletableFuture<TunnelDecision> decisionFuture;
		try {
			decisionFuture = authorizer.authorize(request);
		} catch (RuntimeException e) {
			log.warn("TunnelAuthorizer threw for peer {}", offer.getRemotePeerId(), e);
			offer.reject(REASON_REJECTED);
			return;
		}
		if (decisionFuture == null) {
			offer.reject(REASON_REJECTED);
			return;
		}

		decisionFuture.whenComplete((decision, err) -> {
			if (!offer.isPending()) {
				return;
			}
			if (err != null || decision == null) {
				if (err != null) {
					log.debug("Tunnel authorization failed for peer {}: {}",
							offer.getRemotePeerId(), unwrapCause(err).getMessage());
				}
				offer.reject(REASON_REJECTED);
				return;
			}
			if (!decision.isApproved()) {
				offer.reject(decision.getReasonCode());
				return;
			}

			TunnelEndpoint localEndpoint = decision.getLocalEndpoint();
			if (localEndpoint == null) {
				offer.reject(REASON_INVALID_REQUEST);
				return;
			}
			if (parsed.mode == TunnelMode.FORWARD && localEndpoint.getPort() <= 0) {
				offer.reject(REASON_INVALID_REQUEST);
				return;
			}

			DataChannelConfig baseConfig = decision.getChannelConfig() != null
					? decision.getChannelConfig()
					: offer.getDefaultConfig();
			DataChannelConfig effectiveConfig = baseConfig.toBuilder().alpn(ALPN).build();

			if (parsed.mode == TunnelMode.FORWARD) {
				acceptForwardOffer(vertx, offer, localEndpoint, effectiveConfig, onAccepted);
			} else {
				acceptReverseOffer(vertx, offer, localEndpoint, effectiveConfig, onAccepted);
			}
		});
	}

	private static void acceptForwardOffer(Vertx vertx, IncomingOffer offer,
			TunnelEndpoint localTarget, DataChannelConfig effectiveConfig,
			@Nullable Consumer<Tunnel> onAccepted) {
		Tunnel tunnel = new Tunnel(vertx, TunnelMode.FORWARD, false, offer.getRemotePeerId(), localTarget, null);
		tunnel.context.run(() -> {
			if (!offer.isPending()) {
				tunnel.closeInternal(false);
				return;
			}
			tunnel.context.toFuture(offer.accept(effectiveConfig, tunnel.createChannelListener(), null))
					.onComplete(ar -> {
						if (ar.failed()) {
							tunnel.closeInternal(false);
							return;
						}
						DataChannel ch = ar.result();
						if (tunnel.closed || ch.isClosed()) {
							ch.close(0L, "tunnel closed");
							tunnel.closeInternal(false);
							return;
						}
						tunnel.attachConnectedChannel(ch);
						notifyAccepted(tunnel, onAccepted);
					});
		});
	}

	private static void acceptReverseOffer(Vertx vertx, IncomingOffer offer,
			TunnelEndpoint localBind, DataChannelConfig effectiveConfig,
			@Nullable Consumer<Tunnel> onAccepted) {
		Tunnel tunnel = new Tunnel(vertx, TunnelMode.REVERSE, true, offer.getRemotePeerId(), localBind, null);
		tunnel.context.run(() -> {
			if (!offer.isPending()) {
				tunnel.closeInternal(false);
				return;
			}
			tunnel.bindLocalListener(localBind).onComplete(bindAr -> {
				if (bindAr.failed()) {
					log.debug("Reverse tunnel bind on {} failed for peer {}: {}",
							localBind, offer.getRemotePeerId(), bindAr.cause().getMessage());
					tunnel.closeInternal(false);
					offer.reject(REASON_BIND_FAILED);
					return;
				}
				if (!offer.isPending()) {
					tunnel.closeInternal(false);
					return;
				}
				byte[] answerAppData;
				try {
					answerAppData = TunnelAppData.encodeAnswer(tunnel.localEndpoint);
				} catch (ChannelException e) {
					tunnel.closeInternal(false);
					offer.reject(REASON_BIND_FAILED);
					return;
				}
				tunnel.context.toFuture(offer.accept(effectiveConfig, tunnel.createChannelListener(), answerAppData))
						.onComplete(ar -> {
							if (ar.failed()) {
								tunnel.closeInternal(false);
								return;
							}
							DataChannel ch = ar.result();
							if (tunnel.closed || ch.isClosed()) {
								ch.close(0L, "tunnel closed");
								tunnel.closeInternal(false);
								return;
							}
							tunnel.attachConnectedChannel(ch);
							notifyAccepted(tunnel, onAccepted);
						});
			});
		});
	}

	private static void notifyAccepted(Tunnel tunnel, @Nullable Consumer<Tunnel> onAccepted) {
		if (onAccepted == null) {
			return;
		}
		try {
			onAccepted.accept(tunnel);
		} catch (RuntimeException e) {
			log.warn("Tunnel onAccepted callback threw for peer {}", tunnel.remotePeerId, e);
		}
	}

	// ---- Public accessors & lifecycle -----------------------------------------------------------

	/** @return tunnel operating mode ({@link TunnelMode#FORWARD} or {@link TunnelMode#REVERSE}) */
	public TunnelMode getMode() {
		return mode;
	}

	/** @return remote Boson peer ID */
	public Id getRemotePeerId() {
		return remotePeerId;
	}

	/** @return underlying connected {@link DataChannel} */
	public DataChannel getChannel() {
		DataChannel ch = channel;
		if (ch == null) {
			throw new IllegalStateException("Tunnel channel is not attached");
		}
		return ch;
	}

	/**
	 * Returns the concrete local endpoint owned by this side of the tunnel:
	 * <ul>
	 *   <li>On the listener side ({@code FORWARD} initiator or {@code REVERSE} acceptor): the
	 *       actual bound TCP listen address and port.</li>
	 *   <li>On the dialer side ({@code FORWARD} acceptor or {@code REVERSE} initiator): the local
	 *       upstream target address and port being dialed.</li>
	 * </ul>
	 *
	 * @return concrete local endpoint
	 */
	public TunnelEndpoint getLocalEndpoint() {
		return localEndpoint;
	}

	/**
	 * Returns the remote endpoint associated with this tunnel, if known:
	 * <ul>
	 *   <li>For a {@code FORWARD} initiator: the requested remote target (or {@code null} if omitted).</li>
	 *   <li>For a {@code REVERSE} initiator: the concrete remote bound endpoint reported by the
	 *       answering peer (including OS-assigned ephemeral ports).</li>
	 *   <li>On the answering peer: {@code null}.</li>
	 * </ul>
	 *
	 * @return remote endpoint, or {@code null}
	 */
	public @Nullable TunnelEndpoint getRemoteEndpoint() {
		return remoteEndpoint;
	}

	/** @return number of currently active forwarded TCP connections */
	public int getActiveConnectionCount() {
		return activeConnections.get();
	}

	/** @return {@code true} once this tunnel has started closing or finished closing */
	public boolean isClosed() {
		return closed;
	}

	/**
	 * Returns a future that completes once this tunnel has closed its listener/client sockets and
	 * underlying {@link DataChannel}.
	 *
	 * @return close completion future
	 */
	public CompletableFuture<Void> whenClosed() {
		return ContextualFuture.ofCaller(closePromise.future().mapEmpty());
	}

	/**
	 * Gracefully closes this tunnel, stopping its local TCP listener (if any), closing active
	 * forwarded sockets, and closing the underlying {@link DataChannel}.
	 *
	 * @return a future completing once all tunnel resources have been released
	 */
	public CompletableFuture<Void> closeAsync() {
		context.run(() -> closeInternal(true));
		return ContextualFuture.ofCaller(closePromise.future().mapEmpty());
	}

	@Override
	public void close() {
		closeAsync();
	}

	// ---- Internal data plane & teardown (owned exclusively by context) --------------------------

	private Future<Void> bindLocalListener(TunnelEndpoint bindEndpoint) {
		if (closed) {
			return context.failedFuture(new ChannelException(ChannelException.ErrorCode.CLOSED,
					"Tunnel closed before binding listener"));
		}
		int port = bindEndpoint.getPort();
		String host = bindEndpoint.getHost();
		NetServer server = vertx.createNetServer();
		server.connectHandler(this::onIncomingTcpSocket);

		Future<NetServer> listenFuture;
		if (port > 0 && vertx instanceof VertxInternal vertxInternal) {
			// Vert.x shares fixed-port TCP NetServers registered under the same ServerID across
			// handlers on one runtime. Enforce exclusive ownership so tunnels never share traffic
			// with another tunnel or an unrelated Vert.x server on the same host and port.
			Map<ServerID, NetServerInternal> shared = vertxInternal.sharedTcpServers();
			ServerID serverId = new ServerID(port, host);
			synchronized (shared) {
				if (shared.containsKey(serverId)) {
					return context.failedFuture(new BindException(
							"Address already in use on Vert.x runtime: " + bindEndpoint));
				}
				this.netServer = server;
				listenFuture = server.listen(port, host);
			}
		} else {
			this.netServer = server;
			listenFuture = server.listen(port, host);
		}

		return context.onContext(listenFuture).compose(bound -> {
			if (closed) {
				this.netServer = null;
				return context.onContext(bound.close()).transform(ar -> context.failedFuture(
						new ChannelException(ChannelException.ErrorCode.CLOSED,
								"Tunnel closed during listener bind")));
			}
			this.localEndpoint = TunnelEndpoint.of(host, bound.actualPort());
			return context.succeededFuture();
		});
	}

	private DataChannelListener createChannelListener() {
		return new DataChannelListener() {
			@Override
			public void onStream(DataChannel ch, DataStream stream) {
				if (listenerRole) {
					stream.reset(STREAM_ERR_UNSUPPORTED);
					return;
				}
				onIncomingDataStream(stream);
			}

			@Override
			public void onClosed(DataChannel ch, @Nullable Throwable cause) {
				context.run(() -> closeInternal(false));
			}
		};
	}

	private void attachConnectedChannel(DataChannel ch) {
		this.channel = ch;
		if (!pendingPreConnectSockets.isEmpty()) {
			List<NetSocket> pending = new ArrayList<>(pendingPreConnectSockets);
			pendingPreConnectSockets.clear();
			for (NetSocket sock : pending) {
				bridgeAcceptedSocket(ch, sock);
			}
		}
	}

	private void onIncomingTcpSocket(NetSocket frontend) {
		frontend.pause();
		context.run(() -> {
			if (closed) {
				frontend.close();
				return;
			}
			DataChannel ch = channel;
			if (ch == null) {
				pendingPreConnectSockets.add(frontend);
				frontend.closeHandler(v -> context.run(() -> pendingPreConnectSockets.remove(frontend)));
				return;
			}
			bridgeAcceptedSocket(ch, frontend);
		});
	}

	private void bridgeAcceptedSocket(DataChannel ch, NetSocket frontend) {
		if (closed || ch.isClosed()) {
			frontend.close();
			return;
		}
		trackSocket(frontend);
		context.toFuture(ch.openStream()).onComplete(ar -> {
			if (ar.failed()) {
				log.debug("Failed to open tunnel DataStream to {}: {}",
						remotePeerId, unwrapCause(ar.cause()).getMessage());
				untrackAndCloseSocket(frontend);
				return;
			}
			DataStream stream = ar.result();
			if (closed || ch.isClosed() || !activeSockets.contains(frontend)) {
				stream.reset(STREAM_ERR_IO);
				untrackAndCloseSocket(frontend);
				return;
			}
			pipeBidirectional(frontend, stream);
		});
	}

	private void onIncomingDataStream(DataStream stream) {
		if (!stream.isBidirectional()) {
			stream.reset(STREAM_ERR_UNSUPPORTED);
			return;
		}
		// Pause synchronously inside DataChannelListener.onStream so QUIC flow control holds
		// incoming stream bytes until the local upstream TCP socket connects.
		stream.pause();
		context.run(() -> {
			NetClient client = netClient;
			if (closed || client == null) {
				stream.reset(STREAM_ERR_IO);
				return;
			}
			TunnelEndpoint target = localEndpoint;
			context.onContext(client.connect(target.getPort(), target.getHost())).onComplete(ar -> {
				if (ar.failed()) {
					log.debug("Tunnel dial to {} failed for peer {}: {}",
							target, remotePeerId, ar.cause().getMessage());
					stream.reset(STREAM_ERR_CONNECT_FAILED);
					return;
				}
				NetSocket backend = ar.result();
				if (closed) {
					backend.close();
					stream.reset(STREAM_ERR_IO);
					return;
				}
				backend.pause();
				trackSocket(backend);
				pipeBidirectional(backend, stream);
			});
		});
	}

	private void pipeBidirectional(NetSocket socket, DataStream stream) {
		AtomicBoolean aborted = new AtomicBoolean();
		Runnable abort = () -> {
			if (aborted.compareAndSet(false, true)) {
				context.run(() -> {
					untrackAndCloseSocket(socket);
					stream.reset(STREAM_ERR_IO);
				});
			}
		};

		Future<Void> sockToStream = socket.pipeTo(stream);
		Future<Void> streamToSock = stream.pipeTo(socket);

		sockToStream.onFailure(err -> abort.run());
		streamToSock.onFailure(err -> abort.run());

		Future.join(sockToStream, streamToSock).onComplete(ar -> context.run(() -> untrackSocket(socket)));

		socket.resume();
		stream.resume();
	}

	private void trackSocket(NetSocket socket) {
		if (activeSockets.add(socket)) {
			activeConnections.incrementAndGet();
		}
		socket.closeHandler(v -> context.run(() -> untrackSocket(socket)));
	}

	private void untrackSocket(NetSocket socket) {
		if (activeSockets.remove(socket)) {
			activeConnections.decrementAndGet();
		}
	}

	private void untrackAndCloseSocket(NetSocket socket) {
		untrackSocket(socket);
		socket.close();
	}

	private void closeInternal(boolean closeChannel) {
		if (closing) {
			return;
		}
		closing = true;
		closed = true;

		List<Future<?>> teardown = new ArrayList<>();

		NetServer server = netServer;
		netServer = null;
		if (server != null) {
			teardown.add(context.onContext(server.close()));
		}

		NetClient client = netClient;
		netClient = null;
		if (client != null) {
			teardown.add(context.onContext(client.close()));
		}

		if (!pendingPreConnectSockets.isEmpty()) {
			List<NetSocket> pending = new ArrayList<>(pendingPreConnectSockets);
			pendingPreConnectSockets.clear();
			for (NetSocket sock : pending) {
				sock.close();
			}
		}

		if (!activeSockets.isEmpty()) {
			List<NetSocket> active = new ArrayList<>(activeSockets);
			activeSockets.clear();
			activeConnections.set(0);
			for (NetSocket sock : active) {
				sock.close();
			}
		}

		DataChannel ch = channel;
		if (closeChannel && ch != null && !ch.isClosed()) {
			teardown.add(context.toFuture(ch.close(0L, "tunnel closed")));
		}

		if (teardown.isEmpty()) {
			closePromise.tryComplete();
		} else {
			Future.join(teardown).onComplete(ar -> closePromise.tryComplete());
		}
	}

	private static Throwable unwrapCause(Throwable t) {
		Throwable cur = t;
		while (cur instanceof CompletionException && cur.getCause() != null) {
			cur = cur.getCause();
		}
		return cur;
	}
}
