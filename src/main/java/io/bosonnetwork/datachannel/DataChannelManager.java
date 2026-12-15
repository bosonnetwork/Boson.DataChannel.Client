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

import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.crypto.Signature;
import io.bosonnetwork.utils.MonotonicClock;
import io.bosonnetwork.vertx.ContextualFuture;
import io.bosonnetwork.vertx.VertxContext;

/**
 * Coordinates outbound and inbound {@link DataChannel} sessions over a {@link SignalingChannel},
 * including deterministic simultaneous-open glare resolution.
 */
public final class DataChannelManager implements AutoCloseable {
	private static final Logger log = LoggerFactory.getLogger(DataChannelManager.class);
	private static final SecureRandom RANDOM = new SecureRandom();
	private static final AtomicLong LAST_SESSION_ID_MILLIS = new AtomicLong();
	private static final int MAX_TERMINAL_INBOUND_SESSIONS = 1024;
	private static final long MIN_TERMINAL_SESSION_RETENTION_MS = 60_000L;

	private final VertxContext context;
	private final Id userId;
	private final CryptoIdentity deviceIdentity;
	private final SignalingChannel signaling;
	private final IceServerProvider iceServerProvider;
	private final boolean ownedIceServerProvider;
	private final DataChannelConfig config;
	private final @Nullable Consumer<IncomingOffer> incomingOfferHandler;
	private final long terminalSessionRetentionMillis;

	// channelsBySession uses ConcurrentHashMap so getActiveChannels() can snapshot safely from any thread.
	// All mutations to channelsBySession, admittingOffers, negotiationsByPeer, and terminalInboundSessions
	// run exclusively on context.
	private final Map<String, DataChannel> channelsBySession = new ConcurrentHashMap<>();
	private final Map<String, AdmittingOffer> admittingOffers = new HashMap<>();
	private final Map<Id, PeerNegotiationState> negotiationsByPeer = new HashMap<>();
	private final LinkedHashMap<TerminalSessionKey, Long> terminalInboundSessions = new LinkedHashMap<>();
	private final AutoCloseable signalingSubscription;
	private volatile boolean closed;

	private DataChannelManager(Builder builder) {
		// Reuse the current Vert.x context when available; otherwise create a new one.
		this.context = VertxContext.ofCurrentOrNew(builder.vertx);
		this.userId = Objects.requireNonNull(builder.userId, "userId");
		this.deviceIdentity = Objects.requireNonNull(builder.deviceIdentity, "deviceIdentity");
		this.signaling = builder.signaling;
		this.config = builder.config;
		this.incomingOfferHandler = builder.incomingOfferHandler;
		this.terminalSessionRetentionMillis = Math.max(
				this.config.getMaxOfferAge().toMillis(), MIN_TERMINAL_SESSION_RETENTION_MS);

		// Create an owned ICE server provider after initializing the context if no provider was supplied
		// and the ICE service is configured.
		IceServerProvider provider = builder.iceServerProvider;
		boolean ownedProvider = false;
		if (provider == null) {
			if (builder.iceServicePeerId != null && builder.iceServiceUrl != null) {
				provider = BosonIceServerProvider.builder(builder.vertx)
						.userId(userId)
						.deviceIdentity(deviceIdentity)
						.turnServicePeerId(builder.iceServicePeerId)
						.turnServiceUrl(builder.iceServiceUrl)
						.build();
				ownedProvider = true;
			} else {
				provider = IceServerProvider.none();
			}
		}
		this.iceServerProvider = provider;
		this.ownedIceServerProvider = ownedProvider;

		this.signalingSubscription = this.signaling.onMessage(this::onSignalReceived);
	}

	/**
	 * Starts building a {@link DataChannelManager}.
	 *
	 * @param vertx       Vert.x instance
	 * @param signaling   signaling transport for exchanging offers, answers, and candidates
	 * @return a new builder
	 */
	public static Builder builder(Vertx vertx, SignalingChannel signaling) {
		return new Builder(vertx, signaling);
	}

	/** @return Boson user ID */
	public Id getUserId() {
		return userId;
	}

	/** @return local Boson peer ID */
	public Id getLocalPeerId() {
		return deviceIdentity.getId();
	}

	/** @return default channel configuration */
	public DataChannelConfig getConfig() {
		return config;
	}

	/**
	 * Opens a new {@link DataChannel} to {@code remotePeerId} using the manager's default
	 * {@link DataChannelConfig} and returns a future that completes once the channel reaches
	 * {@link ChannelState#CONNECTED}.
	 *
	 * <p>If both peers initiate an offer simultaneously (glare) with the same ALPN and no
	 * {@code appData}, deterministic comparison of {@code (tieBreaker, peerId)} keeps one peer as
	 * offerer and transparently transitions the other to answerer using the same {@code listener},
	 * so both callers' futures complete with a single connected channel.
	 *
	 * @param remotePeerId target Boson peer ID
	 * @param listener     lifecycle, stream, and datagram listener for the channel
	 * @return a future completing with the connected {@link DataChannel}
	 */
	public CompletableFuture<DataChannel> openChannel(Id remotePeerId, DataChannelListener listener) {
		return openChannel(remotePeerId, config, null, listener);
	}

	/**
	 * Opens a new {@link DataChannel} to {@code remotePeerId} using a per-channel
	 * {@link DataChannelConfig} override (for example, to select a specific ALPN, congestion
	 * control algorithm, or connect timeout).
	 *
	 * @param remotePeerId target Boson peer ID
	 * @param channelConfig channel configuration for this channel
	 * @param listener     lifecycle, stream, and datagram listener for the channel
	 * @return a future completing with the connected {@link DataChannel}
	 */
	public CompletableFuture<DataChannel> openChannel(Id remotePeerId, DataChannelConfig channelConfig,
			DataChannelListener listener) {
		return openChannel(remotePeerId, channelConfig, null, listener);
	}

	/**
	 * Opens a new {@link DataChannel} to {@code remotePeerId} using the manager's default
	 * configuration with a custom QUIC ALPN protocol identifier and optional opaque application
	 * data carried in the {@link SignalType#OFFER}.
	 *
	 * @param remotePeerId target Boson peer ID
	 * @param alpn         non-empty QUIC ALPN protocol identifier
	 * @param appData      optional application data bytes (at most {@value SignalMessage#MAX_APP_DATA_BYTES} bytes),
	 *                     or {@code null}
	 * @param listener     lifecycle, stream, and datagram listener for the channel
	 * @return a future completing with the connected {@link DataChannel}
	 */
	public CompletableFuture<DataChannel> openChannel(Id remotePeerId, String alpn,
			byte @Nullable [] appData, DataChannelListener listener) {
		Objects.requireNonNull(alpn, "alpn");
		DataChannelConfig derived = config.toBuilder().alpn(alpn).build();
		return openChannel(remotePeerId, derived, appData, listener);
	}

	/**
	 * Opens a new {@link DataChannel} to {@code remotePeerId} using a per-channel
	 * {@link DataChannelConfig} and optional opaque application data carried in the
	 * {@link SignalType#OFFER}.
	 *
	 * <p>If simultaneous offers occur with different ALPNs or with {@code appData} present on
	 * either side, glare resolution orders the two negotiations rather than collapsing them, so
	 * both sessions are admitted independently through the peer's incoming offer handler.
	 *
	 * @param remotePeerId  target Boson peer ID
	 * @param channelConfig channel configuration for this channel
	 * @param appData       optional application data bytes (at most {@value SignalMessage#MAX_APP_DATA_BYTES} bytes),
	 *                      or {@code null}
	 * @param listener      lifecycle, stream, and datagram listener for the channel
	 * @return a future completing with the connected {@link DataChannel}
	 */
	public CompletableFuture<DataChannel> openChannel(Id remotePeerId, DataChannelConfig channelConfig,
			byte @Nullable [] appData, DataChannelListener listener) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		Objects.requireNonNull(channelConfig, "channelConfig");
		Objects.requireNonNull(listener, "listener");
		byte[] appDataCopy = IncomingOffer.copyAndValidateAppData(appData);
		if (closed) {
			return ContextualFuture.failedFuture(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
		}

		Promise<DataChannel> promise = context.promise();
		PendingOutbound pending = new PendingOutbound(remotePeerId, channelConfig, appDataCopy, listener, promise);
		CompletableFuture<DataChannel> future = ContextualFuture.ofCaller(promise);
		future.whenComplete((ch, err) -> {
			if (err != null) {
				cancelPendingOutbound(pending);
			}
		});

		runOnContext(() -> {
			if (closed || pending.cancelled) {
				if (!pending.claimed) {
					pending.claimed = true;
					pending.result.tryFail(pending.cancelled
							? new CancellationException("openChannel cancelled")
							: new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
				}
				return;
			}
			PeerNegotiationState state = negotiationsByPeer.computeIfAbsent(
					remotePeerId, k -> new PeerNegotiationState());
			state.outboundQueue.addLast(pending);
			if (!state.outboundActive && !state.inboundActive) {
				state.outboundActive = true;
				driveOutboundNegotiation(remotePeerId, pending);
			}
		});
		return future;
	}

	private void cancelPendingOutbound(PendingOutbound pending) {
		runOnContext(() -> {
			if (pending.cancelled) {
				return;
			}
			pending.cancelled = true;
			DataChannel ch = pending.channel;
			if (!pending.claimed) {
				pending.claimed = true;
				pending.result.tryFail(new CancellationException("openChannel cancelled"));
				if (ch != null) {
					// Keep the peer slot reserved until cancellation signaling (CLOSE) has been
					// sent so a replacement OFFER cannot overtake CLOSE on DHT signaling.
					ch.closeAndAwaitSignaling(0L, "open cancelled")
							.onComplete(ignored -> runOnContext(() -> finishPendingOutbound(pending)));
					return;
				}
				finishPendingOutbound(pending);
				return;
			}
			if (ch != null && !ch.isClosed()) {
				ch.close(0L, "open cancelled");
			}
		});
	}

	private void driveOutboundNegotiation(Id remotePeerId, PendingOutbound first) {
		PendingOutbound current = first;
		while (current != null) {
			if (startSingleOutbound(current)) {
				return;
			}
			PeerNegotiationState state = negotiationsByPeer.get(remotePeerId);
			if (state == null) {
				return;
			}
			boolean wasHead = state.outboundQueue.peekFirst() == current;
			state.outboundQueue.remove(current);
			if (wasHead) {
				state.outboundActive = false;
			}
			current = null;
			PromotedInbound nextInbound = null;
			if (!closed && !state.outboundActive && !state.inboundActive) {
				nextInbound = promoteNextInbound(state);
				if (nextInbound == null) {
					if (!state.outboundQueue.isEmpty()) {
						state.outboundActive = true;
						current = state.outboundQueue.peekFirst();
					} else {
						negotiationsByPeer.remove(remotePeerId);
					}
				}
			} else if (!state.outboundActive && !state.inboundActive
					&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
				negotiationsByPeer.remove(remotePeerId);
			}
			if (nextInbound != null) {
				driveInboundNegotiation(nextInbound);
				return;
			}
		}
	}

	String newSessionId() {
		String localId = getLocalPeerId().toBase58String();
		long ts = LAST_SESSION_ID_MILLIS.updateAndGet(prev -> Math.max(System.currentTimeMillis(), prev + 1L));
		return localId.substring(0, 3) + localId.substring(localId.length() - 3) + '-' + ts;
	}

	private boolean startSingleOutbound(PendingOutbound pending) {
		if (closed || pending.cancelled) {
			if (!pending.claimed) {
				pending.claimed = true;
				pending.result.tryFail(pending.cancelled
						? new CancellationException("openChannel cancelled")
						: new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
			}
			return false;
		}

		String sessionId = newSessionId();
		DataChannel channel = null;
		try {
			// Use a non-zero 63-bit unsigned value so CBOR always encodes Major Type 0 (u64-compatible).
			long tieBreaker = RANDOM.nextLong() & Long.MAX_VALUE;
			if (tieBreaker == 0L) {
				tieBreaker = 1L;
			}

			DataChannel created = new DataChannel(
					context.vertx(), deviceIdentity, pending.remotePeerId, sessionId,
					true, tieBreaker, pending.config, pending.appData,
					signaling, iceServerProvider, pending.listener,
					ch -> runOnContext(() -> channelsBySession.remove(sessionId, ch)));
			channel = created;

			if (closed) {
				created.disposeUnusedSilently();
				if (!pending.claimed) {
					pending.claimed = true;
					pending.result.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
				}
				return false;
			}
			pending.channel = created;
			pending.remoteResponded = false;
			channelsBySession.put(sessionId, created);

			created.readyFuture().onComplete(ar -> runOnContext(() -> {
				if (pending.claimed || pending.channel != created) {
					// Glare handler has already claimed result (collapsible) or requeued pending (non-collapsible).
					return;
				}
				pending.claimed = true;
				if (ar.failed()) {
					pending.result.tryFail(ar.cause());
					created.signalingCloseFuture()
							.onComplete(ignored -> runOnContext(() -> finishPendingOutbound(pending)));
				} else {
					try {
						pending.result.tryComplete(ar.result());
					} finally {
						finishPendingOutbound(pending);
					}
				}
			}));

			created.startOfferer();
			return true;
		} catch (ChannelException | RuntimeException | Error t) {
			if (channel != null) {
				channelsBySession.remove(sessionId, channel);
				channel.disposeUnusedSilently();
			}
			if (!pending.claimed) {
				pending.claimed = true;
				pending.result.tryFail(t);
			}
			if (t instanceof Error) {
				PeerNegotiationState state = negotiationsByPeer.get(pending.remotePeerId);
				if (state != null) {
					boolean wasHead = state.outboundQueue.peekFirst() == pending;
					state.outboundQueue.remove(pending);
					if (wasHead) {
						state.outboundActive = false;
					}
					if (!state.outboundActive && !state.inboundActive
							&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
						negotiationsByPeer.remove(pending.remotePeerId);
					}
				}
				throw (Error) t;
			}
			return false;
		}
	}

	/**
	 * Returns a snapshot of currently tracked active or negotiating channels.
	 *
	 * @return immutable list of active channels
	 */
	public List<DataChannel> getActiveChannels() {
		return List.copyOf(channelsBySession.values());
	}

	private void onSignalReceived(Id fromPeerId, SignalMessage msg) {
		if (closed) {
			return;
		}
		runOnContext(() -> {
			if (closed) {
				return;
			}
			String sessionId = msg.getSessionId();
			if (msg.getType() == SignalType.OFFER) {
				handleIncomingOffer(fromPeerId, sessionId, msg);
				return;
			}

			DataChannel existing = channelsBySession.get(sessionId);
			if (existing == null) {
				if (bufferForAdmittingSession(fromPeerId, sessionId, msg)) {
					return;
				}
				if (updateQueuedInboundOffer(fromPeerId, sessionId, msg)) {
					return;
				}
				log.debug("Dropping {} from {} for unknown session", msg.getType(), fromPeerId);
				return;
			}
			if (!existing.getRemotePeerId().equals(fromPeerId)) {
				log.warn("Ignoring {} from unexpected peer {} (expected {})",
						msg.getType(), fromPeerId, existing.getRemotePeerId());
				return;
			}
			if ((msg.getType() == SignalType.ANSWER || msg.getType() == SignalType.CLOSE)
					&& existing.isOfferer()) {
				PeerNegotiationState peerState = negotiationsByPeer.get(fromPeerId);
				if (peerState != null && peerState.outboundActive) {
					PendingOutbound head = peerState.outboundQueue.peekFirst();
					if (head != null && head.channel == existing) {
						head.remoteResponded = true;
					}
				}
			}
			existing.handleSignal(msg);
		});
	}

	private void handleIncomingOffer(Id fromPeerId, String sessionId, SignalMessage offer) {
		DataChannel existing = channelsBySession.get(sessionId);
		if (existing != null) {
			// Retransmitted or snapshot-updated OFFER for an already accepted session: forward candidates.
			if (existing.getRemotePeerId().equals(fromPeerId)) {
				forwardOfferCandidates(existing, offer);
			}
			return;
		}

		if (isStaleOffer(offer)) {
			log.debug("Ignoring stale incoming OFFER from {} (createdAt={})", fromPeerId, offer.getCreatedAt());
			return;
		}
		if (isTerminalInboundSession(fromPeerId, sessionId)) {
			log.debug("Ignoring refreshed OFFER from {} for terminated session {}", fromPeerId, sessionId);
			return;
		}

		AdmittingOffer existingAdmitting = admittingOffers.get(sessionId);
		if (existingAdmitting != null) {
			if (bufferIntoAdmitting(existingAdmitting, fromPeerId, offer)) {
				return;
			}
			admittingOffers.remove(sessionId, existingAdmitting);
		}

		PeerNegotiationState existingState = negotiationsByPeer.get(fromPeerId);
		if (existingState != null) {
			for (QueuedInboundOffer queued : existingState.inboundQueue) {
				if (queued.sessionId.equals(sessionId)) {
					queued.mergeCandidates(offer);
					return;
				}
			}
		}

		PeerNegotiationState state = existingState != null
				? existingState
				: negotiationsByPeer.computeIfAbsent(fromPeerId, k -> new PeerNegotiationState());
		GlareResolution glare = resolveGlareOrReserveInbound(state, fromPeerId, sessionId, offer);
		if (glare.localWon) {
			log.debug("Glare with {}: local offer wins; ignoring remote offer", fromPeerId);
			return;
		}
		if (glare.deferred) {
			log.debug("Deferring incoming OFFER from {} behind active negotiation", fromPeerId);
			return;
		}

		AdmittingOffer mine = new AdmittingOffer(fromPeerId);
		admittingOffers.put(sessionId, mine);

		if (glare.yieldedOutbound != null) {
			try {
				PendingOutbound outbound = glare.yieldedOutbound;
				DataChannel localOfferChannel = outbound.channel;
				log.debug("Glare with {}: remote offer wins; switching to answerer", fromPeerId);
				if (localOfferChannel != null) {
					localOfferChannel.yieldSilentlyForGlare(false);
				}
				DataChannel answerer;
				try {
					answerer = acceptOfferWithListener(fromPeerId, sessionId, offer,
							outbound.config, null, outbound.listener);
				} catch (ChannelException | RuntimeException e) {
					rememberTerminalInboundSession(fromPeerId, sessionId);
					try {
						outbound.result.tryFail(e);
					} finally {
						finishPendingOutbound(outbound);
					}
					return;
				}
				if (answerer == null) {
					try {
						outbound.result.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
					} finally {
						finishPendingOutbound(outbound);
					}
					return;
				}
				outbound.channel = answerer;
				answerer.readyFuture().onComplete(ar -> runOnContext(() -> {
					if (ar.failed()) {
						outbound.result.tryFail(ar.cause());
						answerer.signalingCloseFuture()
								.onComplete(ignored -> runOnContext(() -> finishPendingOutbound(outbound)));
					} else {
						try {
							outbound.result.tryComplete(ar.result());
						} finally {
							finishPendingOutbound(outbound);
						}
					}
				}));
			} finally {
				finishAdmittingOffer(fromPeerId, sessionId, mine);
			}
			return;
		}

		if (glare.requeuedOutboundChannel != null) {
			DataChannel yielded = glare.requeuedOutboundChannel;
			log.debug("Non-collapsible glare with {}: remote offer goes first; deferring local outbound retry",
					fromPeerId);
			channelsBySession.remove(yielded.getSessionId(), yielded);
			yielded.yieldSilentlyForGlare(true);
		}

		boolean staysActive = false;
		try {
			staysActive = startInboundAdmission(fromPeerId, sessionId, offer, mine);
		} catch (RuntimeException e) {
			log.warn("Unexpected error admitting incoming offer from {}", fromPeerId, e);
			finishAdmittingOffer(fromPeerId, sessionId, mine);
		}
		if (!staysActive) {
			finishInboundNegotiation(fromPeerId);
		}
	}

	private boolean bufferForAdmittingSession(Id fromPeerId, String sessionId, SignalMessage msg) {
		AdmittingOffer admitting = admittingOffers.get(sessionId);
		if (admitting == null) {
			return false;
		}
		return bufferIntoAdmitting(admitting, fromPeerId, msg);
	}

	private boolean bufferIntoAdmitting(AdmittingOffer admitting, Id fromPeerId, SignalMessage msg) {
		if (!admitting.peerId.equals(fromPeerId)) {
			return true;
		}
		if (admitting.done) {
			return false;
		}
		if (msg.getType() == SignalType.CLOSE) {
			admitting.closed = true;
			if (admitting.incomingOffer != null && admitting.incomingOffer.isPending()) {
				cancelIncomingOffer(admitting.incomingOffer, false, 0);
				return true;
			}
		}
		admitting.deferred.add(msg);
		return true;
	}

	private void finishAdmittingOffer(Id fromPeerId, String sessionId, AdmittingOffer admitting) {
		if (admitting.done) {
			return;
		}
		admitting.done = true;
		admittingOffers.remove(sessionId, admitting);
		if (admitting.deferred.isEmpty()) {
			return;
		}
		DataChannel admitted = channelsBySession.get(sessionId);
		if (admitted != null && admitted.getRemotePeerId().equals(fromPeerId)) {
			for (SignalMessage sig : admitting.deferred) {
				if (sig.getType() == SignalType.OFFER) {
					forwardOfferCandidates(admitted, sig);
				} else {
					admitted.handleSignal(sig);
				}
			}
		}
	}

	private static void forwardOfferCandidates(DataChannel channel, SignalMessage offer) {
		channel.handleSignal(SignalMessage.builder(SignalType.CANDIDATES, offer.getSessionId())
				.candidates(offer.getCandidates())
				.endOfCandidates(offer.isEndOfCandidates())
				.build());
	}

	private boolean isStaleOffer(SignalMessage offer) {
		long createdAt = offer.getCreatedAt();
		long maxAgeSeconds = config.getMaxOfferAge().toSeconds();
		if (createdAt <= 0L || maxAgeSeconds <= 0L) {
			return false;
		}
		long nowSeconds = System.currentTimeMillis() / 1000L;
		return (nowSeconds - createdAt) > maxAgeSeconds;
	}

	private @Nullable DataChannel acceptOfferWithListener(Id fromPeerId, String sessionId,
			SignalMessage offer, DataChannelConfig channelConfig, byte @Nullable [] answerAppData,
			DataChannelListener listener) throws ChannelException {
		DataChannel answerer = new DataChannel(
				context.vertx(), deviceIdentity, fromPeerId, offer.getSessionId(),
				false, 0L, channelConfig, answerAppData,
				signaling, iceServerProvider, listener,
				ch -> runOnContext(() -> {
					channelsBySession.remove(sessionId, ch);
					if (!closed) {
						rememberTerminalInboundSession(fromPeerId, sessionId);
					}
				}));
		DataChannel existing = channelsBySession.putIfAbsent(sessionId, answerer);
		if (existing != null) {
			answerer.disposeUnusedSilently();
			if (existing.getRemotePeerId().equals(fromPeerId)) {
				forwardOfferCandidates(existing, offer);
			}
			return null;
		}
		if (closed) {
			channelsBySession.remove(sessionId, answerer);
			answerer.disposeUnusedSilently();
			return null;
		}
		answerer.startAnswerer(offer);
		return answerer;
	}

	private void sendRejectionClose(Id fromPeerId, String sessionId, int reasonCode) {
		try {
			signaling.send(fromPeerId, SignalMessage.builder(SignalType.CLOSE, sessionId)
					.reasonCode(reasonCode)
					.build())
					.exceptionally(err -> null);
		} catch (RuntimeException e) {
			log.debug("Failed to send rejection CLOSE to {}: {}", fromPeerId, e.getMessage());
		}
	}

	/**
	 * Starts admission for a reserved inbound offer.
	 *
	 * @return {@code true} if the inbound peer slot remains active (either awaiting an asynchronous
	 *         {@link IncomingOffer} decision or handed off to a connecting answerer {@link DataChannel});
	 *         {@code false} if admission already completed synchronously without an active channel
	 */
	private boolean startInboundAdmission(Id fromPeerId, String sessionId,
			SignalMessage offer, AdmittingOffer admitting) {
		if (closed || isStaleOffer(offer)) {
			finishAdmittingOffer(fromPeerId, sessionId, admitting);
			return false;
		}
		if (channelsBySession.containsKey(sessionId)) {
			finishAdmittingOffer(fromPeerId, sessionId, admitting);
			return false;
		}
		if (incomingOfferHandler == null) {
			log.debug("Rejecting incoming OFFER from {}: no incoming channel handler configured", fromPeerId);
			rememberTerminalInboundSession(fromPeerId, sessionId);
			finishAdmittingOffer(fromPeerId, sessionId, admitting);
			sendRejectionClose(fromPeerId, offer.getSessionId(), 1);
			return false;
		}

		IncomingOffer incomingOffer = new IncomingOffer(this, fromPeerId, sessionId, offer, admitting);
		admitting.incomingOffer = incomingOffer;

		long timeoutMs = config.getOfferAdmissionTimeout().toMillis();
		if (timeoutMs > 0L) {
			incomingOffer.admissionTimerId = context.setTimer(timeoutMs, id -> runOnContext(() -> {
				incomingOffer.admissionTimerId = -1L;
				if (incomingOffer.isPending()) {
					log.debug("Incoming OFFER from {} timed out awaiting admission after {} ms",
							fromPeerId, timeoutMs);
					cancelIncomingOffer(incomingOffer, true, 1);
				}
			}));
		}

		incomingOffer.inCallback = true;
		try {
			incomingOfferHandler.accept(incomingOffer);
		} catch (RuntimeException e) {
			log.warn("Incoming channel handler threw for peer {}", fromPeerId, e);
			if (incomingOffer.isPending()) {
				rejectIncomingOffer(incomingOffer, 1);
			}
		} finally {
			incomingOffer.inCallback = false;
		}

		if (incomingOffer.isPending()) {
			return true;
		}
		return incomingOffer.handedOff;
	}

	void acceptIncomingOffer(IncomingOffer incomingOffer, DataChannelConfig channelConfig,
			DataChannelListener listener, byte @Nullable [] answerAppData, Promise<DataChannel> promise) {
		if (incomingOffer.state != IncomingOffer.State.PENDING) {
			promise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
					"Incoming offer is no longer pending (state=" + incomingOffer.state + ")"));
			return;
		}
		if (closed) {
			cancelIncomingOffer(incomingOffer, false, 0);
			promise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
			return;
		}

		incomingOffer.state = IncomingOffer.State.ACCEPTED;
		cancelAdmissionTimer(incomingOffer);

		DataChannel answerer;
		try {
			answerer = acceptOfferWithListener(incomingOffer.remotePeerId, incomingOffer.sessionId,
					incomingOffer.offer, channelConfig, answerAppData, listener);
		} catch (ChannelException | RuntimeException e) {
			log.warn("Failed to start answerer channel for peer {}", incomingOffer.remotePeerId, e);
			rememberTerminalInboundSession(incomingOffer.remotePeerId, incomingOffer.sessionId);
			finishAdmittingOffer(incomingOffer.remotePeerId, incomingOffer.sessionId, incomingOffer.admitting);
			promise.tryFail(e);
			if (!incomingOffer.inCallback) {
				finishInboundNegotiation(incomingOffer.remotePeerId);
			}
			return;
		}

		finishAdmittingOffer(incomingOffer.remotePeerId, incomingOffer.sessionId, incomingOffer.admitting);

		if (answerer == null) {
			promise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
					"Incoming offer could not be accepted"));
			if (!incomingOffer.inCallback) {
				finishInboundNegotiation(incomingOffer.remotePeerId);
			}
			return;
		}

		incomingOffer.handedOff = true;
		answerer.readyFuture().onComplete(ar -> runOnContext(() -> {
			if (ar.failed()) {
				promise.tryFail(ar.cause());
				answerer.signalingCloseFuture()
						.onComplete(ignored -> runOnContext(() -> finishInboundNegotiation(incomingOffer.remotePeerId)));
			} else {
				try {
					promise.tryComplete(ar.result());
				} finally {
					finishInboundNegotiation(incomingOffer.remotePeerId);
				}
			}
		}));
	}

	void rejectIncomingOffer(IncomingOffer incomingOffer, int reasonCode) {
		if (incomingOffer.state != IncomingOffer.State.PENDING) {
			return;
		}
		incomingOffer.state = IncomingOffer.State.REJECTED;
		cancelAdmissionTimer(incomingOffer);
		rememberTerminalInboundSession(incomingOffer.remotePeerId, incomingOffer.sessionId);
		finishAdmittingOffer(incomingOffer.remotePeerId, incomingOffer.sessionId, incomingOffer.admitting);
		sendRejectionClose(incomingOffer.remotePeerId, incomingOffer.offer.getSessionId(), reasonCode);
		if (!incomingOffer.inCallback && !closed) {
			finishInboundNegotiation(incomingOffer.remotePeerId);
		}
	}

	private void cancelIncomingOffer(IncomingOffer incomingOffer, boolean sendClose, int reasonCode) {
		if (incomingOffer.state != IncomingOffer.State.PENDING) {
			return;
		}
		incomingOffer.state = IncomingOffer.State.CANCELLED;
		cancelAdmissionTimer(incomingOffer);
		incomingOffer.admitting.closed = true;
		if (!closed) {
			rememberTerminalInboundSession(incomingOffer.remotePeerId, incomingOffer.sessionId);
		}
		finishAdmittingOffer(incomingOffer.remotePeerId, incomingOffer.sessionId, incomingOffer.admitting);
		if (sendClose) {
			sendRejectionClose(incomingOffer.remotePeerId, incomingOffer.offer.getSessionId(), reasonCode);
		}
		List<Runnable> handlers = new ArrayList<>(incomingOffer.cancelHandlers);
		incomingOffer.cancelHandlers.clear();
		for (Runnable handler : handlers) {
			invokeCancelHandlerSafely(incomingOffer.remotePeerId, handler);
		}
		if (!incomingOffer.inCallback && !closed) {
			finishInboundNegotiation(incomingOffer.remotePeerId);
		}
	}

	void registerOfferCancelHandler(IncomingOffer incomingOffer, Runnable handler) {
		runOnContext(() -> {
			if (incomingOffer.state == IncomingOffer.State.CANCELLED) {
				context.defer(() -> invokeCancelHandlerSafely(incomingOffer.remotePeerId, handler));
			} else if (incomingOffer.state == IncomingOffer.State.PENDING) {
				incomingOffer.cancelHandlers.add(handler);
			}
		});
	}

	private void cancelAdmissionTimer(IncomingOffer incomingOffer) {
		if (incomingOffer.admissionTimerId >= 0L) {
			context.cancelTimer(incomingOffer.admissionTimerId);
			incomingOffer.admissionTimerId = -1L;
		}
	}

	private static void invokeCancelHandlerSafely(Id peerId, Runnable handler) {
		try {
			handler.run();
		} catch (RuntimeException e) {
			log.warn("IncomingOffer cancel handler threw for peer {}", peerId, e);
		}
	}

	private @Nullable PromotedInbound promoteNextInbound(PeerNegotiationState state) {
		while (!state.inboundQueue.isEmpty()) {
			QueuedInboundOffer queued = state.inboundQueue.peekFirst();
			if (queued == null) {
				return null;
			}
			AdmittingOffer admitting = new AdmittingOffer(queued.fromPeerId);
			AdmittingOffer existing = admittingOffers.putIfAbsent(queued.sessionId, admitting);
			if (existing == null) {
				state.inboundQueue.pollFirst();
				state.inboundActive = true;
				return new PromotedInbound(queued, admitting);
			}
			// Another frame on this context is already admitting this session: transfer any accumulated
			// candidates and endOfCandidates from the queued entry into that admission so none are lost.
			if (bufferIntoAdmitting(existing, queued.fromPeerId, queued.offer)) {
				state.inboundQueue.pollFirst();
			} else {
				// The colliding AdmittingOffer already finished; remove stale mapping and retry promotion.
				admittingOffers.remove(queued.sessionId, existing);
			}
		}
		return null;
	}

	private void driveInboundNegotiation(PromotedInbound first) {
		PromotedInbound current = first;
		while (current != null) {
			boolean staysActive = false;
			try {
				staysActive = startInboundAdmission(
						current.queued.fromPeerId, current.queued.sessionId, current.queued.offer, current.admitting);
			} catch (RuntimeException e) {
				log.warn("Unexpected error admitting queued offer from {}", current.queued.fromPeerId, e);
				finishAdmittingOffer(current.queued.fromPeerId, current.queued.sessionId, current.admitting);
			}
			if (staysActive) {
				return;
			}
			Id peerId = current.queued.fromPeerId;
			PeerNegotiationState state = negotiationsByPeer.get(peerId);
			if (state == null) {
				return;
			}
			state.inboundActive = false;
			current = null;
			PendingOutbound nextOutbound = null;
			if (!closed && !state.outboundActive) {
				current = promoteNextInbound(state);
				if (current == null) {
					if (!state.outboundQueue.isEmpty()) {
						state.outboundActive = true;
						nextOutbound = state.outboundQueue.peekFirst();
					} else {
						negotiationsByPeer.remove(peerId);
					}
				}
			} else if (!state.outboundActive && !state.inboundActive
					&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
				negotiationsByPeer.remove(peerId);
			}
			if (nextOutbound != null) {
				driveOutboundNegotiation(peerId, nextOutbound);
				return;
			}
		}
	}

	private void finishPendingOutbound(PendingOutbound pending) {
		PeerNegotiationState state = negotiationsByPeer.get(pending.remotePeerId);
		if (state == null) {
			return;
		}
		boolean wasHead = state.outboundQueue.peekFirst() == pending;
		state.outboundQueue.remove(pending);
		if (wasHead) {
			state.outboundActive = false;
		}
		PromotedInbound nextInbound = null;
		PendingOutbound nextOutbound = null;
		if (!closed && !state.outboundActive && !state.inboundActive) {
			nextInbound = promoteNextInbound(state);
			if (nextInbound == null) {
				if (!state.outboundQueue.isEmpty()) {
					state.outboundActive = true;
					nextOutbound = state.outboundQueue.peekFirst();
				} else {
					negotiationsByPeer.remove(pending.remotePeerId);
				}
			}
		} else if (!state.outboundActive && !state.inboundActive
				&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
			negotiationsByPeer.remove(pending.remotePeerId);
		}
		if (nextInbound != null) {
			driveInboundNegotiation(nextInbound);
		} else if (nextOutbound != null) {
			driveOutboundNegotiation(pending.remotePeerId, nextOutbound);
		}
	}

	private void finishInboundNegotiation(Id remotePeerId) {
		PeerNegotiationState state = negotiationsByPeer.get(remotePeerId);
		if (state == null) {
			return;
		}
		state.inboundActive = false;
		PromotedInbound nextInbound = null;
		PendingOutbound nextOutbound = null;
		if (!closed && !state.outboundActive) {
			nextInbound = promoteNextInbound(state);
			if (nextInbound == null) {
				if (!state.outboundQueue.isEmpty()) {
					state.outboundActive = true;
					nextOutbound = state.outboundQueue.peekFirst();
				} else {
					negotiationsByPeer.remove(remotePeerId);
				}
			}
		} else if (!state.outboundActive && !state.inboundActive
				&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
			negotiationsByPeer.remove(remotePeerId);
		}
		if (nextInbound != null) {
			driveInboundNegotiation(nextInbound);
		} else if (nextOutbound != null) {
			driveOutboundNegotiation(remotePeerId, nextOutbound);
		}
	}

	private boolean updateQueuedInboundOffer(Id fromPeerId, String sessionId, SignalMessage msg) {
		PeerNegotiationState state = negotiationsByPeer.get(fromPeerId);
		if (state == null || state.inboundQueue.isEmpty()) {
			return false;
		}
		for (QueuedInboundOffer queued : state.inboundQueue) {
			if (queued.sessionId.equals(sessionId)) {
				if (msg.getType() == SignalType.CLOSE) {
					state.inboundQueue.remove(queued);
					rememberTerminalInboundSession(fromPeerId, sessionId);
					if (!state.inboundActive && !state.outboundActive
							&& state.inboundQueue.isEmpty() && state.outboundQueue.isEmpty()) {
						negotiationsByPeer.remove(fromPeerId);
					}
					return true;
				}
				if (msg.getType() == SignalType.OFFER || msg.getType() == SignalType.CANDIDATES) {
					queued.mergeCandidates(msg);
					return true;
				}
				return false;
			}
		}
		return false;
	}

	private GlareResolution resolveGlareOrReserveInbound(PeerNegotiationState state,
			Id remotePeerId, String sessionId, SignalMessage offer) {
		if (state.outboundActive) {
			PendingOutbound head = state.outboundQueue.peekFirst();
			if (head != null && head.channel != null && !head.claimed && !head.remoteResponded) {
				DataChannel localOfferChannel = head.channel;
				if (localWinsGlare(localOfferChannel.getTieBreaker(), getLocalPeerId(),
						offer.getTieBreaker(), remotePeerId)) {
					return GlareResolution.LOCAL_WINS;
				}
				String localAlpn = head.config.getAlpn();
				String remoteAlpn = offer.getAlpn() != null ? offer.getAlpn() : SignalMessage.DEFAULT_ALPN;
				boolean collapsible = localAlpn.equals(remoteAlpn)
						&& head.appData == null
						&& offer.getAppData() == null;
				if (collapsible) {
					head.claimed = true;
					// Keep head active until replacement answerer finishes negotiating so
					// queued opens and offers for the same peer remain serialized behind it.
					return GlareResolution.collapse(head);
				}
				// Non-collapsible glare (different ALPN or appData present): let the winning remote
				// offer proceed through incomingOfferHandler first, then retry head as a fresh offer.
				head.channel = null;
				head.remoteResponded = false;
				state.outboundActive = false;
				state.inboundActive = true;
				return GlareResolution.requeueOutbound(localOfferChannel);
			} else if (head != null) {
				// Outbound already received ANSWER/CLOSE, is negotiating a glare replacement, or hasn't
				// started yet: serialize this distinct offer behind it.
				enqueueOrUpdateInboundOffer(state, remotePeerId, sessionId, offer);
				return GlareResolution.DEFERRED;
			}
		}
		if (state.inboundActive) {
			enqueueOrUpdateInboundOffer(state, remotePeerId, sessionId, offer);
			return GlareResolution.DEFERRED;
		}
		state.inboundActive = true;
		return GlareResolution.NONE;
	}

	private static void enqueueOrUpdateInboundOffer(PeerNegotiationState state,
			Id fromPeerId, String sessionId, SignalMessage offer) {
		for (QueuedInboundOffer existing : state.inboundQueue) {
			if (existing.sessionId.equals(sessionId)) {
				existing.mergeCandidates(offer);
				return;
			}
		}
		state.inboundQueue.addLast(new QueuedInboundOffer(fromPeerId, sessionId, offer));
	}

	/**
	 * Deterministic glare tie-breaker: higher unsigned 64-bit tieBreaker wins; exact ties break by
	 * unsigned lexicographical comparison of peer ID bytes.
	 */
	static boolean localWinsGlare(long localTieBreaker, Id localId, long remoteTieBreaker, Id remoteId) {
		int cmp = Long.compareUnsigned(localTieBreaker, remoteTieBreaker);
		if (cmp != 0) {
			return cmp > 0;
		}
		return Arrays.compareUnsigned(localId.bytesUnsafe(), remoteId.bytesUnsafe()) > 0;
	}

	/**
	 * Closes all active channels managed by this manager.
	 *
	 * @return a future completing once all active channels have closed
	 */
	public CompletableFuture<Void> closeAll() {
		closed = true;
		Promise<Void> promise = context.promise();
		runOnContext(() -> {
			try {
				signalingSubscription.close();
			} catch (Exception e) {
				log.debug("Error closing signaling subscription: {}", e.getMessage());
			}
			List<AdmittingOffer> pendingAdmitting = new ArrayList<>(admittingOffers.values());
			admittingOffers.clear();
			for (AdmittingOffer admitting : pendingAdmitting) {
				if (admitting.incomingOffer != null && admitting.incomingOffer.isPending()) {
					cancelIncomingOffer(admitting.incomingOffer, false, 0);
				} else {
					admitting.done = true;
				}
			}
			List<PendingOutbound> queuedOutbounds = new ArrayList<>();
			for (PeerNegotiationState state : negotiationsByPeer.values()) {
				for (PendingOutbound pending : state.outboundQueue) {
					if (pending.channel == null && !pending.claimed) {
						pending.claimed = true;
						queuedOutbounds.add(pending);
					}
				}
			}
			negotiationsByPeer.clear();
			terminalInboundSessions.clear();
			for (PendingOutbound pending : queuedOutbounds) {
				pending.result.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
			}
			List<Future<Void>> futures = new ArrayList<>();
			for (DataChannel ch : new ArrayList<>(channelsBySession.values())) {
				futures.add(ch.closeInternal(0L, "manager closed"));
			}
			if (ownedIceServerProvider && iceServerProvider instanceof AutoCloseable provider) {
				try {
					provider.close();
				} catch (Exception e) {
					log.debug("Error closing owned ICE server provider: {}", e.getMessage());
				}
			}
			Future.join(futures).onComplete(ar -> {
				if (ar.succeeded()) {
					promise.tryComplete();
				} else {
					promise.tryFail(ar.cause());
				}
			});
		});
		return ContextualFuture.ofCaller(promise);
	}

	@Override
	public void close() {
		closeAll();
	}

	private static final class PeerNegotiationState {
		boolean inboundActive;
		boolean outboundActive;
		final Deque<QueuedInboundOffer> inboundQueue = new ArrayDeque<>();
		final Deque<PendingOutbound> outboundQueue = new ArrayDeque<>();
	}

	private static final class QueuedInboundOffer {
		final Id fromPeerId;
		final String sessionId;
		SignalMessage offer;

		QueuedInboundOffer(Id fromPeerId, String sessionId, SignalMessage offer) {
			this.fromPeerId = fromPeerId;
			this.sessionId = sessionId;
			this.offer = offer;
		}

		void mergeCandidates(SignalMessage update) {
			List<SignalCandidate> merged = new ArrayList<>(offer.getCandidates());
			for (SignalCandidate c : update.getCandidates()) {
				if (!merged.contains(c)) {
					merged.add(c);
				}
			}
			this.offer = offer.toBuilder()
					.clearCandidates()
					.candidates(merged)
					.endOfCandidates(offer.isEndOfCandidates() || update.isEndOfCandidates())
					.build();
		}
	}

	void runOnContext(Runnable action) {
		context.run(action);
	}

	<T> Promise<T> newPromise() {
		return context.promise();
	}

	private void rememberTerminalInboundSession(Id peerId, String sessionId) {
		long now = MonotonicClock.elapsedMillis();
		pruneExpiredTerminalSessions(now);
		TerminalSessionKey key = new TerminalSessionKey(peerId, sessionId);
		terminalInboundSessions.remove(key);
		terminalInboundSessions.put(key, now + terminalSessionRetentionMillis);
		if (terminalInboundSessions.size() > MAX_TERMINAL_INBOUND_SESSIONS) {
			Iterator<Map.Entry<TerminalSessionKey, Long>> it = terminalInboundSessions.entrySet().iterator();
			if (it.hasNext()) {
				it.next();
				it.remove();
			}
		}
	}

	private boolean isTerminalInboundSession(Id peerId, String sessionId) {
		long now = MonotonicClock.elapsedMillis();
		pruneExpiredTerminalSessions(now);
		Long expiresAt = terminalInboundSessions.get(new TerminalSessionKey(peerId, sessionId));
		return expiresAt != null && expiresAt > now;
	}

	private void pruneExpiredTerminalSessions(long nowMillis) {
		Iterator<Map.Entry<TerminalSessionKey, Long>> it = terminalInboundSessions.entrySet().iterator();
		while (it.hasNext()) {
			Map.Entry<TerminalSessionKey, Long> entry = it.next();
			if (entry.getValue() <= nowMillis) {
				it.remove();
			} else {
				break;
			}
		}
	}

	@SuppressWarnings("ClassCanBeRecord")
	private static final class TerminalSessionKey {
		final Id peerId;
		final String sessionId;

		TerminalSessionKey(Id peerId, String sessionId) {
			this.peerId = peerId;
			this.sessionId = sessionId;
		}

		@Override
		public boolean equals(Object o) {
			if (this == o) {
				return true;
			}
			if (!(o instanceof TerminalSessionKey other)) {
				return false;
			}
			return peerId.equals(other.peerId) && sessionId.equals(other.sessionId);
		}

		@Override
		public int hashCode() {
			return Objects.hash(peerId, sessionId);
		}
	}

	private static final class PendingOutbound {
		final Id remotePeerId;
		final DataChannelConfig config;
		final byte @Nullable [] appData;
		final DataChannelListener listener;
		final Promise<DataChannel> result;
		@Nullable DataChannel channel;
		boolean remoteResponded;
		boolean claimed;
		boolean cancelled;

		PendingOutbound(Id remotePeerId, DataChannelConfig config, byte @Nullable [] appData,
				DataChannelListener listener, Promise<DataChannel> result) {
			this.remotePeerId = remotePeerId;
			this.config = config;
			this.appData = appData;
			this.listener = listener;
			this.result = result;
		}
	}

	static final class AdmittingOffer {
		final Id peerId;
		final List<SignalMessage> deferred = new ArrayList<>();
		@Nullable IncomingOffer incomingOffer;
		boolean closed;
		boolean done;

		AdmittingOffer(Id peerId) {
			this.peerId = peerId;
		}
	}

	@SuppressWarnings("ClassCanBeRecord")
	private static final class PromotedInbound {
		final QueuedInboundOffer queued;
		final AdmittingOffer admitting;

		PromotedInbound(QueuedInboundOffer queued, AdmittingOffer admitting) {
			this.queued = queued;
			this.admitting = admitting;
		}
	}

	@SuppressWarnings("ClassCanBeRecord")
	private static final class GlareResolution {
		static final GlareResolution NONE = new GlareResolution(false, false, null, null);
		static final GlareResolution LOCAL_WINS = new GlareResolution(true, false, null, null);
		static final GlareResolution DEFERRED = new GlareResolution(false, true, null, null);

		final boolean localWon;
		final boolean deferred;
		final @Nullable PendingOutbound yieldedOutbound;
		final @Nullable DataChannel requeuedOutboundChannel;

		GlareResolution(boolean localWon, boolean deferred,
				@Nullable PendingOutbound yieldedOutbound, @Nullable DataChannel requeuedOutboundChannel) {
			this.localWon = localWon;
			this.deferred = deferred;
			this.yieldedOutbound = yieldedOutbound;
			this.requeuedOutboundChannel = requeuedOutboundChannel;
		}

		static GlareResolution collapse(PendingOutbound outbound) {
			return new GlareResolution(false, false, outbound, null);
		}

		static GlareResolution requeueOutbound(DataChannel channel) {
			return new GlareResolution(false, false, null, channel);
		}
	}

	/** Builder for {@link DataChannelManager}. */
	public static final class Builder {
		private final Vertx vertx;
		private final SignalingChannel signaling;
		private @Nullable Id userId;
		private @Nullable CryptoIdentity deviceIdentity;
		private @Nullable IceServerProvider iceServerProvider;
		private @Nullable Id iceServicePeerId;
		private @Nullable String iceServiceUrl;
		private DataChannelConfig config = DataChannelConfig.defaults();
		private @Nullable Consumer<IncomingOffer> incomingOfferHandler;

		private Builder(Vertx vertx, SignalingChannel signaling) {
			this.vertx = Objects.requireNonNull(vertx, "vertx");
			this.signaling = Objects.requireNonNull(signaling, "signaling");
		}

		/**
		 * Sets the Boson user ID owning this device.
		 *
		 * @param userId Boson user ID
		 * @return this builder
		 */
		public Builder userId(Id userId) {
			this.userId = Objects.requireNonNull(userId, "userId");
			return this;
		}

		/**
		 * Supplies the local device Ed25519 private key used as the local peer identity, to embed a
		 * Boson identity binding inside each channel's ephemeral TLS certificate, and to sign
		 * self-issued TURN access tokens when {@link #iceServer(Id, String)} is configured.
		 *
		 * @param deviceKey local device Ed25519 private key
		 * @return this builder
		 */
		public Builder deviceKey(Signature.PrivateKey deviceKey) {
			Objects.requireNonNull(deviceKey, "deviceKey");
			this.deviceIdentity = new CryptoIdentity(Signature.KeyPair.fromPrivateKey(deviceKey));
			return this;
		}

		/**
		 * Supplies the local device identity used as the local peer identity, to embed a Boson
		 * identity binding inside each channel's ephemeral TLS certificate, and to sign self-issued
		 * TURN access tokens when {@link #iceServer(Id, String)} is configured.
		 *
		 * @param deviceIdentity local device identity
		 * @return this builder
		 */
		public Builder deviceIdentity(CryptoIdentity deviceIdentity) {
			this.deviceIdentity = Objects.requireNonNull(deviceIdentity, "deviceIdentity");
			return this;
		}

		/**
		 * Sets the STUN/TURN server provider (defaults to {@link IceServerProvider#none()} unless
		 * {@link #iceServer(Id, String)} is configured).
		 *
		 * @param provider ICE server provider
		 * @return this builder
		 */
		public Builder iceServerProvider(IceServerProvider provider) {
			this.iceServerProvider = Objects.requireNonNull(provider, "provider");
			return this;
		}

		/**
		 * Configures a manager-owned {@link BosonIceServerProvider} targeting the specified Boson
		 * TURN service endpoint. Ignored if an explicit {@link #iceServerProvider(IceServerProvider)}
		 * is also supplied. The created provider is closed automatically when the manager closes.
		 *
		 * @param iceServerPeerId TURN service peer ID (used for token audience and TLS pinning)
		 * @param iceServerUrl    TURN service base HTTP/HTTPS URL
		 * @return this builder
		 */
		public Builder iceServer(Id iceServerPeerId, String iceServerUrl) {
			this.iceServicePeerId = Objects.requireNonNull(iceServerPeerId, "iceServerPeerId");
			this.iceServiceUrl = Objects.requireNonNull(iceServerUrl, "iceServerUrl");
			return this;
		}

		/**
		 * Sets channel configuration (defaults to {@link DataChannelConfig#defaults()}).
		 *
		 * @param config channel configuration
		 * @return this builder
		 */
		public Builder config(DataChannelConfig config) {
			this.config = Objects.requireNonNull(config, "config");
			return this;
		}

		/**
		 * Registers the handler invoked for incoming channel offers. The handler may accept or
		 * reject the {@link IncomingOffer} synchronously or asynchronously from any thread; no
		 * ICE, TURN, or QUIC activity begins until {@link IncomingOffer#accept(DataChannelListener)}
		 * (or one of its overloads) is called.
		 *
		 * @param handler incoming offer handler, or {@code null} to reject all offers
		 * @return this builder
		 */
		public Builder incomingOfferHandler(@Nullable Consumer<IncomingOffer> handler) {
			this.incomingOfferHandler = handler;
			return this;
		}

		/**
		 * Builds the {@link DataChannelManager} and registers its message listener on the
		 * {@link SignalingChannel}.
		 *
		 * @return a new manager instance
		 */
		public DataChannelManager build() {
			return new DataChannelManager(this);
		}
	}
}
