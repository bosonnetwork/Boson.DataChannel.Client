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

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

import io.vertx.core.Promise;
import org.jspecify.annotations.Nullable;

import io.bosonnetwork.Id;
import io.bosonnetwork.vertx.ContextualFuture;

/**
 * Represents a pending incoming {@link DataChannel} offer awaiting application admission.
 *
 * <p>No local UDP/TCP sockets, ICE candidate gathering, TURN relay allocations, or QUIC
 * handshakes are started on the answering peer until {@link #accept(DataChannelListener)} (or one
 * of its overloads) is invoked. Calling {@link #reject()} or {@link #reject(int)} declines the
 * offer cleanly over signaling without exposing local network addresses or spending TURN quota.
 *
 * <p>Decision methods ({@link #accept(DataChannelListener)}, {@link #reject()},
 * {@link #onCancelled(Runnable)}) are thread-safe and may be invoked synchronously inside the
 * incoming offer handler or asynchronously from any thread (such as a UI or CLI prompt thread).
 */
public final class IncomingOffer {
	enum State {
		PENDING,
		ACCEPTED,
		REJECTED,
		CANCELLED
	}

	private final DataChannelManager manager;
	final Id remotePeerId;
	final String sessionId;
	final SignalMessage offer;
	final DataChannelManager.AdmittingOffer admitting;

	// State transitions and handler list are owned exclusively by manager's VertxContext;
	// volatile state allows lock-free reads from external threads via isPending()/isCancelled().
	volatile State state = State.PENDING;
	boolean inCallback;
	boolean handedOff;
	long admissionTimerId = -1L;
	final List<Runnable> cancelHandlers = new ArrayList<>();

	IncomingOffer(DataChannelManager manager, Id remotePeerId, String sessionId,
			SignalMessage offer, DataChannelManager.AdmittingOffer admitting) {
		this.manager = manager;
		this.remotePeerId = remotePeerId;
		this.sessionId = sessionId;
		this.offer = offer;
		this.admitting = admitting;
	}

	/** @return remote peer's Boson {@link Id} */
	public Id getRemotePeerId() {
		return remotePeerId;
	}

	/** @return signaling session identifier */
	public String getSessionId() {
		return sessionId;
	}

	/** @return requested QUIC ALPN protocol identifier */
	public String getAlpn() {
		String alpn = offer.getAlpn();
		return alpn != null ? alpn : SignalMessage.DEFAULT_ALPN;
	}

	/**
	 * @return defensive copy of optional opaque application data from the {@link SignalType#OFFER},
	 *         or {@code null} if omitted
	 */
	public byte @Nullable [] getAppData() {
		return offer.getAppData();
	}

	/** @return the underlying {@link SignalMessage} carrying the offer */
	public SignalMessage getSignalMessage() {
		return offer;
	}

	/** @return the owning {@link DataChannelManager}'s default {@link DataChannelConfig} */
	public DataChannelConfig getDefaultConfig() {
		return manager.getConfig();
	}

	/** @return {@code true} if this offer has not yet been accepted, rejected, or cancelled */
	public boolean isPending() {
		return state == State.PENDING;
	}

	/**
	 * @return {@code true} if this offer was cancelled before a decision (due to remote
	 *         {@link SignalType#CLOSE}, admission timeout, or manager shutdown)
	 */
	public boolean isCancelled() {
		return state == State.CANCELLED;
	}

	/**
	 * Registers a callback invoked if this offer is cancelled before being accepted or rejected
	 * (for example, when the remote peer cancels/times out, the local admission timeout expires,
	 * or {@link DataChannelManager#closeAll()} is called).
	 *
	 * <p>If this offer is already cancelled, {@code handler} is scheduled promptly on the
	 * manager's event-loop context. If the offer was already accepted or rejected, this method is
	 * a no-op.
	 *
	 * @param handler cancellation callback (must not block)
	 */
	public void onCancelled(Runnable handler) {
		Objects.requireNonNull(handler, "handler");
		manager.registerOfferCancelHandler(this, handler);
	}

	/**
	 * Accepts this incoming offer using the manager's default {@link DataChannelConfig} and no
	 * answer application data.
	 *
	 * @param listener lifecycle, stream, and datagram listener for the accepted channel
	 * @return a future completing with the connected {@link DataChannel}, or failing if this offer
	 *         is no longer pending or if channel establishment fails
	 */
	public CompletableFuture<DataChannel> accept(DataChannelListener listener) {
		return accept(manager.getConfig(), listener, null);
	}

	/**
	 * Accepts this incoming offer using the manager's default {@link DataChannelConfig} and
	 * optional opaque application data returned in the {@link SignalType#ANSWER}.
	 *
	 * @param listener      lifecycle, stream, and datagram listener for the accepted channel
	 * @param answerAppData optional application data bytes (at most {@value SignalMessage#MAX_APP_DATA_BYTES} bytes),
	 *                      or {@code null}
	 * @return a future completing with the connected {@link DataChannel}, or failing if this offer
	 *         is no longer pending or if channel establishment fails
	 */
	public CompletableFuture<DataChannel> accept(DataChannelListener listener, byte @Nullable [] answerAppData) {
		return accept(manager.getConfig(), listener, answerAppData);
	}

	/**
	 * Accepts this incoming offer using an explicit {@link DataChannelConfig} (allowing per-offer
	 * ALPN, congestion control, timeout, and flow-control tuning) and optional opaque application
	 * data returned in the {@link SignalType#ANSWER}.
	 *
	 * @param config        channel configuration for the accepted channel
	 * @param listener      lifecycle, stream, and datagram listener for the accepted channel
	 * @param answerAppData optional application data bytes (at most {@value SignalMessage#MAX_APP_DATA_BYTES} bytes),
	 *                      or {@code null}
	 * @return a future completing with the connected {@link DataChannel}, or failing if this offer
	 *         is no longer pending or if channel establishment fails
	 */
	public CompletableFuture<DataChannel> accept(DataChannelConfig config,
			DataChannelListener listener, byte @Nullable [] answerAppData) {
		Objects.requireNonNull(config, "config");
		Objects.requireNonNull(listener, "listener");
		byte[] appDataCopy = copyAndValidateAppData(answerAppData);
		Promise<DataChannel> promise = manager.newPromise();
		manager.runOnContext(() -> manager.acceptIncomingOffer(this, config, listener, appDataCopy, promise));
		return ContextualFuture.ofCaller(promise);
	}

	/**
	 * Rejects this incoming offer with the default rejection reason code ({@code 1}).
	 * Safe to call multiple times; subsequent calls after a decision or cancellation are ignored.
	 */
	public void reject() {
		reject(1);
	}

	/**
	 * Rejects this incoming offer with a positive application-defined rejection reason code sent
	 * in {@link SignalType#CLOSE}.
	 *
	 * @param reasonCode positive rejection reason code
	 * @throws IllegalArgumentException if {@code reasonCode <= 0}
	 */
	public void reject(int reasonCode) {
		if (reasonCode <= 0) {
			throw new IllegalArgumentException("reasonCode must be positive");
		}
		manager.runOnContext(() -> manager.rejectIncomingOffer(this, reasonCode));
	}

	static byte @Nullable [] copyAndValidateAppData(byte @Nullable [] appData) {
		if (appData == null || appData.length == 0) {
			return null;
		}
		if (appData.length > SignalMessage.MAX_APP_DATA_BYTES) {
			throw new IllegalArgumentException("appData length " + appData.length
					+ " exceeds maximum of " + SignalMessage.MAX_APP_DATA_BYTES + " bytes");
		}
		return appData.clone();
	}
}
