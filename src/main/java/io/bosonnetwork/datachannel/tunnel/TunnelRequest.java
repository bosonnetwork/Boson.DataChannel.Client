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

import java.util.Objects;

import org.jspecify.annotations.Nullable;

import io.bosonnetwork.Id;
import io.bosonnetwork.datachannel.DataChannelConfig;
import io.bosonnetwork.datachannel.IncomingOffer;

/**
 * Describes an incoming {@link Tunnel} request presented to a {@link TunnelAuthorizer} before any
 * ICE, TURN, or QUIC connection is established on the answering peer.
 */
public final class TunnelRequest {
	private final IncomingOffer offer;
	private final TunnelMode mode;
	private final @Nullable TunnelEndpoint requestedEndpoint;

	TunnelRequest(IncomingOffer offer, TunnelMode mode, @Nullable TunnelEndpoint requestedEndpoint) {
		this.offer = Objects.requireNonNull(offer, "offer");
		this.mode = Objects.requireNonNull(mode, "mode");
		this.requestedEndpoint = requestedEndpoint;
	}

	/** @return remote initiating peer's Boson {@link Id} */
	public Id getRemotePeerId() {
		return offer.getRemotePeerId();
	}

	/** @return signaling session identifier */
	public String getSessionId() {
		return offer.getSessionId();
	}

	/** @return requested tunnel operating mode ({@link TunnelMode#FORWARD} or {@link TunnelMode#REVERSE}) */
	public TunnelMode getMode() {
		return mode;
	}

	/**
	 * Returns the endpoint requested by the remote peer, or {@code null} if the remote peer
	 * deferred endpoint selection to the answering peer's local policy:
	 * <ul>
	 *   <li>For {@link TunnelMode#FORWARD}: the target service endpoint the remote peer wants to reach.</li>
	 *   <li>For {@link TunnelMode#REVERSE}: the local bind address/port the remote peer wants the
	 *       answering peer to listen on (port {@code 0} requests an ephemeral port).</li>
	 * </ul>
	 *
	 * @return requested endpoint, or {@code null}
	 */
	public @Nullable TunnelEndpoint getRequestedEndpoint() {
		return requestedEndpoint;
	}

	/** @return default {@link DataChannelConfig} of the receiving {@link io.bosonnetwork.datachannel.DataChannelManager} */
	public DataChannelConfig getDefaultConfig() {
		return offer.getDefaultConfig();
	}

	/** @return {@code true} if the underlying offer was cancelled before authorization finished */
	public boolean isCancelled() {
		return offer.isCancelled();
	}

	/**
	 * Registers a callback invoked if this tunnel request is cancelled while awaiting authorization
	 * (for example, when the initiating peer times out or closes, the admission timeout expires, or
	 * the manager shuts down). Useful for dismissing interactive approval prompts.
	 *
	 * @param handler cancellation callback (must not block)
	 */
	public void onCancelled(Runnable handler) {
		offer.onCancelled(handler);
	}

	@Override
	public String toString() {
		return "TunnelRequest[peer=" + getRemotePeerId()
				+ ", mode=" + mode
				+ ", requested=" + requestedEndpoint + "]";
	}
}
