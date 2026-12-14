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

import io.bosonnetwork.datachannel.DataChannelConfig;

/**
 * Authorization outcome returned by a {@link TunnelAuthorizer} for an incoming {@link TunnelRequest}.
 */
public final class TunnelDecision {
	private final boolean approved;
	private final @Nullable TunnelEndpoint localEndpoint;
	private final @Nullable DataChannelConfig channelConfig;
	private final int reasonCode;

	private TunnelDecision(boolean approved, @Nullable TunnelEndpoint localEndpoint,
			@Nullable DataChannelConfig channelConfig, int reasonCode) {
		this.approved = approved;
		this.localEndpoint = localEndpoint;
		this.channelConfig = channelConfig;
		this.reasonCode = reasonCode;
	}

	/**
	 * Approves the tunnel request using {@code localEndpoint} on the answering peer:
	 * <ul>
	 *   <li>For {@link TunnelMode#FORWARD}: the concrete upstream target ({@code port 1..65535})
	 *       to dial for each incoming stream.</li>
	 *   <li>For {@link TunnelMode#REVERSE}: the local bind address/port ({@code 0..65535}) to
	 *       listen on; port {@code 0} allocates an ephemeral port returned to the initiator.</li>
	 * </ul>
	 *
	 * @param localEndpoint concrete local dial target (FORWARD) or bind endpoint (REVERSE)
	 * @return approval decision
	 */
	public static TunnelDecision approve(TunnelEndpoint localEndpoint) {
		Objects.requireNonNull(localEndpoint, "localEndpoint");
		return new TunnelDecision(true, localEndpoint, null, 0);
	}

	/**
	 * Approves the tunnel request using {@code localEndpoint} and a custom {@link DataChannelConfig}
	 * (for example, to select a specific congestion control algorithm or timeout). The tunnel ALPN
	 * ({@value Tunnel#ALPN}) is enforced automatically.
	 *
	 * @param localEndpoint concrete local dial target (FORWARD) or bind endpoint (REVERSE)
	 * @param channelConfig channel configuration override for the accepted tunnel
	 * @return approval decision
	 */
	public static TunnelDecision approve(TunnelEndpoint localEndpoint, DataChannelConfig channelConfig) {
		Objects.requireNonNull(localEndpoint, "localEndpoint");
		Objects.requireNonNull(channelConfig, "channelConfig");
		return new TunnelDecision(true, localEndpoint, channelConfig, 0);
	}

	/**
	 * Rejects the tunnel request with {@link Tunnel#REASON_REJECTED}.
	 *
	 * @return rejection decision
	 */
	public static TunnelDecision reject() {
		return reject(Tunnel.REASON_REJECTED);
	}

	/**
	 * Rejects the tunnel request with a positive rejection reason code.
	 *
	 * @param reasonCode positive signaling rejection code
	 * @return rejection decision
	 * @throws IllegalArgumentException if {@code reasonCode <= 0}
	 */
	public static TunnelDecision reject(int reasonCode) {
		if (reasonCode <= 0) {
			throw new IllegalArgumentException("reasonCode must be positive");
		}
		return new TunnelDecision(false, null, null, reasonCode);
	}

	/** @return {@code true} if approved, {@code false} if rejected */
	public boolean isApproved() {
		return approved;
	}

	/** @return local endpoint when approved, or {@code null} when rejected */
	public @Nullable TunnelEndpoint getLocalEndpoint() {
		return localEndpoint;
	}

	/** @return optional per-channel configuration override, or {@code null} to use manager defaults */
	public @Nullable DataChannelConfig getChannelConfig() {
		return channelConfig;
	}

	/** @return positive rejection reason code when rejected, or {@code 0} when approved */
	public int getReasonCode() {
		return reasonCode;
	}
}
