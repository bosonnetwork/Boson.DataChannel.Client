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

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

import org.jspecify.annotations.Nullable;

import io.bosonnetwork.Id;
import io.bosonnetwork.datachannel.DataChannelConfig;

/**
 * Preset allowlist {@link TunnelAuthorizer} that authorizes incoming {@link TunnelMode#FORWARD}
 * and {@link TunnelMode#REVERSE} requests against explicitly configured local targets and bind
 * endpoints.
 *
 * <p>Requests not matching an explicit rule are rejected with {@link Tunnel#REASON_UNAUTHORIZED}.
 * When a remote peer omits {@link TunnelRequest#getRequestedEndpoint()}, the first matching rule
 * for that peer and mode (preferring peer-specific rules over wildcard-peer rules) supplies the
 * local endpoint. When a remote peer supplies an explicit endpoint, it must exactly match an
 * allowed rule for that peer and mode.
 */
public final class TunnelPolicy implements TunnelAuthorizer {
	private final List<Rule> rules;
	private final @Nullable DataChannelConfig channelConfig;

	private TunnelPolicy(Builder builder) {
		this.rules = List.copyOf(builder.rules);
		this.channelConfig = builder.channelConfig;
	}

	/**
	 * Starts building a preset {@link TunnelPolicy}.
	 *
	 * @return a new builder
	 */
	public static Builder builder() {
		return new Builder();
	}

	@Override
	public CompletableFuture<TunnelDecision> authorize(TunnelRequest request) {
		Objects.requireNonNull(request, "request");
		Id peerId = request.getRemotePeerId();
		TunnelMode mode = request.getMode();
		TunnelEndpoint requested = request.getRequestedEndpoint();

		Rule matched = matchRule(peerId, mode, requested);
		if (matched == null) {
			return CompletableFuture.completedFuture(TunnelDecision.reject(Tunnel.REASON_UNAUTHORIZED));
		}
		TunnelDecision decision = channelConfig != null
				? TunnelDecision.approve(matched.endpoint, channelConfig)
				: TunnelDecision.approve(matched.endpoint);
		return CompletableFuture.completedFuture(decision);
	}

	private @Nullable Rule matchRule(Id peerId, TunnelMode mode, @Nullable TunnelEndpoint requested) {
		Rule wildcardFallback = null;
		for (Rule rule : rules) {
			if (rule.mode != mode) {
				continue;
			}
			boolean peerSpecific = rule.peerId != null;
			if (peerSpecific && !peerId.equals(rule.peerId)) {
				continue;
			}
			if (requested != null && !rule.endpoint.equals(requested)) {
				continue;
			}
			if (peerSpecific) {
				return rule;
			}
			if (wildcardFallback == null) {
				wildcardFallback = rule;
			}
		}
		return wildcardFallback;
	}

	private static final class Rule {
		final @Nullable Id peerId;
		final TunnelMode mode;
		final TunnelEndpoint endpoint;

		Rule(@Nullable Id peerId, TunnelMode mode, TunnelEndpoint endpoint) {
			this.peerId = peerId;
			this.mode = mode;
			this.endpoint = endpoint;
		}
	}

	/** Builder for immutable {@link TunnelPolicy} instances. */
	public static final class Builder {
		private final List<Rule> rules = new ArrayList<>();
		private @Nullable DataChannelConfig channelConfig;

		private Builder() {
		}

		/**
		 * Allows any peer to forward connections to {@code target} on this host/network.
		 *
		 * @param target dialable target endpoint ({@code port 1..65535})
		 * @return this builder
		 */
		public Builder allowForward(TunnelEndpoint target) {
			Objects.requireNonNull(target, "target").requireConnectable();
			rules.add(new Rule(null, TunnelMode.FORWARD, target));
			return this;
		}

		/**
		 * Allows only {@code peerId} to forward connections to {@code target}.
		 *
		 * @param peerId authorized remote peer ID
		 * @param target dialable target endpoint ({@code port 1..65535})
		 * @return this builder
		 */
		public Builder allowForward(Id peerId, TunnelEndpoint target) {
			Objects.requireNonNull(peerId, "peerId");
			Objects.requireNonNull(target, "target").requireConnectable();
			rules.add(new Rule(peerId, TunnelMode.FORWARD, target));
			return this;
		}

		/**
		 * Allows any peer to establish a reverse tunnel bound to {@code bindEndpoint} on this host
		 * (prefer {@link TunnelEndpoint#LOCALHOST} unless external exposure is intended).
		 *
		 * @param bindEndpoint local bind endpoint ({@code port 0..65535})
		 * @return this builder
		 */
		public Builder allowReverse(TunnelEndpoint bindEndpoint) {
			Objects.requireNonNull(bindEndpoint, "bindEndpoint");
			rules.add(new Rule(null, TunnelMode.REVERSE, bindEndpoint));
			return this;
		}

		/**
		 * Allows only {@code peerId} to establish a reverse tunnel bound to {@code bindEndpoint}
		 * on this host.
		 *
		 * @param peerId       authorized remote peer ID
		 * @param bindEndpoint local bind endpoint ({@code port 0..65535})
		 * @return this builder
		 */
		public Builder allowReverse(Id peerId, TunnelEndpoint bindEndpoint) {
			Objects.requireNonNull(peerId, "peerId");
			Objects.requireNonNull(bindEndpoint, "bindEndpoint");
			rules.add(new Rule(peerId, TunnelMode.REVERSE, bindEndpoint));
			return this;
		}

		/**
		 * Configures an optional {@link DataChannelConfig} override applied to tunnels approved by
		 * this policy (for example, selecting congestion control or custom timeouts).
		 *
		 * @param channelConfig channel configuration override
		 * @return this builder
		 */
		public Builder channelConfig(DataChannelConfig channelConfig) {
			this.channelConfig = Objects.requireNonNull(channelConfig, "channelConfig");
			return this;
		}

		/**
		 * Builds the immutable {@link TunnelPolicy}.
		 *
		 * @return the policy
		 */
		public TunnelPolicy build() {
			return new TunnelPolicy(this);
		}
	}
}
