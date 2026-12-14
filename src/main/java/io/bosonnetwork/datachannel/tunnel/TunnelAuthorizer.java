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

import java.util.concurrent.CompletableFuture;

/**
 * Authorizes incoming {@link Tunnel} requests before ICE, TURN, or QUIC negotiation begins.
 *
 * <p>Implementations may decide immediately using preset allowlists (see {@link TunnelPolicy}) or
 * asynchronously prompt an end user for explicit consent without blocking the Vert.x event loop.
 */
@FunctionalInterface
public interface TunnelAuthorizer {
	/**
	 * Evaluates an incoming {@link TunnelRequest} and returns a future completing with the
	 * {@link TunnelDecision}.
	 *
	 * <p>Invoked on the {@link io.bosonnetwork.datachannel.DataChannelManager} event-loop context;
	 * implementations must not block inside this method. For interactive approval, register
	 * {@link TunnelRequest#onCancelled(Runnable)} to dismiss any UI prompt if the peer cancels or
	 * times out before the user decides.
	 *
	 * @param request incoming tunnel request details
	 * @return future completing with {@link TunnelDecision#approve(TunnelEndpoint)} or
	 *         {@link TunnelDecision#reject()}
	 */
	CompletableFuture<TunnelDecision> authorize(TunnelRequest request);
}
