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

/**
 * Peer-to-peer TCP port-forwarding and reverse port-forwarding tunnel built on top of public
 * {@link io.bosonnetwork.datachannel} APIs.
 *
 * <p>Each {@link io.bosonnetwork.datachannel.tunnel.Tunnel} runs over a single
 * {@link io.bosonnetwork.datachannel.DataChannel} (ALPN {@value io.bosonnetwork.datachannel.tunnel.Tunnel#ALPN})
 * and maps each forwarded TCP connection 1:1 onto an independent bidirectional QUIC
 * {@link io.bosonnetwork.datachannel.DataStream}, avoiding TCP-over-TCP head-of-line blocking.
 *
 * <p>Tunnel requests carry mode and endpoint details inside signaling {@code appData} so the
 * answering peer can authorize requests via a preset
 * {@link io.bosonnetwork.datachannel.tunnel.TunnelPolicy} or an asynchronous interactive
 * {@link io.bosonnetwork.datachannel.tunnel.TunnelAuthorizer} before starting ICE, TURN, or QUIC.
 * Because Vert.x {@link io.vertx.core.net.NetSocket} does not natively support TCP half-close,
 * forwarded connections use standard full-close semantics.
 */
@NullMarked
package io.bosonnetwork.datachannel.tunnel;

import org.jspecify.annotations.NullMarked;
