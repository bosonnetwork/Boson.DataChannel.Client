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

/**
 * Operating mode of a peer-to-peer {@link Tunnel}.
 */
public enum TunnelMode {
	/**
	 * Forward port forwarding ({@code -L}): the initiating peer binds a local TCP listener and
	 * forwards each accepted connection over a QUIC stream to a target service reached by the
	 * answering peer.
	 */
	FORWARD(1),

	/**
	 * Reverse port forwarding ({@code -R}): the answering peer binds a TCP listener on its side
	 * and forwards each accepted connection over a QUIC stream to a local target service reached
	 * by the initiating peer.
	 */
	REVERSE(2);

	private final int wireCode;

	TunnelMode(int wireCode) {
		this.wireCode = wireCode;
	}

	/**
	 * Returns the compact integer wire code used in CBOR tunnel signaling {@code appData}.
	 *
	 * @return wire code
	 */
	public int wireCode() {
		return wireCode;
	}

	/**
	 * Decodes a CBOR wire code to a {@link TunnelMode}.
	 *
	 * @param code integer wire code
	 * @return matching {@link TunnelMode}
	 * @throws IllegalArgumentException if unknown
	 */
	public static TunnelMode fromWireCode(int code) {
		return switch (code) {
			case 1 -> FORWARD;
			case 2 -> REVERSE;
			default -> throw new IllegalArgumentException("Unknown TunnelMode wire code: " + code);
		};
	}
}
