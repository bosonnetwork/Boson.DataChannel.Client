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

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Immutable TCP host and port endpoint used for {@link Tunnel} bind addresses and dial targets.
 */
public final class TunnelEndpoint {
	/** Localhost IPv4 loopback address ({@code 127.0.0.1}). */
	public static final String LOCALHOST = "127.0.0.1";

	/** Maximum UTF-8 byte length of a host string so tunnel CBOR appData fits comfortably in signaling. */
	public static final int MAX_HOST_BYTES = 192;

	private final String host;
	private final int port;

	private TunnelEndpoint(String host, int port) {
		this.host = host;
		this.port = port;
	}

	/**
	 * Creates a {@link TunnelEndpoint} with the specified host and TCP port ({@code 0..65535}).
	 * Port {@code 0} is valid for listener bind endpoints (OS-assigned ephemeral port).
	 *
	 * @param host non-empty hostname or IP address
	 * @param port TCP port number ({@code 0..65535})
	 * @return a new immutable endpoint
	 */
	public static TunnelEndpoint of(String host, int port) {
		String trimmed = Objects.requireNonNull(host, "host").trim();
		byte[] utf8 = trimmed.getBytes(StandardCharsets.UTF_8);
		if (utf8.length == 0 || utf8.length > MAX_HOST_BYTES) {
			throw new IllegalArgumentException(
					"host length must be between 1 and " + MAX_HOST_BYTES + " UTF-8 bytes");
		}
		if (port < 0 || port > 65535) {
			throw new IllegalArgumentException("port must be between 0 and 65535: " + port);
		}
		return new TunnelEndpoint(trimmed, port);
	}

	/**
	 * Creates an endpoint bound to or targeting {@value #LOCALHOST} on the specified port.
	 *
	 * @param port TCP port number ({@code 0..65535})
	 * @return localhost endpoint
	 */
	public static TunnelEndpoint localhost(int port) {
		return of(LOCALHOST, port);
	}

	/**
	 * Creates a listener bind endpoint using an OS-assigned ephemeral port ({@code 0}) on {@code host}.
	 *
	 * @param host local bind host or IP address
	 * @return ephemeral bind endpoint
	 */
	public static TunnelEndpoint ephemeral(String host) {
		return of(host, 0);
	}

	/**
	 * Creates a listener bind endpoint using an OS-assigned ephemeral port ({@code 0}) on
	 * {@value #LOCALHOST}.
	 *
	 * @return ephemeral localhost endpoint
	 */
	public static TunnelEndpoint ephemeralLocalhost() {
		return of(LOCALHOST, 0);
	}

	/** @return host or IP address */
	public String getHost() {
		return host;
	}

	/** @return TCP port number ({@code 0..65535}) */
	public int getPort() {
		return port;
	}

	/** @return {@code true} if {@code port == 0} (OS-assigned ephemeral bind port) */
	public boolean isEphemeral() {
		return port == 0;
	}

	/**
	 * Validates that this endpoint has a concrete dialable port ({@code 1..65535}).
	 *
	 * @return this endpoint
	 * @throws IllegalArgumentException if {@code port == 0}
	 */
	public TunnelEndpoint requireConnectable() {
		if (port <= 0) {
			throw new IllegalArgumentException("Connectable target endpoint requires port 1..65535: " + this);
		}
		return this;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (other instanceof TunnelEndpoint that) {
			return port == that.port && host.equals(that.host);
		}
		return false;
	}

	@Override
	public int hashCode() {
		return Objects.hash(host, port);
	}

	@Override
	public String toString() {
		if (host.indexOf(':') >= 0 && !host.startsWith("[")) {
			return "[" + host + "]:" + port;
		}
		return host + ":" + port;
	}
}
