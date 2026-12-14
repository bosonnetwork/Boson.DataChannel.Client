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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Objects;

import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;
import org.jspecify.annotations.Nullable;

import io.bosonnetwork.datachannel.ChannelException;
import io.bosonnetwork.datachannel.SignalMessage;

/**
 * Compact integer-keyed CBOR codec for tunnel signaling {@code appData} carried inside
 * {@link SignalMessage} {@code OFFER} and {@code ANSWER} frames.
 *
 * <p>Offer schema:
 * <ul>
 *   <li>{@code 0}: version ({@code int}, {@value #PROTOCOL_VERSION})</li>
 *   <li>{@code 1}: mode ({@code int}, {@link TunnelMode#wireCode()})</li>
 *   <li>{@code 2}: host ({@code String}, optional; present together with {@code port})</li>
 *   <li>{@code 3}: port ({@code int}, optional; {@code 1..65535} for FORWARD, {@code 0..65535} for REVERSE)</li>
 * </ul>
 *
 * <p>Answer schema:
 * <ul>
 *   <li>{@code 0}: version ({@code int}, {@value #PROTOCOL_VERSION})</li>
 *   <li>{@code 1}: boundHost ({@code String}, optional; present together with {@code boundPort})</li>
 *   <li>{@code 2}: boundPort ({@code int}, optional; {@code 1..65535})</li>
 * </ul>
 */
final class TunnelAppData {
	static final int PROTOCOL_VERSION = 1;

	private static final int KEY_VERSION = 0;

	private static final int OFFER_KEY_MODE = 1;
	private static final int OFFER_KEY_HOST = 2;
	private static final int OFFER_KEY_PORT = 3;

	private static final int ANSWER_KEY_BOUND_HOST = 1;
	private static final int ANSWER_KEY_BOUND_PORT = 2;

	private static final CBORFactory CBOR_FACTORY = new CBORFactory();

	private TunnelAppData() {
	}

	static final class Offer {
		final TunnelMode mode;
		final @Nullable TunnelEndpoint requestedEndpoint;

		Offer(TunnelMode mode, @Nullable TunnelEndpoint requestedEndpoint) {
			this.mode = Objects.requireNonNull(mode, "mode");
			this.requestedEndpoint = requestedEndpoint;
		}
	}

	static final class Answer {
		final @Nullable TunnelEndpoint boundEndpoint;

		Answer(@Nullable TunnelEndpoint boundEndpoint) {
			this.boundEndpoint = boundEndpoint;
		}
	}

	static byte[] encodeOffer(TunnelMode mode, @Nullable TunnelEndpoint requestedEndpoint) throws ChannelException {
		Objects.requireNonNull(mode, "mode");
		if (mode == TunnelMode.FORWARD && requestedEndpoint != null && requestedEndpoint.getPort() <= 0) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"FORWARD tunnel target endpoint must have port 1..65535");
		}
		try {
			ByteArrayOutputStream baos = new ByteArrayOutputStream(64);
			try (CBORGenerator gen = CBOR_FACTORY.createGenerator(baos)) {
				int entries = requestedEndpoint != null ? 4 : 2;
				gen.writeStartObject(mode, entries);
				gen.writeFieldId(KEY_VERSION);
				gen.writeNumber(PROTOCOL_VERSION);
				gen.writeFieldId(OFFER_KEY_MODE);
				gen.writeNumber(mode.wireCode());
				if (requestedEndpoint != null) {
					gen.writeFieldId(OFFER_KEY_HOST);
					gen.writeString(requestedEndpoint.getHost());
					gen.writeFieldId(OFFER_KEY_PORT);
					gen.writeNumber(requestedEndpoint.getPort());
				}
				gen.writeEndObject();
			}
			byte[] encoded = baos.toByteArray();
			if (encoded.length > SignalMessage.MAX_APP_DATA_BYTES) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Encoded tunnel offer appData (" + encoded.length + " bytes) exceeds maximum of "
								+ SignalMessage.MAX_APP_DATA_BYTES + " bytes");
			}
			return encoded;
		} catch (IOException e) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Failed to encode tunnel offer appData: " + e.getMessage(), e);
		}
	}

	static Offer decodeOffer(byte[] cbor) throws ChannelException {
		Objects.requireNonNull(cbor, "cbor");
		if (cbor.length == 0 || cbor.length > SignalMessage.MAX_APP_DATA_BYTES) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Invalid tunnel offer appData length: " + cbor.length);
		}
		try (CBORParser parser = CBOR_FACTORY.createParser(cbor)) {
			if (parser.nextToken() != JsonToken.START_OBJECT) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Tunnel offer appData must be a CBOR map");
			}

			int version = 0;
			TunnelMode mode = null;
			String host = null;
			Integer port = null;

			while (parser.nextToken() != JsonToken.END_OBJECT) {
				if (parser.currentToken() != JsonToken.FIELD_NAME) {
					throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
							"Expected integer map key in tunnel offer appData");
				}
				int key;
				try {
					key = Integer.parseInt(parser.currentName());
				} catch (NumberFormatException e) {
					parser.nextToken();
					parser.skipChildren();
					continue;
				}
				JsonToken val = parser.nextToken();
				switch (key) {
					case KEY_VERSION -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "version");
						version = parser.getIntValue();
					}
					case OFFER_KEY_MODE -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "mode");
						mode = TunnelMode.fromWireCode(parser.getIntValue());
					}
					case OFFER_KEY_HOST -> {
						expectToken(val, JsonToken.VALUE_STRING, "host");
						host = parser.getText();
					}
					case OFFER_KEY_PORT -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "port");
						port = parser.getIntValue();
					}
					default -> parser.skipChildren();
				}
			}

			if (version != PROTOCOL_VERSION) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Unsupported tunnel appData version: " + version);
			}
			if (mode == null) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Missing required tunnel mode in offer appData");
			}
			if ((host == null) != (port == null)) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Tunnel offer host and port must be present together");
			}
			TunnelEndpoint endpoint = null;
			if (host != null && port != null) {
				endpoint = TunnelEndpoint.of(host, port);
				if (mode == TunnelMode.FORWARD && endpoint.getPort() <= 0) {
					throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
							"FORWARD tunnel target port must be in 1..65535");
				}
			}
			return new Offer(mode, endpoint);
		} catch (ChannelException e) {
			throw e;
		} catch (IllegalArgumentException | IOException e) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Invalid tunnel offer appData: " + e.getMessage(), e);
		}
	}

	static byte[] encodeAnswer(@Nullable TunnelEndpoint boundEndpoint) throws ChannelException {
		if (boundEndpoint != null && boundEndpoint.getPort() <= 0) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Answer boundEndpoint must have concrete port 1..65535");
		}
		try {
			ByteArrayOutputStream baos = new ByteArrayOutputStream(64);
			try (CBORGenerator gen = CBOR_FACTORY.createGenerator(baos)) {
				int entries = boundEndpoint != null ? 3 : 1;
				gen.writeStartObject(boundEndpoint, entries);
				gen.writeFieldId(KEY_VERSION);
				gen.writeNumber(PROTOCOL_VERSION);
				if (boundEndpoint != null) {
					gen.writeFieldId(ANSWER_KEY_BOUND_HOST);
					gen.writeString(boundEndpoint.getHost());
					gen.writeFieldId(ANSWER_KEY_BOUND_PORT);
					gen.writeNumber(boundEndpoint.getPort());
				}
				gen.writeEndObject();
			}
			byte[] encoded = baos.toByteArray();
			if (encoded.length > SignalMessage.MAX_APP_DATA_BYTES) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Encoded tunnel answer appData (" + encoded.length + " bytes) exceeds maximum of "
								+ SignalMessage.MAX_APP_DATA_BYTES + " bytes");
			}
			return encoded;
		} catch (IOException e) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Failed to encode tunnel answer appData: " + e.getMessage(), e);
		}
	}

	static Answer decodeAnswer(byte[] cbor) throws ChannelException {
		Objects.requireNonNull(cbor, "cbor");
		if (cbor.length == 0 || cbor.length > SignalMessage.MAX_APP_DATA_BYTES) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Invalid tunnel answer appData length: " + cbor.length);
		}
		try (CBORParser parser = CBOR_FACTORY.createParser(cbor)) {
			if (parser.nextToken() != JsonToken.START_OBJECT) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Tunnel answer appData must be a CBOR map");
			}

			int version = 0;
			String boundHost = null;
			Integer boundPort = null;

			while (parser.nextToken() != JsonToken.END_OBJECT) {
				if (parser.currentToken() != JsonToken.FIELD_NAME) {
					throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
							"Expected integer map key in tunnel answer appData");
				}
				int key;
				try {
					key = Integer.parseInt(parser.currentName());
				} catch (NumberFormatException e) {
					parser.nextToken();
					parser.skipChildren();
					continue;
				}
				JsonToken val = parser.nextToken();
				switch (key) {
					case KEY_VERSION -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "version");
						version = parser.getIntValue();
					}
					case ANSWER_KEY_BOUND_HOST -> {
						expectToken(val, JsonToken.VALUE_STRING, "boundHost");
						boundHost = parser.getText();
					}
					case ANSWER_KEY_BOUND_PORT -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "boundPort");
						boundPort = parser.getIntValue();
					}
					default -> parser.skipChildren();
				}
			}

			if (version != PROTOCOL_VERSION) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Unsupported tunnel answer appData version: " + version);
			}
			if ((boundHost == null) != (boundPort == null)) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Tunnel answer boundHost and boundPort must be present together");
			}
			TunnelEndpoint endpoint = null;
			if (boundHost != null && boundPort != null) {
				endpoint = TunnelEndpoint.of(boundHost, boundPort);
				if (endpoint.getPort() <= 0) {
					throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
							"Tunnel answer boundPort must be in 1..65535");
				}
			}
			return new Answer(endpoint);
		} catch (ChannelException e) {
			throw e;
		} catch (IllegalArgumentException | IOException e) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Invalid tunnel answer appData: " + e.getMessage(), e);
		}
	}

	private static void expectToken(JsonToken actual, JsonToken expected, String field) throws ChannelException {
		if (actual != expected) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Unexpected CBOR token for " + field + ": " + actual);
		}
	}
}
