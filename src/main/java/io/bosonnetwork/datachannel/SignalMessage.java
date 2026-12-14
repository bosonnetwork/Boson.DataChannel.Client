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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

import org.jspecify.annotations.Nullable;

/**
 * Plain immutable signaling message exchanged between two Boson peers to negotiate an ICE + QUIC
 * {@link DataChannel}.
 *
 * <p>Serialized via {@link SignalCodec} as a compact integer-keyed CBOR map designed to fit well
 * inside the DHT encrypted value ceiling (808 bytes plaintext) and remain wire-compatible with
 * {@code Boson.Rust}.
 */
public final class SignalMessage {
	/** Current wire protocol version. */
	public static final int PROTOCOL_VERSION = 1;

	/** Minimum session ID length in characters. */
	public static final int MIN_SESSION_ID_LENGTH = 8;

	/** Maximum session ID length in characters. */
	public static final int MAX_SESSION_ID_LENGTH = 64;

	/** Fixed SHA-256 certificate fingerprint length in bytes. */
	public static final int FINGERPRINT_BYTES = 32;

	/** Maximum UTF-8 byte length of a QUIC ALPN protocol identifier (RFC 7301). */
	public static final int MAX_ALPN_BYTES = 255;

	/** Maximum length in bytes of optional opaque application data carried on OFFER/ANSWER. */
	public static final int MAX_APP_DATA_BYTES = 256;

	/** Default QUIC ALPN protocol identifier for Boson DataChannel. */
	public static final String DEFAULT_ALPN = "boson-dc/1";

	private final int version;
	private final SignalType type;
	private final String sessionId;
	private final @Nullable String iceUfrag;
	private final @Nullable String icePassword;
	private final byte @Nullable [] certFingerprint;
	private final List<SignalCandidate> candidates;
	private final boolean endOfCandidates;
	private final @Nullable String alpn;
	private final long tieBreaker;
	private final int reasonCode;
	private final long createdAt;
	private final byte @Nullable [] appData;

	private SignalMessage(Builder builder) {
		this.version = builder.version;
		this.type = builder.type;
		this.sessionId = builder.sessionId;
		this.iceUfrag = builder.iceUfrag;
		this.icePassword = builder.icePassword;
		this.certFingerprint = builder.certFingerprint != null ? builder.certFingerprint.clone() : null;
		this.candidates = List.copyOf(builder.candidates);
		this.endOfCandidates = builder.endOfCandidates;
		this.alpn = builder.alpn;
		this.tieBreaker = builder.tieBreaker;
		this.reasonCode = builder.reasonCode;
		this.createdAt = builder.createdAt;
		this.appData = builder.appData != null ? builder.appData.clone() : null;
	}

	/**
	 * Starts building a {@link SignalMessage}.
	 *
	 * @param type      message type
	 * @param sessionId session identifier string
	 * @return a new builder
	 */
	public static Builder builder(SignalType type, String sessionId) {
		return new Builder(type, sessionId);
	}

	/** @return signaling protocol version */
	public int getVersion() {
		return version;
	}

	/** @return signaling message type */
	public SignalType getType() {
		return type;
	}

	/** @return session identifier string */
	public String getSessionId() {
		return sessionId;
	}

	/** @return ICE username fragment (present on OFFER and ANSWER), or {@code null} */
	public @Nullable String getIceUfrag() {
		return iceUfrag;
	}

	/** @return ICE password (present on OFFER and ANSWER), or {@code null} */
	public @Nullable String getIcePassword() {
		return icePassword;
	}

	/** @return defensive copy of the 32-byte SHA-256 leaf cert fingerprint (OFFER/ANSWER), or {@code null} */
	public byte @Nullable [] getCertFingerprint() {
		return certFingerprint != null ? certFingerprint.clone() : null;
	}

	/** @return unmodifiable list of compact ICE candidates */
	public List<SignalCandidate> getCandidates() {
		return candidates;
	}

	/** @return {@code true} if no further candidates will be sent for this session */
	public boolean isEndOfCandidates() {
		return endOfCandidates;
	}

	/** @return requested or selected ALPN protocol string, or {@code null} for default */
	public @Nullable String getAlpn() {
		return alpn;
	}

	/** @return glare tie-breaker value (meaningful on OFFER) */
	public long getTieBreaker() {
		return tieBreaker;
	}

	/** @return close reason code (meaningful on CLOSE) */
	public int getReasonCode() {
		return reasonCode;
	}

	/** @return creation timestamp in Unix epoch seconds, or {@code 0} if omitted */
	public long getCreatedAt() {
		return createdAt;
	}

	/**
	 * @return defensive copy of optional opaque application data (OFFER/ANSWER), or {@code null} if omitted
	 */
	public byte @Nullable [] getAppData() {
		return appData != null ? appData.clone() : null;
	}

	/**
	 * Creates a new {@link Builder} initialized with all fields from this message.
	 *
	 * @return a pre-populated builder
	 */
	public Builder toBuilder() {
		Builder builder = new Builder(type, sessionId);
		builder.version = this.version;
		builder.iceUfrag = this.iceUfrag;
		builder.icePassword = this.icePassword;
		builder.certFingerprint = this.certFingerprint != null ? this.certFingerprint.clone() : null;
		builder.candidates.addAll(this.candidates);
		builder.endOfCandidates = this.endOfCandidates;
		builder.alpn = this.alpn;
		builder.tieBreaker = this.tieBreaker;
		builder.reasonCode = this.reasonCode;
		builder.createdAt = this.createdAt;
		builder.appData = this.appData != null ? this.appData.clone() : null;
		return builder;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other)
			return true;

		if (other instanceof SignalMessage that)
			return version == that.version
					&& type == that.type
					&& Objects.equals(sessionId, that.sessionId)
					&& Objects.equals(iceUfrag, that.iceUfrag)
					&& Objects.equals(icePassword, that.icePassword)
					&& Arrays.equals(certFingerprint, that.certFingerprint)
					&& candidates.equals(that.candidates)
					&& endOfCandidates == that.endOfCandidates
					&& Objects.equals(alpn, that.alpn)
					&& tieBreaker == that.tieBreaker
					&& reasonCode == that.reasonCode
					&& createdAt == that.createdAt
					&& Arrays.equals(appData, that.appData);

		return false;
	}

	@Override
	public int hashCode() {
		int result = Objects.hash(version, type, sessionId, iceUfrag, icePassword, candidates,
				endOfCandidates, alpn, tieBreaker, reasonCode, createdAt);
		result = 31 * result + Arrays.hashCode(certFingerprint);
		result = 31 * result + Arrays.hashCode(appData);
		return result;
	}

	@Override
	public String toString() {
		return "SignalMessage[v=" + version + ", type=" + type
				+ ", cands=" + candidates.size() + ", eoc=" + endOfCandidates + "]";
	}

	/** Builder for immutable {@link SignalMessage} instances. */
	public static final class Builder {
		private int version = PROTOCOL_VERSION;
		private final SignalType type;
		private final String sessionId;
		private @Nullable String iceUfrag;
		private @Nullable String icePassword;
		private byte @Nullable [] certFingerprint;
		private final List<SignalCandidate> candidates = new ArrayList<>();
		private boolean endOfCandidates;
		private @Nullable String alpn;
		private long tieBreaker;
		private int reasonCode;
		private long createdAt;
		private byte @Nullable [] appData;

		private Builder(SignalType type, String sessionId) {
			this.type = Objects.requireNonNull(type, "type");
			Objects.requireNonNull(sessionId, "sessionId");
			if (sessionId.length() < MIN_SESSION_ID_LENGTH || sessionId.length() > MAX_SESSION_ID_LENGTH) {
				throw new IllegalArgumentException("sessionId length must be between "
						+ MIN_SESSION_ID_LENGTH + " and " + MAX_SESSION_ID_LENGTH + " characters");
			}
			this.sessionId = sessionId;
		}

		/**
		 * Sets protocol version (defaults to {@link #PROTOCOL_VERSION}).
		 *
		 * @param version protocol version
		 * @return this builder
		 */
		public Builder version(int version) {
			if (version <= 0) {
				throw new IllegalArgumentException("version must be positive");
			}
			this.version = version;
			return this;
		}

		/**
		 * Sets ICE username fragment and password.
		 *
		 * @param ufrag    non-empty ufrag
		 * @param password non-empty password
		 * @return this builder
		 */
		public Builder iceCredentials(String ufrag, String password) {
			if (Objects.requireNonNull(ufrag, "ufrag").isEmpty() ||
					Objects.requireNonNull(password, "password").isEmpty()) {
				throw new IllegalArgumentException("ufrag and password must be non-empty");
			}
			this.iceUfrag = ufrag;
			this.icePassword = password;
			return this;
		}

		/**
		 * Sets the 32-byte SHA-256 leaf X.509 certificate fingerprint.
		 *
		 * @param fingerprint 32-byte SHA-256 digest
		 * @return this builder
		 */
		public Builder certFingerprint(byte[] fingerprint) {
			Objects.requireNonNull(fingerprint, "fingerprint");
			if (fingerprint.length != FINGERPRINT_BYTES) {
				throw new IllegalArgumentException("fingerprint must be exactly " + FINGERPRINT_BYTES + " bytes");
			}
			this.certFingerprint = fingerprint.clone();
			return this;
		}

		/**
		 * Appends a single ICE candidate.
		 *
		 * @param candidate compact wire candidate
		 * @return this builder
		 */
		public Builder addCandidate(SignalCandidate candidate) {
			this.candidates.add(Objects.requireNonNull(candidate, "candidate"));
			return this;
		}

		/**
		 * Appends multiple ICE candidates.
		 *
		 * @param candidates list of candidates
		 * @return this builder
		 */
		public Builder candidates(List<SignalCandidate> candidates) {
			Objects.requireNonNull(candidates, "candidates");
			for (SignalCandidate c : candidates) {
				this.candidates.add(Objects.requireNonNull(c, "candidate"));
			}
			return this;
		}

		/**
		 * Removes all currently accumulated ICE candidates from this builder.
		 *
		 * @return this builder
		 */
		public Builder clearCandidates() {
			this.candidates.clear();
			return this;
		}

		/**
		 * Marks whether candidate gathering has finished.
		 *
		 * @param endOfCandidates {@code true} when no more candidates will follow
		 * @return this builder
		 */
		public Builder endOfCandidates(boolean endOfCandidates) {
			this.endOfCandidates = endOfCandidates;
			return this;
		}

		/**
		 * Sets the QUIC ALPN protocol string.
		 *
		 * @param alpn non-empty ALPN protocol string (at most {@value SignalMessage#MAX_ALPN_BYTES} UTF-8 bytes)
		 * @return this builder
		 */
		public Builder alpn(@Nullable String alpn) {
			if (alpn != null) {
				byte[] utf8 = alpn.getBytes(StandardCharsets.UTF_8);
				if (utf8.length == 0 || utf8.length > MAX_ALPN_BYTES) {
					throw new IllegalArgumentException(
							"alpn length must be between 1 and " + MAX_ALPN_BYTES + " UTF-8 bytes");
				}
			}
			this.alpn = alpn;
			return this;
		}

		/**
		 * Sets the 64-bit glare tie-breaker.
		 *
		 * @param tieBreaker glare tie-breaker
		 * @return this builder
		 */
		public Builder tieBreaker(long tieBreaker) {
			this.tieBreaker = tieBreaker;
			return this;
		}

		/**
		 * Sets the close reason code.
		 *
		 * @param reasonCode application/signaling close reason
		 * @return this builder
		 */
		public Builder reasonCode(int reasonCode) {
			this.reasonCode = reasonCode;
			return this;
		}

		/**
		 * Sets the optional creation timestamp in Unix epoch seconds ({@code 0} omits it on the wire).
		 *
		 * @param createdAt non-negative Unix epoch seconds
		 * @return this builder
		 */
		public Builder createdAt(long createdAt) {
			if (createdAt < 0L) {
				throw new IllegalArgumentException("createdAt must be non-negative");
			}
			this.createdAt = createdAt;
			return this;
		}

		/**
		 * Sets optional opaque application data carried in {@link SignalType#OFFER} or
		 * {@link SignalType#ANSWER} messages (at most {@value SignalMessage#MAX_APP_DATA_BYTES} bytes).
		 * Passing {@code null} or an empty array omits the field on the wire.
		 *
		 * @param appData optional application data bytes, or {@code null}
		 * @return this builder
		 */
		public Builder appData(byte @Nullable [] appData) {
			if (appData == null || appData.length == 0) {
				this.appData = null;
				return this;
			}
			if (appData.length > MAX_APP_DATA_BYTES) {
				throw new IllegalArgumentException("appData length " + appData.length
						+ " exceeds maximum of " + MAX_APP_DATA_BYTES + " bytes");
			}
			this.appData = appData.clone();
			return this;
		}

		/**
		 * Validates and builds the immutable {@link SignalMessage}.
		 *
		 * @return the built message
		 */
		public SignalMessage build() {
			if (type == SignalType.OFFER || type == SignalType.ANSWER) {
				if (iceUfrag == null || icePassword == null) {
					throw new IllegalArgumentException(type + " requires iceCredentials");
				}
				if (certFingerprint == null) {
					throw new IllegalArgumentException(type + " requires certFingerprint");
				}
				if (alpn == null) {
					alpn = DEFAULT_ALPN;
				}
			} else if (appData != null) {
				throw new IllegalArgumentException(type + " does not permit appData");
			}
			return new SignalMessage(this);
		}
	}
}
