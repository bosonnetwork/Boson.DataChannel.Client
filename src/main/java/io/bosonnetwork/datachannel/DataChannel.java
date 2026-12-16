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

import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOption;
import io.netty.channel.FixedRecvByteBufAllocator;
import io.netty.channel.socket.DatagramChannel;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.InternetProtocolFamily;
import io.netty.util.ReferenceCountUtil;
import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.internal.ContextInternal;
import io.vertx.core.internal.VertxInternal;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetClientOptions;
import io.vertx.core.net.NetSocket;
import io.vertx.core.net.SocketAddress;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.ice.Candidate;
import io.bosonnetwork.ice.CandidateType;
import io.bosonnetwork.ice.ComponentState;
import io.bosonnetwork.ice.IceAgent;
import io.bosonnetwork.ice.IceConfig;
import io.bosonnetwork.ice.IceCredentials;
import io.bosonnetwork.ice.IceError;
import io.bosonnetwork.ice.IceException;
import io.bosonnetwork.ice.LocalSocket;
import io.bosonnetwork.ice.PendingPacket;
import io.bosonnetwork.ice.PollEvent;
import io.bosonnetwork.ice.PollEventType;
import io.bosonnetwork.ice.RecvOutcome;
import io.bosonnetwork.ice.SelectedPair;
import io.bosonnetwork.ice.SelectedTurn;
import io.bosonnetwork.ice.StunServer;
import io.bosonnetwork.ice.TransmitInfo;
import io.bosonnetwork.ice.TransmitRoute;
import io.bosonnetwork.ice.TransportType;
import io.bosonnetwork.ice.TurnServer;
import io.bosonnetwork.quiche.Config;
import io.bosonnetwork.quiche.CongestionControlAlgorithm;
import io.bosonnetwork.quiche.Connection;
import io.bosonnetwork.quiche.ConnectionError;
import io.bosonnetwork.quiche.PacketHeader;
import io.bosonnetwork.quiche.PacketType;
import io.bosonnetwork.quiche.PathStats;
import io.bosonnetwork.quiche.PeerVerifyMode;
import io.bosonnetwork.quiche.Quiche;
import io.bosonnetwork.quiche.QuicheError;
import io.bosonnetwork.quiche.QuicheException;
import io.bosonnetwork.quiche.Shutdown;
import io.bosonnetwork.quiche.Stats;
import io.bosonnetwork.quiche.StreamResult;
import io.bosonnetwork.quiche.TlsConfig;
import io.bosonnetwork.utils.MonotonicClock;
import io.bosonnetwork.vertx.ContextualFuture;
import io.bosonnetwork.vertx.VertxContext;

/**
 * End-to-end encrypted peer-to-peer QUIC-over-ICE data channel between two Boson peers.
 *
 * <p>Instances are created and coordinated by {@link DataChannelManager}. All native ICE and QUIC
 * operations, sockets, and timers run on a single Vert.x event-loop {@link io.vertx.core.Context}.
 *
 * <p>Transport architecture:
 * <ul>
 *   <li>ICE (via {@code BosonIce}) handles host/STUN/TURN gathering, NAT traversal, and relay
 *       framing across UDP and TCP sockets.</li>
 *   <li>QUIC (via {@code BosonQuiche}) runs inside ICE using a stable virtual 4-tuple so ICE path
 *       updates underneath never trigger QUIC path-validation failures.</li>
 *   <li>Mutual TLS 1.3 authenticates both peers against signaling-exchanged 32-byte leaf SHA-256
 *       fingerprints ({@link PeerVerifyMode#VERIFY_FINGERPRINT}), with optional Boson Ed25519
 *       identity binding verification via {@link ChannelCertificate}.</li>
 * </ul>
 */
public final class DataChannel implements AutoCloseable {
	private static final Logger log = LoggerFactory.getLogger(DataChannel.class);

	private static final SecureRandom RANDOM = new SecureRandom();
	private static final int QUIC_SCID_LEN = 16;
	private static final long QUIC_MAX_SEND_UDP_PAYLOAD = 1200L;
	private static final long QUIC_MAX_RECV_UDP_PAYLOAD = 1350L;
	private static final long APP_ERROR_AUTH_FAILED = 0x1001L;
	private static final long GRACEFUL_CLOSE_TIMEOUT_MS = 500L;
	private static final long SIGNALING_CLOSE_TIMEOUT_MS = 5_000L;
	private static final int MAX_EARLY_QUIC_PACKETS = 16;
	private static final int UDP_RECV_BUFFER_CAPACITY = 2048;
	private static final int UDP_TX_FRAMING_HEADROOM = 128;
	private static final int UDP_MAX_MESSAGES_PER_READ = 64;
	private static final int UDP_FLUSH_BATCH_SIZE = 64;
	private static final int UDP_SO_RCVBUF_BYTES = 2 * 1024 * 1024;
	private static final int UDP_SO_SNDBUF_BYTES = 1024 * 1024;
	private static final int STREAM_WRITE_QUANTUM = 32 * 1024;
	private static final int MAX_LOGGED_REMOTE_CANDIDATES = 64;

	// Stable virtual addresses presented to BosonQuiche so ICE candidate pair switches do not
	// destabilize QUIC's path state.
	private static final InetSocketAddress VIRTUAL_SERVER_ADDR =
			new InetSocketAddress(InetAddress.getLoopbackAddress(), 10000);
	private static final InetSocketAddress VIRTUAL_CLIENT_ADDR =
			new InetSocketAddress(InetAddress.getLoopbackAddress(), 20000);

	private final VertxContext context;
	private final ContextInternal ctxInternal;
	private final Vertx vertx;
	private final VertxInternal vertxInternal;

	private final CryptoIdentity deviceIdentity;
	private final Id remotePeerId;
	private final String sessionId;
	private final boolean offerer;
	private final long tieBreaker;
	private final DataChannelConfig config;
	private final byte @Nullable [] localAppData;
	private final SignalingChannel signaling;
	private final IceServerProvider iceServerProvider;
	private final DataChannelListener listener;
	private final ChannelCertificate localCertificate;
	private final IceCredentials localIceCredentials;
	private final @Nullable Consumer<DataChannel> onTerminateCallback;
	private final long startNanos;

	// Reusable direct ByteBuffers and JNI route/outcome holders owned exclusively by this channel's context.
	private final ByteBuffer iceTxBuf = ByteBuffer.allocateDirect(4096);
	private final ByteBuffer iceRxBuf = ByteBuffer.allocateDirect(65536);
	private final ByteBuffer iceDataBuf = ByteBuffer.allocateDirect(4096);
	private final ByteBuffer quicTxBuf = ByteBuffer.allocateDirect(2048);
	private final ByteBuffer streamScratchBuf = ByteBuffer.allocateDirect(65536);

	private final RecvOutcome iceRecvOutcome = new RecvOutcome();
	private final TransmitRoute iceTxRoute = new TransmitRoute();
	private @Nullable InetSocketAddress cachedUdpTxFrom;
	private @Nullable DatagramChannel cachedUdpTxChannel;

	// Mutable state owned exclusively by context (volatile where read from external threads).
	private volatile ChannelState state = ChannelState.NEW;
	private volatile @Nullable SelectedPair selectedPair;
	private volatile long cachedMaxDatagramSize = -1L;
	private volatile byte @Nullable [] remoteAppData;

	private final Promise<DataChannel> readyPromise;
	private final Promise<Void> closePromise;
	private final Promise<Void> signalingClosePromise;

	private @Nullable IceAgent iceAgent;
	private int iceStreamId = -1;
	private int iceComponentId = -1;
	private boolean iceConnected;
	private boolean initialSignalSent;
	private boolean localGatheringComplete;
	private int gatheredLocalCandidateCount;
	private final List<SignalCandidate> bufferedLocalCandidates = new ArrayList<>();
	private final List<SignalCandidate> pendingTrickleBatch = new ArrayList<>();
	private boolean pendingTrickleEndOfCandidates;

	private boolean remoteCredentialsApplied;
	private final List<SignalCandidate> pendingRemoteCandidates = new ArrayList<>();
	private @Nullable Set<SignalCandidate> loggedRemoteCandidates;
	private int loggedRemoteCandidateCount;
	private boolean pendingRemoteEndOfCandidates;
	private boolean remoteEndOfCandidatesApplied;
	private byte @Nullable [] remoteCertFingerprint;
	private String negotiatedAlpn;

	private @Nullable Config quicConfig;
	private @Nullable Connection quicConn;
	private boolean quicEstablished;
	private final Deque<byte[]> earlyQuicPackets = new ArrayDeque<>();

	private long nextLocalBidiStreamId;
	private long nextLocalUniStreamId;
	private final Map<Long, DataStream> streams = new HashMap<>();
	private final Set<Long> streamsWithPendingWrites = new LinkedHashSet<>();
	private final Set<Long> readyWriteStreams = new LinkedHashSet<>();

	private final Map<InetSocketAddress, DatagramChannel> udpSockets = new HashMap<>();
	private final Map<SocketTuple, NetSocket> tcpSockets = new HashMap<>();
	private final Map<SocketTuple, NetClient> tcpClients = new HashMap<>();
	private final Set<NetClient> pendingNetClients = new LinkedHashSet<>();

	// UDP receive-burst and write-flush batching state owned exclusively by context.
	private boolean udpBatchFedQuic;
	private int udpFlushBatchDepth;
	private int udpPendingFlushPackets;
	private @Nullable DatagramChannel pendingUdpFlushChannel;
	private @Nullable List<DatagramChannel> pendingUdpFlushExtra;

	private long iceTimerId = -1L;
	private long quicTimerId = -1L;
	private long quicTimerDeadlineNanos = Long.MIN_VALUE;
	private long connectTimerId = -1L;
	private long keepaliveTimerId = -1L;
	private long closeTimerId = -1L;
	private long signalingCloseTimerId = -1L;

	private boolean silentYield;
	private boolean iceClosing;
	private boolean disposed;
	private @Nullable Throwable terminalCause;

	DataChannel(Vertx vertx, CryptoIdentity deviceIdentity, Id remotePeerId, String sessionId,
				boolean offerer, long tieBreaker,
				DataChannelConfig config, byte @Nullable [] localAppData,
				SignalingChannel signaling,
				IceServerProvider iceServerProvider, DataChannelListener listener,
				@Nullable Consumer<DataChannel> onTerminateCallback) throws ChannelException {
		this.context = VertxContext.ofNew(vertx);
		this.ctxInternal = (ContextInternal) this.context.context();
		this.vertx = this.context.vertx();
		this.vertxInternal = (VertxInternal) this.vertx;
		this.readyPromise = context.promise();
		this.closePromise = context.promise();
		this.signalingClosePromise = context.promise();
		this.deviceIdentity = Objects.requireNonNull(deviceIdentity, "deviceIdentity");
		this.remotePeerId = Objects.requireNonNull(remotePeerId, "remotePeerId");
		this.sessionId = sessionId;
		this.offerer = offerer;
		this.tieBreaker = tieBreaker;
		this.config = Objects.requireNonNull(config, "config");
		if (localAppData == null || localAppData.length == 0) {
			this.localAppData = null;
		} else {
			if (localAppData.length > SignalMessage.MAX_APP_DATA_BYTES) {
				throw new IllegalArgumentException("appData length " + localAppData.length
						+ " exceeds maximum of " + SignalMessage.MAX_APP_DATA_BYTES + " bytes");
			}
			this.localAppData = localAppData.clone();
		}
		this.signaling = Objects.requireNonNull(signaling, "signaling");
		this.iceServerProvider = Objects.requireNonNull(iceServerProvider, "iceServerProvider");
		this.listener = Objects.requireNonNull(listener, "listener");
		this.onTerminateCallback = onTerminateCallback;
		this.startNanos = MonotonicClock.elapsedNanos();
		this.negotiatedAlpn = config.getAlpn();

		this.localCertificate = ChannelCertificate.generate(deviceIdentity.getKeyPair().privateKey());
		this.localIceCredentials = IceCredentials.random();

		// Offerer acts as QUIC Server (stream IDs 1, 5, ... / 3, 7, ...);
		// Answerer acts as QUIC Client (stream IDs 0, 4, ... / 2, 6, ...).
		this.nextLocalBidiStreamId = offerer ? 1L : 0L;
		this.nextLocalUniStreamId = offerer ? 3L : 2L;
	}

	// ---- Public accessors -----------------------------------------------------------------------

	/** @return the local Boson peer ID */
	public Id getLocalPeerId() {
		return deviceIdentity.getId();
	}

	/** @return the remote Boson peer ID */
	public Id getRemotePeerId() {
		return remotePeerId;
	}

	/** @return session identifier string */
	public String getSessionId() {
		return sessionId;
	}

	/** @return {@code true} if this side initiated the channel (ICE controlling, QUIC server) */
	public boolean isOfferer() {
		return offerer;
	}

	/** @return current lifecycle state */
	public ChannelState getState() {
		return state;
	}

	/** @return {@code true} if the channel is currently in {@link ChannelState#CONNECTED} */
	public boolean isConnected() {
		return state == ChannelState.CONNECTED;
	}

	/** @return {@code true} if the channel has reached {@link ChannelState#CLOSED} or {@link ChannelState#FAILED} */
	public boolean isClosed() {
		ChannelState s = state;
		return s == ChannelState.CLOSED || s == ChannelState.FAILED;
	}

	/** @return the currently selected ICE candidate pair, or {@code null} if not yet selected */
	public @Nullable SelectedPair getSelectedPair() {
		return selectedPair;
	}

	/** @return the negotiated QUIC ALPN protocol string */
	public String getAlpn() {
		return negotiatedAlpn;
	}

	/**
	 * Returns a defensive copy of the optional opaque application data sent by this peer in its
	 * initial {@link SignalType#OFFER} or {@link SignalType#ANSWER}, or {@code null} if none was sent.
	 *
	 * @return local application data bytes, or {@code null}
	 */
	public byte @Nullable [] getLocalAppData() {
		return localAppData != null ? localAppData.clone() : null;
	}

	/**
	 * Returns a defensive copy of the optional opaque application data received from the remote peer
	 * in its {@link SignalType#OFFER} or {@link SignalType#ANSWER}, or {@code null} if none was received.
	 *
	 * @return remote application data bytes, or {@code null}
	 */
	public byte @Nullable [] getRemoteAppData() {
		byte[] data = remoteAppData;
		return data != null ? data.clone() : null;
	}

	/**
	 * Returns a future that completes with this channel when it reaches
	 * {@link ChannelState#CONNECTED}, or fails if setup fails or closes early.
	 *
	 * @return readiness future
	 */
	public CompletableFuture<DataChannel> whenReady() {
		return ContextualFuture.ofCaller(readyPromise.future().map(Function.identity()));
	}

	Future<DataChannel> readyFuture() {
		return readyPromise.future();
	}

	/**
	 * Returns a future that completes once this channel has released all sockets and native
	 * resources.
	 *
	 * @return close completion future
	 */
	public CompletableFuture<Void> whenClosed() {
		return ContextualFuture.ofCaller(closePromise.future().mapEmpty());
	}

	/**
	 * Returns the maximum currently writable unreliable QUIC DATAGRAM payload length in bytes,
	 * or {@code -1} if not connected or if the peer does not support DATAGRAM frames.
	 *
	 * @return maximum datagram payload length, or {@code -1}
	 */
	public long getMaxDatagramSize() {
		return cachedMaxDatagramSize;
	}

	long getTieBreaker() {
		return tieBreaker;
	}

	Future<Integer> trackedStreamCount() {
		Promise<Integer> promise = context.promise();
		runOnContext(() -> promise.tryComplete(streams.size()));
		return promise.future();
	}

	Future<@Nullable Stats> quicStats() {
		Promise<@Nullable Stats> promise = context.promise();
		runOnContext(() -> {
			Connection conn = quicConn;
			promise.tryComplete((conn != null && !disposed) ? conn.stats() : null);
		});
		return promise.future();
	}

	// ---- Public stream, datagram, and close operations ------------------------------------------

	/**
	 * Opens a new locally-initiated bidirectional QUIC stream.
	 *
	 * @return a future completing with the new {@link DataStream}
	 */
	public CompletableFuture<DataStream> openStream() {
		return ContextualFuture.ofCaller(openStreamInternal(true));
	}

	/**
	 * Opens a new locally-initiated unidirectional (send-only) QUIC stream.
	 *
	 * @return a future completing with the new {@link DataStream}
	 */
	public CompletableFuture<DataStream> openUnidirectionalStream() {
		return ContextualFuture.ofCaller(openStreamInternal(false));
	}

	private Future<DataStream> openStreamInternal(boolean bidirectional) {
		Promise<DataStream> promise = context.promise();
		runOnContext(() -> {
			Connection conn = quicConn;
			if (state != ChannelState.CONNECTED || conn == null || conn.isClosed() || conn.isDraining()) {
				promise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
						"Channel is not connected (state=" + state + ")"));
				return;
			}
			long left = bidirectional ? conn.peerStreamsLeftBidi() : conn.peerStreamsLeftUni();
			if (left <= 0) {
				promise.tryFail(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
						"Peer stream concurrency limit reached"));
				return;
			}
			long id = bidirectional ? nextLocalBidiStreamId : nextLocalUniStreamId;
			try {
				// Materialize the stream natively in quiche now so peer stream credit is reserved
				// immediately and streamRecv() on a pre-write read() returns DONE instead of INVALID_STREAM_STATE.
				conn.streamPriority(id, 127, false);
			} catch (QuicheException e) {
				if (e.error() == QuicheError.STREAM_LIMIT) {
					promise.tryFail(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
							"Peer stream concurrency limit reached", e));
				} else {
					promise.tryFail(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
							"Failed to open QUIC stream: " + e.getMessage(), e));
				}
				return;
			}
			if (bidirectional) {
				nextLocalBidiStreamId += 4L;
			} else {
				nextLocalUniStreamId += 4L;
			}
			DataStream stream = new DataStream(this, id, bidirectional, true);
			stream.nativeOpened = true;
			streams.put(id, stream);
			promise.tryComplete(stream);
		});
		return promise.future();
	}

	/**
	 * Queues an unreliable QUIC DATAGRAM frame for immediate transmission.
	 *
	 * @param datagram payload bytes
	 * @return a future completing once the datagram has been handed to QUIC and flushed
	 */
	public CompletableFuture<Void> sendDatagram(byte[] datagram) {
		Objects.requireNonNull(datagram, "datagram");
		byte[] copy = datagram.clone();
		Promise<Void> promise = context.promise();
		runOnContext(() -> {
			Connection conn = quicConn;
			if (state != ChannelState.CONNECTED || conn == null || conn.isClosed() || conn.isDraining()) {
				promise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
						"Channel is not connected"));
				return;
			}
			long maxLen = conn.dgramMaxWritableLen();
			cachedMaxDatagramSize = maxLen;
			if (maxLen < 0) {
				promise.tryFail(new ChannelException(ChannelException.ErrorCode.DATAGRAM_TOO_LARGE,
						"QUIC DATAGRAM extension is not available on this connection"));
				return;
			}
			if (copy.length > maxLen) {
				promise.tryFail(new ChannelException(ChannelException.ErrorCode.DATAGRAM_TOO_LARGE,
						"Datagram length " + copy.length + " exceeds max writable size " + maxLen));
				return;
			}
			try {
				streamScratchBuf.clear();
				if (copy.length > streamScratchBuf.capacity()) {
					promise.tryFail(new ChannelException(ChannelException.ErrorCode.DATAGRAM_TOO_LARGE,
							"Datagram length exceeds buffer capacity"));
					return;
				}
				streamScratchBuf.put(copy);
				streamScratchBuf.flip();
				int sent = conn.dgramSend(streamScratchBuf);
				if (sent < 0) {
					promise.tryFail(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
							"QUIC datagram send queue is full"));
					return;
				}
				driveQuicSend();
				promise.tryComplete();
			} catch (QuicheException e) {
				if (e.error() == QuicheError.BUFFER_TOO_SHORT) {
					promise.tryFail(new ChannelException(ChannelException.ErrorCode.DATAGRAM_TOO_LARGE,
							"Datagram exceeds path MTU: " + e.getMessage(), e));
				} else {
					promise.tryFail(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
							"Failed to send datagram: " + e.getMessage(), e));
				}
			}
		});
		return ContextualFuture.ofCaller(promise);
	}

	/**
	 * Initiates graceful shutdown of the channel with application error code {@code 0}.
	 */
	@Override
	public void close() {
		close(0L, "normal close");
	}

	/**
	 * Initiates graceful shutdown of the channel, sending QUIC {@code CONNECTION_CLOSE} (when
	 * established) and ICE/TURN teardown ({@code Lifetime = 0}), and returns a future completing
	 * once all resources are released.
	 *
	 * @param applicationErrorCode unsigned 62-bit QUIC application error code
	 * @param reason               optional UTF-8 close reason
	 * @return a future completing once teardown finishes
	 */
	public CompletableFuture<Void> close(long applicationErrorCode, String reason) {
		return ContextualFuture.ofCaller(closeInternal(applicationErrorCode, reason).mapEmpty());
	}

	Future<Void> closeInternal(long applicationErrorCode, String reason) {
		Objects.requireNonNull(reason, "reason");
		runOnContext(() -> initiateGracefulClose(applicationErrorCode, reason, null, false));
		return closePromise.future();
	}

	Future<Void> closeAndAwaitSignaling(long applicationErrorCode, String reason) {
		Objects.requireNonNull(reason, "reason");
		runOnContext(() -> initiateGracefulClose(applicationErrorCode, reason, null, false));
		return signalingClosePromise.future();
	}

	Future<Void> signalingCloseFuture() {
		return signalingClosePromise.future();
	}

	// Called by DataChannelManager when this offer yields to a winning simultaneous remote offer.
	void yieldSilentlyForGlare(boolean retireSignal) {
		runOnContext(() -> {
			silentYield = true;
			ChannelException err = new ChannelException(ChannelException.ErrorCode.GLARE_YIELDED,
					"Yielded to simultaneous remote offer");
			initiateGracefulClose(0L, "glare yielded", err, !retireSignal);
		});
	}

	// Called by DataChannelManager to discard a newly constructed channel that was never started
	// (no sockets, timers, or native handles exist yet) without invoking any listener callbacks.
	void disposeUnusedSilently() {
		silentYield = true;
		disposed = true;
		state = ChannelState.CLOSED;
		signalingClosePromise.tryComplete();
		closePromise.tryComplete();
	}

	// ---- Lifecycle startup & signaling entrypoints (package-private, called by Manager) ----------

	void startOfferer() {
		runOnContext(() -> {
			if (state != ChannelState.NEW) {
				return;
			}
			transitionTo(ChannelState.SIGNALING);
			armConnectTimeout();
			prepareAndStartGathering();
		});
	}

	void startAnswerer(SignalMessage offer) {
		runOnContext(() -> {
			if (state != ChannelState.NEW) {
				return;
			}
			byte[] remoteFp = offer.getCertFingerprint();
			String remoteUfrag = offer.getIceUfrag();
			String remotePwd = offer.getIcePassword();
			if (remoteFp == null || remoteUfrag == null || remotePwd == null) {
				failChannel(new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Incoming OFFER missing ICE credentials or certificate fingerprint"));
				return;
			}
			String remoteAlpn = offer.getAlpn();
			if (remoteAlpn != null && !remoteAlpn.equals(config.getAlpn())) {
				failChannel(new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Incompatible remote ALPN '" + remoteAlpn + "' (expected '" + config.getAlpn() + "')"));
				return;
			}
			remoteCertFingerprint = remoteFp;
			remoteAppData = offer.getAppData();
			pendingRemoteCandidates.addAll(offer.getCandidates());
			if (offer.isEndOfCandidates()) {
				pendingRemoteEndOfCandidates = true;
			}
			// Build QUIC client Config immediately so it is ready as soon as ICE connects.
			try {
				quicConfig = buildQuicConfig(remoteFp, config.getAlpn());
			} catch (RuntimeException e) {
				failChannel(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
						"Failed to configure QUIC TLS context: " + e.getMessage(), e));
				return;
			}

			transitionTo(ChannelState.SIGNALING);
			armConnectTimeout();
			prepareAndStartGatheringWithRemoteCreds(new IceCredentials(remoteUfrag, remotePwd));
		});
	}

	void handleSignal(SignalMessage msg) {
		runOnContext(() -> {
			if (disposed || state == ChannelState.CLOSING || isClosed()) {
				return;
			}
			switch (msg.getType()) {
				case ANSWER:
					handleRemoteAnswer(msg);
					break;
				case CANDIDATES:
					handleRemoteCandidates(msg);
					break;
				case CLOSE:
					if (state == ChannelState.CONNECTED) {
						log.debug("Ignoring signaling CLOSE from {} on already-connected channel", remotePeerId);
						break;
					}
					int reasonCode = msg.getReasonCode();
					log.debug("Received signaling CLOSE from {} (reason={})", remotePeerId, reasonCode);
					Throwable closeCause = reasonCode != 0
							? new ChannelException(ChannelException.ErrorCode.REJECTED, reasonCode,
									"Channel offer rejected by peer (reason=" + reasonCode + ")", null)
							: null;
					initiateGracefulClose(0L, "remote signaling close", closeCause, true);
					break;
				default:
					log.debug("Ignoring unexpected signal type {} on active channel", msg.getType());
					break;
			}
		});
	}

	private void handleRemoteAnswer(SignalMessage answer) {
		if (!offerer) {
			log.debug("Ignoring ANSWER on answerer channel");
			return;
		}
		if (remoteCredentialsApplied) {
			// Duplicate or retransmitted ANSWER: still apply any new candidates.
			handleRemoteCandidates(answer);
			return;
		}
		byte[] remoteFp = answer.getCertFingerprint();
		String remoteUfrag = answer.getIceUfrag();
		String remotePwd = answer.getIcePassword();
		if (remoteFp == null || remoteUfrag == null || remotePwd == null) {
			failChannel(new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Incoming ANSWER missing ICE credentials or certificate fingerprint"));
			return;
		}
		String remoteAlpn = answer.getAlpn();
		if (remoteAlpn != null && !remoteAlpn.equals(config.getAlpn())) {
			failChannel(new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Incompatible remote ALPN '" + remoteAlpn + "' (expected '" + config.getAlpn() + "')"));
			return;
		}
		remoteCertFingerprint = remoteFp;
		remoteAppData = answer.getAppData();
		try {
			quicConfig = buildQuicConfig(remoteFp, config.getAlpn());
		} catch (RuntimeException e) {
			failChannel(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
					"Failed to configure QUIC TLS context: " + e.getMessage(), e));
			return;
		}

		IceCredentials remoteCreds = new IceCredentials(remoteUfrag, remotePwd);
		pendingRemoteCandidates.addAll(answer.getCandidates());
		if (answer.isEndOfCandidates()) {
			pendingRemoteEndOfCandidates = true;
		}

		if (iceAgent != null) {
			applyRemoteIceState(remoteCreds);
			if (state == ChannelState.SIGNALING) {
				transitionTo(ChannelState.ICE_CONNECTING);
			}
			driveIce();
			replayEarlyQuicPackets();
		} else {
			// ICE agent is still starting up (e.g., fetching TURN servers); store creds to apply once ready.
			pendingAnswerRemoteCreds = remoteCreds;
		}
	}

	private @Nullable IceCredentials pendingAnswerRemoteCreds;

	private void handleRemoteCandidates(SignalMessage msg) {
		List<SignalCandidate> cands = msg.getCandidates();
		if (iceAgent != null && remoteCredentialsApplied) {
			for (SignalCandidate sc : cands) {
				addRemoteCandidateSafe(sc);
			}
			if (msg.isEndOfCandidates()) {
				markRemoteEndOfCandidates(iceAgent);
			}
			driveIce();
		} else {
			pendingRemoteCandidates.addAll(cands);
			if (msg.isEndOfCandidates()) {
				pendingRemoteEndOfCandidates = true;
			}
		}
	}

	// ---- ICE gathering & socket setup -----------------------------------------------------------

	private void prepareAndStartGathering() {
		prepareAndStartGatheringWithRemoteCreds(null);
	}

	private void prepareAndStartGatheringWithRemoteCreds(@Nullable IceCredentials initialRemoteCreds) {
		Future<List<IceServer>> serversFuture;
		try {
			CompletableFuture<List<IceServer>> stage = Objects.requireNonNull(
					iceServerProvider.getIceServers(), "iceServerProvider returned null");
			serversFuture = context.toFuture(stage);
		} catch (RuntimeException e) {
			failChannel(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
					"Failed to fetch ICE servers: " + e.getMessage(), e));
			return;
		}

		serversFuture.onComplete(ar -> {
			if (disposed || state == ChannelState.CLOSING || isClosed()) {
				return;
			}
			if (ar.failed()) {
				Throwable cause = unwrapCompletionException(ar.cause());
				if (cause instanceof ChannelException) {
					failChannel(cause);
				} else {
					failChannel(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
							"Failed to fetch ICE servers: " + cause.getMessage(), cause));
				}
				return;
			}
			List<IceServer> servers = ar.result();
			List<IceServer> serverList = servers == null ? Collections.emptyList() : servers;
			log.debug("ICE servers for {}: {}", remotePeerId, serverList);
			resolveIceServersAndBindSockets(serverList, initialRemoteCreds);
		});
	}

	private void resolveIceServersAndBindSockets(List<IceServer> servers,
			@Nullable IceCredentials initialRemoteCreds) {
		// Perform DNS lookups and network interface enumeration off the event loop.
		context.executeBlocking(() -> {
			List<InetAddress> hostIps = config.isEnableHostCandidates()
					? selectLocalBindAddresses()
					: Collections.emptyList();
			List<ResolvedIceServer> resolved = new ArrayList<>(servers.size());
			for (IceServer server : servers) {
				try {
					InetAddress[] addrs = InetAddress.getAllByName(server.getHost());
					Set<InetAddress> unique = new LinkedHashSet<>();
					for (InetAddress raw : addrs) {
						unique.add(stripScopeId(raw));
					}
					for (InetAddress addr : unique) {
						InetSocketAddress serverAddr = new InetSocketAddress(addr, server.getPort());
						InetAddress outboundIp = null;
						if (server.isTurn()) {
							outboundIp = selectOutboundLocalIp(serverAddr, hostIps);
						}
						resolved.add(new ResolvedIceServer(server, serverAddr, outboundIp));
					}
				} catch (UnknownHostException e) {
					log.warn("Failed to resolve ICE server host '{}': {}", server.getHost(), e.getMessage());
				}
			}
			return new NetworkDiscovery(hostIps, resolved);
		}).onComplete(ar -> runOnContext(() -> {
			if (disposed || state == ChannelState.CLOSING || isClosed()) {
				return;
			}
			if (ar.failed()) {
				failChannel(new ChannelException(ChannelException.ErrorCode.IO_ERROR,
						"Failed to discover local interfaces or resolve ICE servers: " + ar.cause().getMessage(),
						ar.cause()));
				return;
			}
			bindSocketsAndStartIce(ar.result(), initialRemoteCreds);
		}));
	}

	private void bindSocketsAndStartIce(NetworkDiscovery discovery,
			@Nullable IceCredentials initialRemoteCreds) {
		List<Future<InetSocketAddress>> hostBindFutures = new ArrayList<>(discovery.hostIps.size());
		for (InetAddress ip : discovery.hostIps) {
			hostBindFutures.add(bindUdpSocket(ip));
		}

		List<ResolvedIceServer> turnUdpServers = new ArrayList<>();
		List<Future<InetSocketAddress>> turnUdpBindFutures = new ArrayList<>();
		for (ResolvedIceServer rs : discovery.servers) {
			if (rs.server.isTurn() && rs.server.getTransport() == TransportType.UDP && rs.outboundIp != null) {
				turnUdpServers.add(rs);
				turnUdpBindFutures.add(bindUdpSocket(rs.outboundIp));
			}
		}

		List<Future<?>> allBindings = new ArrayList<>(hostBindFutures.size() + turnUdpBindFutures.size());
		allBindings.addAll(hostBindFutures);
		allBindings.addAll(turnUdpBindFutures);

		context.onContext(Future.join(allBindings)).onComplete(ar -> {
			if (disposed || state == ChannelState.CLOSING || isClosed()) {
				return;
			}

			List<LocalSocket> localSockets = new ArrayList<>(hostBindFutures.size());
			for (int i = 0; i < hostBindFutures.size(); i++) {
				Future<InetSocketAddress> f = hostBindFutures.get(i);
				if (f.succeeded()) {
					localSockets.add(new LocalSocket(TransportType.UDP, f.result()));
				} else {
					log.warn("Skipping host UDP bind on {}: {}",
							discovery.hostIps.get(i).getHostAddress(), f.cause().getMessage());
				}
			}

			List<StunServer> stunServers = new ArrayList<>();
			List<TurnServer> turnServers = new ArrayList<>();
			int turnUdpIdx = 0;
			for (ResolvedIceServer rs : discovery.servers) {
				if (!rs.server.isTurn()) {
					stunServers.add(new StunServer(rs.server.getTransport(), rs.serverAddress));
				} else {
					String user = rs.server.getUsername();
					String pass = rs.server.getPassword();
					boolean isV4 = rs.serverAddress.getAddress() instanceof Inet4Address;
					boolean isV6 = rs.serverAddress.getAddress() instanceof Inet6Address;
					if (rs.server.getTransport() == TransportType.UDP) {
						if (rs.outboundIp == null) {
							log.debug("Skipping TURN-UDP server {} for {}: no usable outbound local IP",
									rs.serverAddress, remotePeerId);
							continue;
						}
						Future<InetSocketAddress> turnBind = turnUdpBindFutures.get(turnUdpIdx++);
						if (user == null || pass == null) {
							continue;
						}
						if (turnBind.failed()) {
							log.warn("Skipping TURN-UDP bind on {} for {}: {}",
									rs.outboundIp.getHostAddress(), rs.serverAddress, turnBind.cause().getMessage());
							continue;
						}
						turnServers.add(TurnServer.builder(TransportType.UDP, turnBind.result(),
								rs.serverAddress, user, pass).ipv4(isV4).ipv6(isV6).build());
					} else if (rs.server.getTransport() == TransportType.TCP) {
						if (rs.outboundIp == null) {
							log.debug("Skipping TURN-TCP server {} for {}: no usable outbound local IP",
									rs.serverAddress, remotePeerId);
							continue;
						}
						if (user == null || pass == null) {
							continue;
						}
						InetSocketAddress tcpLocalHint = new InetSocketAddress(rs.outboundIp, 0);
						turnServers.add(TurnServer.builder(TransportType.TCP, tcpLocalHint,
								rs.serverAddress, user, pass).ipv4(isV4).ipv6(isV6).build());
					}
				}
			}

			if (localSockets.isEmpty() && turnServers.isEmpty()) {
				Throwable cause = ar.failed() ? ar.cause() : null;
				failChannel(new ChannelException(ChannelException.ErrorCode.ICE_FAILED,
						"No host UDP sockets or TURN servers available for ICE gathering", cause));
				return;
			}

			startIceAgent(localSockets, stunServers, turnServers, initialRemoteCreds);
		});
	}

	private Future<InetSocketAddress> bindUdpSocket(InetAddress ip) {
		Promise<InetSocketAddress> promise = context.promise();
		InternetProtocolFamily family = (ip instanceof Inet6Address)
				? InternetProtocolFamily.IPv6
				: InternetProtocolFamily.IPv4;
		DatagramChannel channel = vertxInternal.transport().datagramChannel(family);
		channel.config().setOption(ChannelOption.DATAGRAM_CHANNEL_ACTIVE_ON_REGISTRATION, Boolean.TRUE);
		channel.config().setAutoRead(false);
		try {
			channel.config().setOption(ChannelOption.SO_RCVBUF, UDP_SO_RCVBUF_BYTES);
		} catch (RuntimeException e) {
			log.debug("Could not set UDP SO_RCVBUF to {}: {}", UDP_SO_RCVBUF_BYTES, e.getMessage());
		}
		try {
			channel.config().setOption(ChannelOption.SO_SNDBUF, UDP_SO_SNDBUF_BYTES);
		} catch (RuntimeException e) {
			log.debug("Could not set UDP SO_SNDBUF to {}: {}", UDP_SO_SNDBUF_BYTES, e.getMessage());
		}
		channel.config().setRecvByteBufAllocator(
				new FixedRecvByteBufAllocator(UDP_RECV_BUFFER_CAPACITY).maxMessagesPerRead(UDP_MAX_MESSAGES_PER_READ));
		UdpChannelHandler handler = new UdpChannelHandler();
		channel.pipeline().addLast("datachannel-udp", handler);

		ChannelFuture regFuture = ctxInternal.nettyEventLoop().register(channel);
		regFuture.addListener(reg -> {
			if (!reg.isSuccess()) {
				channel.close();
				Throwable cause = reg.cause();
				runOnContext(() -> promise.tryFail(cause != null ? cause : new IOException("UDP channel registration failed")));
				return;
			}
			channel.bind(new InetSocketAddress(ip, 0)).addListener(bind -> runOnContext(() -> {
				if (!bind.isSuccess()) {
					channel.close();
					Throwable cause = bind.cause();
					promise.tryFail(cause != null ? cause : new IOException("UDP channel bind failed"));
					return;
				}
				InetSocketAddress rawLocal = channel.localAddress();
				if (rawLocal == null) {
					channel.close();
					promise.tryFail(new IllegalStateException("Bound UDP channel has no local address"));
					return;
				}
				InetSocketAddress localAddr = normalizeSocketAddress(rawLocal);
				if (disposed || state == ChannelState.CLOSING || isClosed()) {
					channel.close();
					promise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "Channel closed during bind"));
					return;
				}
				handler.localAddr = localAddr;
				udpSockets.put(localAddr, channel);
				channel.config().setAutoRead(true);
				promise.tryComplete(localAddr);
			}));
		});
		return promise.future();
	}

	private void startIceAgent(List<LocalSocket> localSockets, List<StunServer> stunServers,
			List<TurnServer> turnServers, @Nullable IceCredentials initialRemoteCreds) {
		try {
			IceConfig iceConfig = IceConfig.builder()
					.controlling(offerer)
					.trickleIce(config.isTrickleIce())
					.build();
			IceAgent agent = new IceAgent(iceConfig);
			this.iceAgent = agent;
			this.iceStreamId = agent.addStream();
			this.iceComponentId = agent.addComponent(iceStreamId);
			agent.setLocalCredentials(iceStreamId, localIceCredentials);

			IceCredentials remoteCreds = initialRemoteCreds != null ? initialRemoteCreds : pendingAnswerRemoteCreds;
			pendingAnswerRemoteCreds = null;
			if (remoteCreds != null) {
				applyRemoteIceState(remoteCreds);
			}

			log.debug("Starting ICE gathering for {} (role={}, trickle={}, localSockets={}, stun={}, turn={})",
					remotePeerId, offerer ? "controlling" : "controlled", config.isTrickleIce(),
					localSockets, stunServers, turnServers);
			agent.gatherCandidates(iceStreamId, iceComponentId, localSockets, stunServers, turnServers);
		} catch (RuntimeException e) {
			failChannel(new ChannelException(ChannelException.ErrorCode.ICE_FAILED,
					"Failed to initialize ICE agent: " + e.getMessage(), e));
			return;
		}

		// Drive initial ICE poll (gathers host candidates immediately and queues STUN/TURN requests).
		driveIce();

		// If trickle ICE is enabled and we haven't already sent OFFER/ANSWER during GATHERING_COMPLETE,
		// send OFFER/ANSWER now with any host candidates gathered synchronously.
		if (config.isTrickleIce() && !initialSignalSent && !disposed && !isClosed() && state != ChannelState.CLOSING) {
			sendInitialSignal();
		}
		if (!offerer && state == ChannelState.SIGNALING) {
			transitionTo(ChannelState.ICE_CONNECTING);
		}
	}

	private void applyRemoteIceState(IceCredentials remoteCreds) {
		IceAgent agent = iceAgent;
		if (agent == null) {
			return;
		}
		agent.setRemoteCredentials(iceStreamId, remoteCreds);
		remoteCredentialsApplied = true;
		for (SignalCandidate sc : pendingRemoteCandidates) {
			addRemoteCandidateSafe(sc);
		}
		pendingRemoteCandidates.clear();
		if (pendingRemoteEndOfCandidates) {
			pendingRemoteEndOfCandidates = false;
			markRemoteEndOfCandidates(agent);
		}
	}

	private void addRemoteCandidateSafe(SignalCandidate sc) {
		IceAgent agent = iceAgent;
		if (agent == null) {
			return;
		}
		try {
			agent.addRemoteCandidate(iceStreamId, sc.toIceCandidate());
			if (!remoteEndOfCandidatesApplied && log.isDebugEnabled()) {
				Set<SignalCandidate> seen = loggedRemoteCandidates;
				if (seen == null) {
					seen = new LinkedHashSet<>();
					loggedRemoteCandidates = seen;
				}
				if (seen.size() < MAX_LOGGED_REMOTE_CANDIDATES && seen.add(sc)) {
					loggedRemoteCandidateCount++;
					log.debug("ICE remote candidate for {}: {}", remotePeerId, sc);
					if (seen.size() == MAX_LOGGED_REMOTE_CANDIDATES) {
						log.debug("Reached remote ICE candidate debug log limit ({}) for {}; suppressing further entries",
								MAX_LOGGED_REMOTE_CANDIDATES, remotePeerId);
					}
				}
			}
		} catch (IceException e) {
			log.debug("Ignoring invalid remote ICE candidate {}: {}", sc, e.getMessage());
		}
	}

	private void markRemoteEndOfCandidates(IceAgent agent) {
		agent.endOfRemoteCandidates(iceStreamId);
		if (!remoteEndOfCandidatesApplied) {
			remoteEndOfCandidatesApplied = true;
			if (log.isDebugEnabled()) {
				log.debug("ICE remote end-of-candidates for {} ({} candidate(s))",
						remotePeerId, loggedRemoteCandidateCount);
			}
			loggedRemoteCandidates = null;
		}
	}

	// ---- ICE event loop -------------------------------------------------------------------------

	private void driveIce() {
		IceAgent agent = iceAgent;
		if (agent == null || disposed) {
			return;
		}

		cancelTimer(iceTimerId);
		iceTimerId = -1L;

		try {
			long now = nowNanos();
			int safety = 0;
			boolean sawWaitUntil = false;
			while (safety++ < 256) {
				PollEvent event = agent.poll(now);
				PollEventType type = event.type();
				if (type == PollEventType.WAIT_UNTIL) {
					sawWaitUntil = true;
					scheduleIceTimer(event.waitUntilNanos(), now);
					break;
				} else if (type == PollEventType.CLOSED) {
					drainIceTransmit(agent, now);
					finalizeClose();
					return;
				} else if (type == PollEventType.GATHERED_CANDIDATE) {
					Candidate cand = event.candidate();
					if (cand != null) {
						onLocalCandidateGathered(cand);
					}
				} else if (type == PollEventType.GATHERING_COMPLETE) {
					onLocalGatheringComplete();
				} else if (type == PollEventType.COMPONENT_STATE_CHANGE) {
					ComponentState compState = event.componentState();
					if (compState != null) {
						onIceComponentStateChanged(compState);
					}
				} else if (type == PollEventType.SELECTED_PAIR) {
					SelectedPair pair = event.selectedPair();
					if (pair != null) {
						this.selectedPair = pair;
						if (log.isDebugEnabled()) {
							log.debug("ICE selected pair for {} (path={}): {}",
									remotePeerId, describeSelectedPath(pair), pair);
						}
					}
				} else if (type == PollEventType.ALLOCATE_SOCKET) {
					handleAllocateSocket(event);
				} else if (type == PollEventType.REMOVE_SOCKET) {
					handleRemoveSocket(event);
				}
				if (disposed) {
					return;
				}
			}
			if (!disposed) {
				flushTrickleBatch();
				drainIceTransmit(agent, nowNanos());
				if (!sawWaitUntil) {
					context.defer(this::driveIce);
				}
			}
		} catch (IceException e) {
			if (!iceClosing && !disposed) {
				failChannel(new ChannelException(ChannelException.ErrorCode.ICE_FAILED,
						"ICE poll error: " + e.getMessage(), e));
			}
		}
	}

	private void drainIceTransmit(IceAgent agent, long now) {
		beginUdpFlushBatch();
		try {
			while (!disposed) {
				iceTxBuf.clear();
				TransmitInfo info;
				try {
					info = agent.pollTransmit(iceTxBuf, now);
				} catch (IceException e) {
					log.warn("ICE pollTransmit failed: {}", e.getMessage());
					break;
				}
				if (info == null) {
					break;
				}
				sendWirePacket(info, iceTxBuf);
			}
		} finally {
			endUdpFlushBatch();
		}
	}

	private void scheduleIceTimer(long waitUntilNanos, long nowNanos) {
		long deltaNanos = waitUntilNanos - nowNanos;
		long delayMs = deltaNanos <= 0L ? 1L : Math.max(1L, TimeUnit.NANOSECONDS.toMillis(deltaNanos) + 1L);
		// Cap maximum timer wait to avoid overflow on far-future deadlines.
		delayMs = Math.min(delayMs, 60_000L);
		iceTimerId = context.setTimer(delayMs, id -> {
			iceTimerId = -1L;
			driveIce();
		});
	}

	private void onLocalCandidateGathered(Candidate candidate) {
		SignalCandidate sc;
		try {
			sc = SignalCandidate.fromIceCandidate(candidate);
		} catch (IllegalArgumentException e) {
			log.debug("Skipping non-packable ICE candidate {}: {}", candidate, e.getMessage());
			return;
		}
		gatheredLocalCandidateCount++;
		if (log.isDebugEnabled()) {
			InetSocketAddress related = candidate.relatedAddress();
			if (related != null) {
				log.debug("ICE local candidate for {}: {} (related={})", remotePeerId, candidate, related);
			} else {
				log.debug("ICE local candidate for {}: {}", remotePeerId, candidate);
			}
		}
		if (!initialSignalSent) {
			bufferedLocalCandidates.add(sc);
		} else if (config.isTrickleIce()) {
			pendingTrickleBatch.add(sc);
		}
	}

	private void onLocalGatheringComplete() {
		if (localGatheringComplete) {
			return;
		}
		localGatheringComplete = true;
		log.debug("ICE local candidate gathering complete for {} ({} candidate(s), {} ms)",
				remotePeerId, gatheredLocalCandidateCount, elapsedMs());
		IceAgent agent = iceAgent;
		if (agent != null) {
			agent.endOfLocalCandidates(iceStreamId);
		}
		if (!initialSignalSent) {
			sendInitialSignal();
		} else if (config.isTrickleIce()) {
			pendingTrickleEndOfCandidates = true;
		}
	}

	private void flushTrickleBatch() {
		if (!initialSignalSent || !config.isTrickleIce()) {
			return;
		}
		if (pendingTrickleBatch.isEmpty() && !pendingTrickleEndOfCandidates) {
			return;
		}
		List<SignalCandidate> batch = new ArrayList<>(pendingTrickleBatch);
		boolean eoc = pendingTrickleEndOfCandidates;
		pendingTrickleBatch.clear();
		pendingTrickleEndOfCandidates = false;
		sendSignal(SignalMessage.builder(SignalType.CANDIDATES, sessionId)
				.candidates(batch)
				.endOfCandidates(eoc)
				.build());
	}

	private void sendInitialSignal() {
		initialSignalSent = true;
		SignalType type = offerer ? SignalType.OFFER : SignalType.ANSWER;
		SignalMessage.Builder builder = SignalMessage.builder(type, sessionId)
				.iceCredentials(localIceCredentials.ufrag(), localIceCredentials.password())
				.certFingerprint(localCertificate.getSha256Fingerprint())
				.candidates(bufferedLocalCandidates)
				.endOfCandidates(localGatheringComplete)
				.alpn(negotiatedAlpn)
				.appData(localAppData);
		if (offerer) {
			builder.tieBreaker(tieBreaker)
					.createdAt(System.currentTimeMillis() / 1000L);
		}
		bufferedLocalCandidates.clear();
		sendSignal(builder.build());
	}

	private void sendSignal(SignalMessage message) {
		signaling.send(remotePeerId, message).whenComplete((v, err) -> {
			if (err != null) {
				runOnContext(() -> {
					if (!disposed && !isClosed() && state != ChannelState.CLOSING) {
						Throwable cause = unwrapCompletionException(err);
						failChannel(new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
								"Signaling send failed (" + message.getType() + "): " + cause.getMessage(), cause));
					}
				});
			}
		});
	}

	private void onIceComponentStateChanged(ComponentState compState) {
		log.debug("ICE component state changed for {}: {}", remotePeerId, compState);
		if (compState == ComponentState.CONNECTED) {
			IceAgent agent = iceAgent;
			if (agent != null) {
				SelectedPair pair = agent.selectedPair(iceStreamId, iceComponentId);
				if (pair != null && !pair.equals(this.selectedPair)) {
					this.selectedPair = pair;
					if (log.isDebugEnabled()) {
						log.debug("ICE selected pair for {} (path={}): {}",
								remotePeerId, describeSelectedPath(pair), pair);
					}
				}
			}
			if (!iceConnected) {
				iceConnected = true;
				onIceConnected();
			}
		} else if (compState == ComponentState.FAILED) {
			if (!iceClosing && !disposed) {
				failChannel(new ChannelException(ChannelException.ErrorCode.ICE_FAILED,
						"ICE connectivity checks failed"));
			}
		}
	}

	private void onIceConnected() {
		if (state == ChannelState.SIGNALING || state == ChannelState.ICE_CONNECTING) {
			transitionTo(ChannelState.QUIC_HANDSHAKING);
		}
		if (!offerer && quicConn == null && quicConfig != null) {
			// Answerer initiates the QUIC client handshake immediately upon ICE connectivity.
			try {
				byte[] scid = randomBytes(QUIC_SCID_LEN);
				quicConn = Connection.connect(null, scid, VIRTUAL_CLIENT_ADDR, VIRTUAL_SERVER_ADDR, quicConfig);
				driveQuicSend();
			} catch (RuntimeException e) {
				failChannel(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
						"Failed to start QUIC client handshake: " + e.getMessage(), e));
			}
		} else if (offerer) {
			replayEarlyQuicPackets();
		}
	}

	// ---- TURN-TCP dynamic socket management -----------------------------------------------------

	private void handleAllocateSocket(PollEvent event) {
		TransportType transport = event.transport();
		InetSocketAddress from = event.from();
		InetSocketAddress to = event.to();
		if (transport != TransportType.TCP || from == null || to == null) {
			return;
		}

		NetClientOptions opts = new NetClientOptions()
				.setConnectTimeout(10_000)
				.setLocalAddress(from.getAddress().getHostAddress());
		NetClient client = vertx.createNetClient(opts);
		pendingNetClients.add(client);
		client.connect(to.getPort(), to.getAddress().getHostAddress()).onComplete(ar -> runOnContext(() -> {
			pendingNetClients.remove(client);
			IceAgent agent = iceAgent;
			if (agent == null || disposed) {
				if (ar.succeeded()) {
					ar.result().close();
				}
				client.close();
				return;
			}
			if (ar.failed()) {
				log.debug("TURN TCP connect {} -> {} failed: {}", from, to, ar.cause().getMessage());
				client.close();
				agent.allocatedSocket(event.streamId(), event.componentId(), transport,
						from, to, null, nowNanos());
				driveIce();
				return;
			}
			NetSocket socket = ar.result();
			InetSocketAddress actualLocal = toInetSocketAddress(socket.localAddress());
			log.debug("TURN TCP connected for {}: {} -> {}", remotePeerId, actualLocal, to);
			SocketTuple tuple = new SocketTuple(actualLocal, to);
			tcpSockets.put(tuple, socket);
			tcpClients.put(tuple, client);
			socket.handler(buf -> onSocketRecv(TransportType.TCP, to, actualLocal, buf));
			socket.closeHandler(v -> runOnContext(() -> {
				tcpSockets.remove(tuple, socket);
				tcpClients.remove(tuple, client);
				client.close();
			}));
			agent.allocatedSocket(event.streamId(), event.componentId(), transport,
					from, to, actualLocal, nowNanos());
			driveIce();
		}));
	}

	private void handleRemoveSocket(PollEvent event) {
		TransportType transport = event.transport();
		InetSocketAddress from = event.from();
		InetSocketAddress to = event.to();
		if (transport == TransportType.TCP && from != null && to != null) {
			SocketTuple tuple = new SocketTuple(from, to);
			NetSocket sock = tcpSockets.remove(tuple);
			if (sock != null) {
				sock.close();
			}
			NetClient client = tcpClients.remove(tuple);
			if (client != null) {
				client.close();
			}
		} else if (transport == TransportType.UDP && from != null) {
			DatagramChannel ch = udpSockets.remove(from);
			if (ch != null) {
				if (cachedUdpTxChannel == ch) {
					cachedUdpTxChannel = null;
					cachedUdpTxFrom = null;
				}
				if (pendingUdpFlushChannel == ch) {
					pendingUdpFlushChannel = null;
				}
				if (pendingUdpFlushExtra != null) {
					pendingUdpFlushExtra.remove(ch);
				}
				ch.flush();
				ch.close();
			}
		}
	}

	// ---- Wire packet I/O ------------------------------------------------------------------------

	private void beginUdpFlushBatch() {
		udpFlushBatchDepth++;
	}

	private void endUdpFlushBatch() {
		if (udpFlushBatchDepth > 0 && --udpFlushBatchDepth == 0) {
			flushPendingUdpChannels();
		}
	}

	private void flushPendingUdpChannels() {
		DatagramChannel primary = pendingUdpFlushChannel;
		if (primary != null) {
			pendingUdpFlushChannel = null;
			if (primary.isActive()) {
				primary.flush();
			}
		}
		List<DatagramChannel> extra = pendingUdpFlushExtra;
		if (extra != null && !extra.isEmpty()) {
			for (DatagramChannel ch : extra) {
				if (ch.isActive()) {
					ch.flush();
				}
			}
			extra.clear();
		}
		udpPendingFlushPackets = 0;
	}

	private @Nullable DatagramChannel resolveCachedUdpTxChannel() {
		if (iceTxRoute.transport() != TransportType.UDP) {
			return null;
		}
		DatagramChannel ch = cachedUdpTxChannel;
		if (ch != null && ch.isActive()) {
			return ch;
		}
		InetSocketAddress from = iceTxRoute.from();
		return from != null ? resolveUdpTxChannel(from) : null;
	}

	private @Nullable DatagramChannel resolveUdpTxChannel(InetSocketAddress from) {
		DatagramChannel cached = cachedUdpTxChannel;
		if (from == cachedUdpTxFrom && cached != null && cached.isActive()) {
			return cached;
		}
		DatagramChannel ch = udpSockets.get(from);
		if (ch != null && ch.isActive()) {
			cachedUdpTxFrom = from;
			cachedUdpTxChannel = ch;
			return ch;
		}
		if (from.equals(cachedUdpTxFrom)) {
			cachedUdpTxFrom = null;
			cachedUdpTxChannel = null;
		}
		return null;
	}

	private void enqueueUdpPacket(DatagramChannel ch, ByteBuf outBuf, InetSocketAddress to) {
		ch.write(new DatagramPacket(outBuf, to), ch.voidPromise());
		if (udpFlushBatchDepth > 0) {
			if (pendingUdpFlushChannel == null) {
				pendingUdpFlushChannel = ch;
			} else if (pendingUdpFlushChannel != ch) {
				if (pendingUdpFlushExtra == null) {
					pendingUdpFlushExtra = new ArrayList<>(4);
				}
				if (!pendingUdpFlushExtra.contains(ch)) {
					pendingUdpFlushExtra.add(ch);
				}
			}
			if (++udpPendingFlushPackets >= UDP_FLUSH_BATCH_SIZE) {
				flushPendingUdpChannels();
			}
		} else {
			ch.flush();
		}
	}

	private void sendWirePacket(TransmitInfo info, ByteBuffer buf) {
		sendWirePacket(info.transport(), info.from(), info.to(), info.length(), buf);
	}

	private void sendWirePacket(TransportType transport, InetSocketAddress from, InetSocketAddress to,
			int len, ByteBuffer buf) {
		if (len <= 0) {
			return;
		}
		buf.flip();

		if (transport == TransportType.UDP) {
			DatagramChannel ch = resolveUdpTxChannel(from);
			if (ch != null) {
				ByteBuf outBuf = ch.alloc().directBuffer(len, len);
				outBuf.writeBytes(buf);
				enqueueUdpPacket(ch, outBuf, to);
			} else {
				log.debug("No UDP socket bound for {}", from);
			}
		} else if (transport == TransportType.TCP) {
			byte[] bytes = new byte[len];
			buf.get(bytes);
			NetSocket sock = tcpSockets.get(new SocketTuple(from, to));
			if (sock != null) {
				sock.write(Buffer.buffer(bytes));
			} else {
				log.debug("No TCP socket connected for {} -> {}", from, to);
			}
		}
	}

	private void onUdpDatagram(InetSocketAddress local, DatagramPacket packet) {
		IceAgent agent = iceAgent;
		if (agent == null || disposed) {
			return;
		}
		InetSocketAddress rawFrom = packet.sender();
		if (rawFrom == null) {
			return;
		}
		ByteBuf content = packet.content();
		int len = content.readableBytes();
		if (len == 0) {
			return;
		}
		if (len > iceRxBuf.capacity()) {
			log.debug("Dropping oversized incoming UDP packet ({} bytes)", len);
			return;
		}

		InetSocketAddress from = normalizeSocketAddress(rawFrom);
		ByteBuffer rxBuf;
		if (content.isDirect() && !content.isReadOnly() && content.nioBufferCount() == 1) {
			rxBuf = content.internalNioBuffer(content.readerIndex(), len);
		} else {
			iceRxBuf.clear();
			iceRxBuf.limit(len);
			content.getBytes(content.readerIndex(), iceRxBuf);
			iceRxBuf.flip();
			rxBuf = iceRxBuf;
		}

		iceDataBuf.clear();
		try {
			agent.handleRecv(iceStreamId, iceComponentId, TransportType.UDP,
					from, local, rxBuf, iceDataBuf, nowNanos(), iceRecvOutcome);
		} catch (IceException e) {
			log.debug("ICE handleRecv error: {}", e.getMessage());
			return;
		}

		int dataLen = iceRecvOutcome.dataLength();
		boolean inPlace = iceRecvOutcome.isInPlace();
		int dataOff = iceRecvOutcome.dataOffset();
		boolean hasMore = iceRecvOutcome.hasMoreData();
		boolean handledAsIce = iceRecvOutcome.handledAsIce();

		if (dataLen > 0) {
			if (inPlace) {
				rxBuf.limit(dataOff + dataLen).position(dataOff);
				udpBatchFedQuic |= handleIncomingQuicPacket(rxBuf);
			} else {
				iceDataBuf.flip();
				udpBatchFedQuic |= handleIncomingQuicPacket(iceDataBuf);
			}
		}
		if (hasMore) {
			while (!disposed) {
				iceDataBuf.clear();
				PendingPacket pending;
				try {
					pending = agent.pollRecv(iceStreamId, iceDataBuf);
				} catch (IceException e) {
					log.debug("ICE pollRecv error: {}", e.getMessage());
					break;
				}
				if (pending == null) {
					break;
				}
				iceDataBuf.flip();
				udpBatchFedQuic |= handleIncomingQuicPacket(iceDataBuf);
			}
		}
		if (handledAsIce && !disposed) {
			// Process ICE state transitions (e.g. candidate pair selection) immediately after
			// consuming payload bytes so subsequent QUIC packets in the same burst see updated state.
			driveIce();
		}
	}

	private void onSocketRecv(TransportType transport, InetSocketAddress from,
			InetSocketAddress local, Buffer packet) {
		IceAgent agent = iceAgent;
		if (agent == null || disposed) {
			return;
		}
		int len = packet.length();
		if (len == 0) {
			return;
		}
		if (transport == TransportType.UDP && len > iceRxBuf.capacity()) {
			log.debug("Dropping oversized incoming UDP packet ({} bytes)", len);
			return;
		}

		boolean anyIceHandled = false;
		boolean fedQuic = false;
		int offset = 0;
		while (offset < len && !disposed) {
			int chunk = Math.min(len - offset, iceRxBuf.capacity());
			iceRxBuf.clear();
			iceRxBuf.put(packet.getBytes(offset, offset + chunk));
			iceRxBuf.flip();
			iceDataBuf.clear();
			offset += chunk;

			try {
				agent.handleRecv(iceStreamId, iceComponentId, transport,
						from, local, iceRxBuf, iceDataBuf, nowNanos(), iceRecvOutcome);
			} catch (IceException e) {
				log.debug("ICE handleRecv error: {}", e.getMessage());
				break;
			}

			int dataLen = iceRecvOutcome.dataLength();
			boolean inPlace = iceRecvOutcome.isInPlace();
			int dataOff = iceRecvOutcome.dataOffset();
			boolean hasMore = iceRecvOutcome.hasMoreData();
			boolean handledAsIce = iceRecvOutcome.handledAsIce();

			if (dataLen > 0) {
				if (inPlace) {
					iceRxBuf.limit(dataOff + dataLen).position(dataOff);
					fedQuic |= handleIncomingQuicPacket(iceRxBuf);
				} else {
					iceDataBuf.flip();
					fedQuic |= handleIncomingQuicPacket(iceDataBuf);
				}
			}
			if (hasMore) {
				while (!disposed) {
					iceDataBuf.clear();
					PendingPacket pending;
					try {
						pending = agent.pollRecv(iceStreamId, iceDataBuf);
					} catch (IceException e) {
						log.debug("ICE pollRecv error: {}", e.getMessage());
						break;
					}
					if (pending == null) {
						break;
					}
					iceDataBuf.flip();
					fedQuic |= handleIncomingQuicPacket(iceDataBuf);
				}
			}
			anyIceHandled |= handledAsIce;
		}

		if (anyIceHandled && !disposed) {
			driveIce();
		}
		if (fedQuic && !disposed) {
			driveQuicAfterRecv();
		}
	}

	// ---- QUIC engine ----------------------------------------------------------------------------

	private Config buildQuicConfig(byte[] expectedRemoteFingerprint, String alpn) {
		TlsConfig tlsConfig = TlsConfig.builder()
				.certChainPem(localCertificate.getCertPem())
				.privKeyPem(localCertificate.getPrivateKeyPem())
				.peerVerifyMode(PeerVerifyMode.VERIFY_FINGERPRINT)
				.expectedPeerCertSha256(expectedRemoteFingerprint)
				.requirePeerCert(true)
				.build();

		Config cfg = new Config(tlsConfig);
		try {
			cfg.setApplicationProtos(alpn);
			cfg.setCcAlgorithm(toQuicheCongestionControl(config.getCongestionControl()));
			cfg.setMaxSendUdpPayloadSize(QUIC_MAX_SEND_UDP_PAYLOAD);
			cfg.setMaxRecvUdpPayloadSize(QUIC_MAX_RECV_UDP_PAYLOAD);
			cfg.discoverPmtu(false);
			cfg.setMaxIdleTimeout(config.getIdleTimeout().toMillis());
			cfg.setInitialMaxData(config.getInitialMaxData());
			cfg.setInitialMaxStreamDataBidiLocal(config.getInitialMaxStreamData());
			cfg.setInitialMaxStreamDataBidiRemote(config.getInitialMaxStreamData());
			cfg.setInitialMaxStreamDataUni(config.getInitialMaxStreamData());
			cfg.setInitialMaxStreamsBidi(config.getMaxBidiStreams());
			cfg.setInitialMaxStreamsUni(config.getMaxUniStreams());
			if (config.getDatagramQueueCapacity() > 0) {
				cfg.enableDgram(true, config.getDatagramQueueCapacity(), config.getDatagramQueueCapacity());
			}
			return cfg;
		} catch (RuntimeException | Error e) {
			cfg.close();
			throw e;
		}
	}

	private static CongestionControlAlgorithm toQuicheCongestionControl(CongestionControl algorithm) {
		return switch (algorithm) {
			case CUBIC -> CongestionControlAlgorithm.CUBIC;
			case RENO -> CongestionControlAlgorithm.RENO;
			case BBR2 -> CongestionControlAlgorithm.BBR2_GCONGESTION;
		};
	}

	private boolean handleIncomingQuicPacket(ByteBuffer pkt) {
		if (!pkt.hasRemaining() || disposed || state == ChannelState.CLOSING || isClosed()) {
			return false;
		}
		Connection conn = quicConn;
		if (conn == null) {
			if (!offerer) {
				// Answerer hasn't created its client QUIC connection yet (ICE not yet marked connected).
				bufferEarlyQuicPacket(pkt);
				return false;
			}
			if (quicConfig == null) {
				// Offerer hasn't received ANSWER yet; buffer until ANSWER arrives.
				bufferEarlyQuicPacket(pkt);
				return false;
			}
			// Offerer acts as QUIC server: accept on first Initial packet.
			PacketHeader header;
			try {
				header = Quiche.headerInfo(pkt, QUIC_SCID_LEN);
			} catch (QuicheException e) {
				log.debug("Ignoring non-QUIC packet before accept: {}", e.getMessage());
				return false;
			}
			if (header.type != PacketType.INITIAL) {
				log.debug("Ignoring non-Initial QUIC packet ({}) before accept", header.type);
				return false;
			}
			try {
				byte[] scid = randomBytes(QUIC_SCID_LEN);
				conn = Connection.accept(scid, null, VIRTUAL_SERVER_ADDR, VIRTUAL_CLIENT_ADDR, quicConfig);
				this.quicConn = conn;
				if (state == ChannelState.SIGNALING || state == ChannelState.ICE_CONNECTING) {
					transitionTo(ChannelState.QUIC_HANDSHAKING);
				}
			} catch (RuntimeException e) {
				failChannel(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
						"Failed to accept QUIC connection: " + e.getMessage(), e));
				return false;
			}
		}

		try {
			while (pkt.hasRemaining()) {
				int consumed = conn.recv(pkt);
				if (consumed < 0) {
					break;
				}
			}
			return true;
		} catch (QuicheException e) {
			handleQuicFailure(e);
			return false;
		}
	}

	private void bufferEarlyQuicPacket(ByteBuffer pkt) {
		if (earlyQuicPackets.size() >= MAX_EARLY_QUIC_PACKETS) {
			return;
		}
		byte[] copy = new byte[pkt.remaining()];
		pkt.get(copy);
		earlyQuicPackets.add(copy);
	}

	private void replayEarlyQuicPackets() {
		if (earlyQuicPackets.isEmpty() || disposed) {
			return;
		}
		if (offerer && quicConfig == null) {
			return;
		}
		boolean fed = false;
		while (!earlyQuicPackets.isEmpty() && !disposed) {
			byte[] pktBytes = earlyQuicPackets.poll();
			if (pktBytes == null) {
				break;
			}
			iceDataBuf.clear();
			iceDataBuf.put(pktBytes);
			iceDataBuf.flip();
			fed |= handleIncomingQuicPacket(iceDataBuf);
		}
		if (fed && !disposed) {
			driveQuicAfterRecv();
		}
	}

	private void driveQuicAfterRecv() {
		Connection conn = quicConn;
		if (conn == null || disposed) {
			return;
		}

		if (!quicEstablished && conn.isEstablished()) {
			onQuicEstablished(conn);
			if (disposed || state == ChannelState.CLOSING || isClosed()) {
				return;
			}
		}

		if (quicEstablished) {
			if (conn.isReadable()) {
				if (config.getDatagramQueueCapacity() > 0 && conn.dgramRecvQueueLen() > 0) {
					drainIncomingDatagrams(conn);
				}
				drainReadableStreams(conn);
			}
			flushAllPendingWrites(conn);
		}

		if (driveQuicSend()) {
			checkQuicTerminalState(conn);
		}
	}

	private void onQuicEstablished(Connection conn) {
		if (config.isRequireIdentityBinding()) {
			byte[] peerCertDer = conn.peerCert();
			try {
				ChannelCertificate.verifyPeerIdentityBinding(peerCertDer, remotePeerId);
			} catch (ChannelException e) {
				log.warn("Peer {} failed Boson Ed25519 identity binding verification: {}",
						remotePeerId, e.getMessage());
				initiateGracefulClose(APP_ERROR_AUTH_FAILED, "identity binding verification failed", e, false);
				return;
			}
		}

		quicEstablished = true;
		cachedMaxDatagramSize = conn.dgramMaxWritableLen();
		byte[] proto = conn.applicationProto();
		if (proto.length > 0) {
			negotiatedAlpn = new String(proto, StandardCharsets.UTF_8);
		}

		cancelTimer(connectTimerId);
		connectTimerId = -1L;
		armKeepaliveTimer();

		if (log.isDebugEnabled()) {
			SelectedPair pair = this.selectedPair;
			log.debug("DataChannel connected to {} in {} ms (alpn={}, path={}, rtt={}, cc={})",
					remotePeerId, elapsedMs(), negotiatedAlpn,
					pair != null ? describeSelectedPath(pair) : "unknown",
					formatInitialRtt(conn), config.getCongestionControl());
		}

		transitionTo(ChannelState.CONNECTED);
		readyPromise.tryComplete(this);
	}

	private void drainIncomingDatagrams(Connection conn) {
		while (!disposed && state == ChannelState.CONNECTED) {
			streamScratchBuf.clear();
			int n;
			try {
				n = conn.dgramRecv(streamScratchBuf);
			} catch (QuicheException e) {
				log.debug("QUIC dgramRecv error: {}", e.getMessage());
				break;
			}
			if (n < 0) {
				break;
			}
			byte[] dgram = new byte[n];
			streamScratchBuf.flip();
			streamScratchBuf.get(dgram);
			invokeListener(() -> listener.onDatagram(this, dgram));
		}
	}

	private DataStream getOrCreateReadableStream(long streamId) {
		DataStream stream = streams.get(streamId);
		if (stream == null) {
			boolean bidi = (streamId & 0x2L) == 0L;
			boolean serverInitiated = (streamId & 0x1L) != 0L;
			boolean localInit = (serverInitiated == offerer);
			stream = new DataStream(this, streamId, bidi, localInit);
			streams.put(streamId, stream);
			DataStream newStream = stream;
			invokeListener(() -> listener.onStream(this, newStream));
		}
		return stream;
	}

	private void drainReadableStreams(Connection conn) {
		long prevId = -1L;
		long streamId = conn.streamReadableNext();
		while (streamId >= 0L && streamId != prevId) {
			if (disposed || state != ChannelState.CONNECTED) {
				return;
			}
			DataStream stream = getOrCreateReadableStream(streamId);
			if (disposed || state != ChannelState.CONNECTED) {
				return;
			}
			drainStreamRead(conn, stream);
			if (disposed || state != ChannelState.CONNECTED) {
				return;
			}
			prevId = streamId;
			streamId = conn.streamReadableNext();
		}
		if (streamId < 0L || disposed || state != ChannelState.CONNECTED) {
			return;
		}
		// Fallback when a stream stayed readable due to local read backpressure: snapshot
		// remaining readable streams so other streams behind the paused stream are still drained.
		long[] readableIds = conn.readable();
		for (long id : readableIds) {
			if (disposed || state != ChannelState.CONNECTED) {
				return;
			}
			DataStream stream = getOrCreateReadableStream(id);
			if (disposed || state != ChannelState.CONNECTED) {
				return;
			}
			drainStreamRead(conn, stream);
		}
	}

	private void drainStreamRead(Connection conn, DataStream stream) {
		if (!stream.nativeOpened) {
			return;
		}
		int maxBuffer = config.getStreamReadBufferBytes();
		while (!disposed && !stream.remoteFinReceived && stream.readError == null) {
			if (!stream.canAcceptMoreReadBytes(maxBuffer)) {
				// Apply QUIC receive flow-control backpressure until the caller consumes or resumes reading.
				break;
			}
			streamScratchBuf.clear();
			StreamResult res;
			try {
				res = conn.streamRecv(stream.getId(), streamScratchBuf);
			} catch (QuicheException e) {
				if (e.error() == QuicheError.STREAM_RESET || e.error() == QuicheError.STREAM_STOPPED) {
					stream.failRead(new ChannelException(ChannelException.ErrorCode.STREAM_RESET,
							e.streamErrorCode(), "Stream " + stream.getId() + " reset by peer", e));
				} else if (e.error() == QuicheError.INVALID_STREAM_STATE) {
					if (conn.streamFinished(stream.getId())) {
						stream.markRemoteFin();
					}
				} else {
					stream.failRead(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
							"Stream read failed: " + e.getMessage(), e));
				}
				break;
			}
			if (res == null) {
				break;
			}
			if (res.fin) {
				stream.remoteFinReceived = true;
			}
			if (res.bytes > 0) {
				byte[] chunk = new byte[res.bytes];
				streamScratchBuf.flip();
				streamScratchBuf.get(chunk);
				stream.onReadChunk(Buffer.buffer(chunk));
			}
			if (res.fin) {
				stream.markRemoteFin();
			}
		}
		maybeEvictStream(stream);
	}

	private void flushAllPendingWrites(Connection conn) {
		if (streamsWithPendingWrites.isEmpty()) {
			readyWriteStreams.clear();
			return;
		}
		long writableId;
		while ((writableId = conn.streamWritableNext()) >= 0L) {
			if (streamsWithPendingWrites.contains(writableId)) {
				readyWriteStreams.add(writableId);
			}
		}
		if (streamsWithPendingWrites.size() > readyWriteStreams.size()) {
			// Probe remaining parked streams directly via streamCapacity():
			// 1. Upstream quiche 0.30.1 Stream::is_writable() uses strict '<'
			//    ((off_back + send_lowat) < max_off), so with send_lowat=1 a stream with
			//    exactly 1 byte of stream credit left is omitted from streamWritableNext()
			//    even after connection credit reopens.
			// 2. streamCapacity() also surfaces remote STOP_SENDING / RESET_STREAM directly
			//    without allocating a Stats snapshot.
			for (Long streamId : streamsWithPendingWrites) {
				if (readyWriteStreams.contains(streamId)) {
					continue;
				}
				try {
					if (conn.streamCapacity(streamId) > 0L) {
						readyWriteStreams.add(streamId);
					}
				} catch (QuicheException e) {
					readyWriteStreams.add(streamId);
				}
			}
		}
		while (!readyWriteStreams.isEmpty() && !disposed && state == ChannelState.CONNECTED) {
			int passSize = readyWriteStreams.size();
			int passBytes = 0;
			for (int i = 0; i < passSize && !readyWriteStreams.isEmpty(); i++) {
				if (disposed || state != ChannelState.CONNECTED) {
					return;
				}
				Iterator<Long> it = readyWriteStreams.iterator();
				Long streamId = it.next();
				it.remove();
				DataStream stream = streams.get(streamId);
				if (stream == null || stream.pendingWrites.isEmpty()) {
					streamsWithPendingWrites.remove(streamId);
					continue;
				}
				int quantum = (streamsWithPendingWrites.size() <= 1) ? Integer.MAX_VALUE : STREAM_WRITE_QUANTUM;
				passBytes += flushStreamWrites(conn, stream, quantum);
			}
			if (passBytes == 0) {
				break;
			}
		}
	}

	private int flushStreamWrites(Connection conn, DataStream stream, int maxWriteBytes) {
		if (stream.flushingWrites) {
			return 0;
		}
		stream.flushingWrites = true;
		boolean acceptedAny = false;
		boolean hitQuantum = false;
		int bytesWritten = 0;
		try {
			while (!disposed && !stream.pendingWrites.isEmpty() && stream.writeError == null) {
				DataStream.PendingWrite entry = stream.pendingWrites.peek();
				if (entry == null) {
					break;
				}
				int remaining = entry.data.length - entry.offset;
				int chunkLen;
				if (remaining == 0) {
					// Zero-byte write / FIN does not consume data flow-control capacity or write quantum.
					chunkLen = 0;
				} else {
					if (bytesWritten >= maxWriteBytes) {
						hitQuantum = true;
						break;
					}
					long capacity;
					try {
						capacity = conn.streamCapacity(stream.getId());
					} catch (QuicheException e) {
						if (e.error() == QuicheError.STREAM_STOPPED || e.error() == QuicheError.STREAM_RESET) {
							failWriteFromStreamProbe(conn, stream, e);
							break;
						} else if (e.error() == QuicheError.INVALID_STREAM_STATE) {
							// Stream may not yet be materialized or may already be finished; let streamSend decide.
							capacity = remaining;
						} else {
							stream.failWrite(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
									"Stream write capacity check failed: " + e.getMessage(), e));
							break;
						}
					}
					if (capacity <= 0L) {
						if (armStreamWriteWatermark(conn, stream)) {
							continue;
						}
						break;
					}
					int budget = maxWriteBytes - bytesWritten;
					chunkLen = (int) Math.min(Math.min(remaining, capacity),
							Math.min(streamScratchBuf.capacity(), budget));
				}

				boolean sendFin = entry.fin && (entry.offset + chunkLen == entry.data.length);
				streamScratchBuf.clear();
				if (chunkLen > 0) {
					streamScratchBuf.put(entry.data, entry.offset, chunkLen);
				}
				streamScratchBuf.flip();

				int written;
				try {
					written = conn.streamSend(stream.getId(), streamScratchBuf, sendFin);
				} catch (QuicheException e) {
					failWriteFromQuicheException(stream, e);
					break;
				}

				if (written < 0) {
					if (remaining > 0) {
						armStreamWriteWatermark(conn, stream);
					}
					break;
				}

				entry.offset += written;
				if (written > 0) {
					bytesWritten += written;
					stream.recordWriteBytesAccepted(written);
					acceptedAny = true;
				}
				if (entry.offset == entry.data.length) {
					if (entry.fin) {
						stream.localFinSent = true;
					}
					stream.pendingWrites.poll();
					if (stream.pendingWrites.isEmpty()) {
						streamsWithPendingWrites.remove(stream.getId());
						readyWriteStreams.remove(stream.getId());
					}
					maybeEvictStream(stream);
					entry.promise.tryComplete();
				} else if (written == 0) {
					// Guard against unexpected zero-progress return on non-empty write.
					break;
				}
			}
			if (stream.pendingWrites.isEmpty() || stream.writeError != null) {
				streamsWithPendingWrites.remove(stream.getId());
				readyWriteStreams.remove(stream.getId());
			} else if (hitQuantum) {
				readyWriteStreams.add(stream.getId());
			}
			maybeEvictStream(stream);
		} finally {
			stream.flushingWrites = false;
		}
		if (acceptedAny && !disposed && stream.writeError == null) {
			context.defer(stream::maybeNotifyDrain);
		}
		return bytesWritten;
	}

	private boolean armStreamWriteWatermark(Connection conn, DataStream stream) {
		// Always arm with watermark 1: quiche checks send_lowat against min(cwnd_available,
		// max_tx_data - tx_data, stream_cap), so a larger threshold can stall a parked stream
		// when CUBIC/Reno shrinks CWND to 2*MSS (2,400 B) or when only small credit remains.
		try {
			if (conn.streamWritable(stream.getId(), 1L)) {
				// Capacity is already positive; verify before retrying to avoid spinning.
				return conn.streamCapacity(stream.getId()) > 0L;
			}
			return false;
		} catch (QuicheException e) {
			if (e.error() == QuicheError.STREAM_STOPPED || e.error() == QuicheError.STREAM_RESET) {
				failWriteFromStreamProbe(conn, stream, e);
			}
			return false;
		}
	}

	private void failWriteFromStreamProbe(Connection conn, DataStream stream, QuicheException capacityError) {
		// streamCapacity()/streamWritable() do not carry the peer's STOP_SENDING application error
		// code; probe streamSend() with an empty buffer to surface the exact peer code.
		streamScratchBuf.clear();
		streamScratchBuf.flip();
		try {
			conn.streamSend(stream.getId(), streamScratchBuf, false);
		} catch (QuicheException e) {
			failWriteFromQuicheException(stream, e);
			return;
		}
		failWriteFromQuicheException(stream, capacityError);
	}

	private void failWriteFromQuicheException(DataStream stream, QuicheException e) {
		if (e.error() == QuicheError.STREAM_STOPPED || e.error() == QuicheError.STREAM_RESET) {
			stream.failWrite(new ChannelException(ChannelException.ErrorCode.STREAM_RESET,
					e.streamErrorCode(), "Stream " + stream.getId() + " stopped by peer", e));
		} else {
			stream.failWrite(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
					"Stream write failed: " + e.getMessage(), e));
		}
	}

	boolean maybeEvictStream(DataStream stream) {
		if (stream.isFullyTerminated()) {
			boolean removed = streams.remove(stream.getId(), stream);
			streamsWithPendingWrites.remove(stream.getId());
			readyWriteStreams.remove(stream.getId());
			return removed;
		}
		return false;
	}

	private boolean sendQuicPacketViaScratchBuf(IceAgent agent, ByteBuffer quicPayload, long now) {
		iceTxBuf.clear();
		try {
			int wireLen = agent.sendData(iceStreamId, iceComponentId, quicPayload, iceTxBuf, now, iceTxRoute);
			TransportType transport = iceTxRoute.transport();
			InetSocketAddress from = iceTxRoute.from();
			InetSocketAddress to = iceTxRoute.to();
			if (wireLen > 0 && transport != null && from != null && to != null) {
				sendWirePacket(transport, from, to, wireLen, iceTxBuf);
			}
			return true;
		} catch (IceException e) {
			if (e.error() == IceError.RESOURCE_NOT_FOUND) {
				// Selected pair temporarily unavailable; QUIC will retransmit via its PTO timer.
				log.debug("ICE selected pair unavailable during QUIC send; deferring to QUIC retransmission");
				return false;
			}
			log.warn("ICE sendData failed: {}", e.getMessage());
			return false;
		}
	}

	private boolean driveQuicSend() {
		Connection conn = quicConn;
		IceAgent agent = iceAgent;
		if (conn == null || agent == null || disposed) {
			return false;
		}
		if (conn.isDraining() || conn.isClosed()) {
			scheduleQuicTimer(conn);
			return true;
		}

		long now = nowNanos();
		beginUdpFlushBatch();
		try {
			while (!disposed) {
				quicTxBuf.clear();
				int quicLen;
				try {
					quicLen = conn.sendPacket(quicTxBuf);
				} catch (QuicheException e) {
					handleQuicFailure(e);
					return false;
				}
				if (quicLen < 0) {
					break;
				}
				quicTxBuf.flip();

				DatagramChannel udpCh = resolveCachedUdpTxChannel();
				if (udpCh != null) {
					int cap = quicLen + UDP_TX_FRAMING_HEADROOM;
					ByteBuf outBuf = udpCh.alloc().directBuffer(cap, cap);
					boolean transferred = false;
					try {
						if (outBuf.nioBufferCount() != 1) {
							outBuf.release();
							transferred = true;
							if (!sendQuicPacketViaScratchBuf(agent, quicTxBuf, now)) {
								break;
							}
							continue;
						}
						// Preserve Netty's slab slice position/limit; do not call clear() on internalNioBuffer.
						ByteBuffer outNio = outBuf.internalNioBuffer(0, cap);
						int wireLen = agent.sendData(iceStreamId, iceComponentId, quicTxBuf, outNio, now, iceTxRoute);
						TransportType transport = iceTxRoute.transport();
						InetSocketAddress from = iceTxRoute.from();
						InetSocketAddress to = iceTxRoute.to();
						if (wireLen > 0 && transport != null && from != null && to != null) {
							if (transport == TransportType.UDP) {
								DatagramChannel actualCh = resolveUdpTxChannel(from);
								if (actualCh != null && actualCh.isActive()) {
									outBuf.writerIndex(wireLen);
									enqueueUdpPacket(actualCh, outBuf, to);
									transferred = true;
								} else {
									log.debug("No UDP socket bound for {}", from);
								}
							} else if (transport == TransportType.TCP) {
								byte[] bytes = new byte[wireLen];
								outBuf.getBytes(0, bytes);
								NetSocket sock = tcpSockets.get(new SocketTuple(from, to));
								if (sock != null) {
									sock.write(Buffer.buffer(bytes));
								} else {
									log.debug("No TCP socket connected for {} -> {}", from, to);
								}
							}
						}
					} catch (IceException e) {
						if (e.error() == IceError.BUFFER_TOO_SHORT) {
							outBuf.release();
							transferred = true;
							if (!sendQuicPacketViaScratchBuf(agent, quicTxBuf, now)) {
								break;
							}
							continue;
						}
						if (e.error() == IceError.RESOURCE_NOT_FOUND) {
							log.debug("ICE selected pair unavailable during QUIC send; deferring to QUIC retransmission");
							break;
						}
						log.warn("ICE sendData failed: {}", e.getMessage());
						break;
					} finally {
						if (!transferred) {
							outBuf.release();
						}
					}
				} else if (!sendQuicPacketViaScratchBuf(agent, quicTxBuf, now)) {
					break;
				}
			}
		} finally {
			endUdpFlushBatch();
		}

		scheduleQuicTimer(conn, false);
		return false;
	}

	private void cancelQuicTimer() {
		cancelTimer(quicTimerId);
		quicTimerId = -1L;
		quicTimerDeadlineNanos = Long.MIN_VALUE;
	}

	private void scheduleQuicTimer(Connection conn) {
		scheduleQuicTimer(conn, true);
	}

	private void scheduleQuicTimer(Connection conn, boolean checkClosed) {
		if (disposed || (checkClosed && conn.isClosed())) {
			cancelQuicTimer();
			return;
		}
		long timeoutMs = conn.timeoutAsMillis();
		if (timeoutMs < 0) {
			cancelQuicTimer();
			return;
		}
		long delayMs = Math.max(1L, timeoutMs);
		long desiredDeadline = MonotonicClock.elapsedNanos() + TimeUnit.MILLISECONDS.toNanos(delayMs);
		if (quicTimerId != -1L && quicTimerDeadlineNanos <= desiredDeadline) {
			// Preserve an already-armed earlier deadline instead of churning the timer wheel
			// on every packet while deadlines slide forward.
			return;
		}
		cancelQuicTimer();
		quicTimerDeadlineNanos = desiredDeadline;
		quicTimerId = context.setTimer(delayMs, id -> {
			quicTimerId = -1L;
			quicTimerDeadlineNanos = Long.MIN_VALUE;
			onQuicTimeout();
		});
	}

	private void onQuicTimeout() {
		Connection conn = quicConn;
		if (conn == null || disposed) {
			return;
		}
		try {
			conn.onTimeout();
		} catch (QuicheException e) {
			handleQuicFailure(e);
			return;
		}
		if (driveQuicSend()) {
			checkQuicTerminalState(conn);
		}
	}

	private void checkQuicTerminalState(Connection conn) {
		if (disposed || state == ChannelState.CLOSING || isClosed()) {
			return;
		}
		if (!conn.isClosed() && !conn.isDraining()) {
			return;
		}

		ConnectionError localErr = conn.localError();
		ConnectionError peerErr = conn.peerError();

		if (isTlsCryptoError(localErr) || isTlsCryptoError(peerErr)) {
			ConnectionError err = isTlsCryptoError(localErr) ? localErr : peerErr;
			long code = err != null ? err.code : 0L;
			failChannel(new ChannelException(ChannelException.ErrorCode.AUTH_FAILED, code,
					"QUIC TLS authentication failed (error=0x" + Long.toHexString(code) + ")", null));
			return;
		}

		if (conn.isTimedOut()) {
			failChannel(new ChannelException(ChannelException.ErrorCode.TIMEOUT,
					"QUIC connection idle timeout"));
			return;
		}

		if (peerErr != null) {
			if (peerErr.code == 0L) {
				initiateGracefulClose(0L, "peer closed", null, false);
			} else {
				String reason = new String(peerErr.reason(), StandardCharsets.UTF_8);
				ChannelException cause;
				if (peerErr.application && peerErr.code == APP_ERROR_AUTH_FAILED) {
					cause = new ChannelException(ChannelException.ErrorCode.AUTH_FAILED, peerErr.code,
							"Peer rejected authentication: " + reason, null);
				} else if (!peerErr.application) {
					cause = new ChannelException(ChannelException.ErrorCode.QUIC_ERROR, peerErr.code,
							"Peer closed with QUIC transport error 0x" + Long.toHexString(peerErr.code)
									+ (reason.isEmpty() ? "" : ": " + reason), null);
				} else {
					cause = new ChannelException(ChannelException.ErrorCode.CLOSED, peerErr.code,
							"Peer closed with application error " + peerErr.code
									+ (reason.isEmpty() ? "" : ": " + reason), null);
				}
				initiateGracefulClose(0L, "peer closed: " + reason, cause, false);
			}
			return;
		}

		if (localErr != null && (!localErr.application || localErr.code != 0L)) {
			failChannel(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR, localErr.code,
					"QUIC connection closed with error " + localErr.code, null));
			return;
		}

		initiateGracefulClose(0L, "connection closed", null, false);
	}

	private void handleQuicFailure(QuicheException e) {
		if (e.error() == QuicheError.TLS_FAIL || e.error() == QuicheError.CRYPTO_FAIL) {
			failChannel(new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"QUIC TLS verification failed: " + e.getMessage(), e));
		} else {
			failChannel(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
					"QUIC transport error: " + e.getMessage(), e));
		}
	}

	private static boolean isTlsCryptoError(@Nullable ConnectionError err) {
		return err != null && !err.application && err.code >= 0x100L && err.code <= 0x1ffL;
	}

	// ---- Stream operations invoked from DataStream ----------------------------------------------

	<T extends @Nullable Object> Future<T> failedContextFuture(Throwable cause) {
		return context.failedFuture(cause);
	}

	Future<Void> enqueueStreamWrite(DataStream stream, byte[] data, boolean fin) {
		Promise<Void> promise = context.promise();
		runOnContext(() -> {
			Connection conn = quicConn;
			if (state != ChannelState.CONNECTED || conn == null || conn.isClosed() || conn.isDraining()) {
				stream.onWriteRejectedBeforeQueue(data.length);
				promise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
						"Channel is closed"));
				return;
			}
			if (stream.writeError != null) {
				stream.onWriteRejectedBeforeQueue(data.length);
				promise.tryFail(stream.writeError);
				return;
			}
			if (stream.localFinQueued || stream.localFinSent) {
				stream.onWriteRejectedBeforeQueue(data.length);
				if (fin && data.length == 0) {
					// Idempotent empty end(): mirror the original end() outcome.
					Future<Void> existingEnd = stream.endFuture;
					if (existingEnd != null) {
						existingEnd.onComplete(ar -> {
							if (ar.succeeded()) {
								promise.tryComplete();
							} else {
								promise.tryFail(ar.cause());
							}
						});
					} else {
						promise.tryComplete();
					}
					return;
				}
				promise.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED,
						"Stream " + stream.getId() + " write direction already finished"));
				return;
			}
			if (fin) {
				stream.localFinQueued = true;
				stream.endFuture = promise.future();
			}
			boolean hadPending = !stream.pendingWrites.isEmpty();
			stream.pendingWrites.add(new DataStream.PendingWrite(data, fin, promise));
			streamsWithPendingWrites.add(stream.getId());
			if (!stream.flushingWrites && (!hadPending || readyWriteStreams.contains(stream.getId()))) {
				readyWriteStreams.remove(stream.getId());
				int quantum = (streamsWithPendingWrites.size() <= 1) ? Integer.MAX_VALUE : STREAM_WRITE_QUANTUM;
				flushStreamWrites(conn, stream, quantum);
				if (!readyWriteStreams.isEmpty() && !disposed && state == ChannelState.CONNECTED) {
					flushAllPendingWrites(conn);
				}
				driveQuicSend();
			}
		});

		return promise.future();
	}

	void resumeStreamRead(DataStream stream) {
		Connection conn = quicConn;
		if (conn != null && !disposed && state == ChannelState.CONNECTED) {
			drainStreamRead(conn, stream);
			driveQuicSend();
		}
	}

	Future<Void> resetStream(DataStream stream, long errorCode) {
		Promise<Void> promise = context.promise();
		runOnContext(() -> {
			Connection conn = quicConn;
			if (conn != null && !disposed && !conn.isClosed() && !conn.isDraining()) {
				if (stream.isWritable() && !stream.localFinSent) {
					try {
						conn.streamShutdown(stream.getId(), Shutdown.WRITE, errorCode);
					} catch (QuicheException ignored) {
						// Stream may not have been opened on wire yet.
					}
				}
				if (stream.isReadable() && !stream.remoteFinReceived) {
					try {
						conn.streamShutdown(stream.getId(), Shutdown.READ, errorCode);
					} catch (QuicheException ignored) {
						// Stream may already be finished.
					}
				}
				driveQuicSend();
			}
			streamsWithPendingWrites.remove(stream.getId());
			readyWriteStreams.remove(stream.getId());
			stream.failAll(new ChannelException(ChannelException.ErrorCode.STREAM_RESET, errorCode,
					"Stream " + stream.getId() + " reset locally (code=" + errorCode + ")", null));
			maybeEvictStream(stream);
			promise.tryComplete();
		});
		return promise.future();
	}

	// ---- Timers & teardown ----------------------------------------------------------------------

	private void armConnectTimeout() {
		long timeoutMs = config.getConnectTimeout().toMillis();
		connectTimerId = context.setTimer(timeoutMs, id -> {
			connectTimerId = -1L;
			if (!isConnected() && !isClosed() && state != ChannelState.CLOSING) {
				failChannel(new ChannelException(ChannelException.ErrorCode.TIMEOUT,
						"Channel connection timed out after " + timeoutMs + " ms (state=" + state + ")"));
			}
		});
	}

	private void armKeepaliveTimer() {
		long intervalMs = config.getKeepaliveInterval().toMillis();
		if (intervalMs <= 0L) {
			return;
		}
		keepaliveTimerId = context.setPeriodic(intervalMs, id -> {
			Connection conn = quicConn;
			if (state != ChannelState.CONNECTED || conn == null || disposed || conn.isClosed() || conn.isDraining()) {
				return;
			}
			try {
				conn.sendAckEliciting();
				driveQuicSend();
			} catch (QuicheException e) {
				log.debug("Keepalive sendAckEliciting failed: {}", e.getMessage());
			}
		});
	}

	private void failChannel(Throwable cause) {
		initiateGracefulClose(0L, cause.getMessage() != null ? cause.getMessage() : "failed", cause, false);
	}

	private void initiateGracefulClose(long appErrorCode, String reason,
			@Nullable Throwable cause, boolean skipSignalingClose) {
		if (disposed || state == ChannelState.CLOSING || isClosed()) {
			return;
		}
		if (cause != null && terminalCause == null) {
			terminalCause = cause;
		}
		if (log.isDebugEnabled()) {
			if (cause instanceof ChannelException ce) {
				long errCode = ce.getApplicationErrorCode() != 0L ? ce.getApplicationErrorCode() : appErrorCode;
				if (errCode != 0L) {
					log.debug("Closing DataChannel to {} after {} ms (state={}, code={}, appErrorCode={})",
							remotePeerId, elapsedMs(), state, ce.getCode(), errCode);
				} else {
					log.debug("Closing DataChannel to {} after {} ms (state={}, code={})",
							remotePeerId, elapsedMs(), state, ce.getCode());
				}
			} else if (cause != null) {
				log.debug("Closing DataChannel to {} after {} ms (state={}, error={})",
						remotePeerId, elapsedMs(), state, cause.getClass().getSimpleName());
			} else if (appErrorCode != 0L) {
				log.debug("Closing DataChannel to {} after {} ms (state={}, appErrorCode={})",
						remotePeerId, elapsedMs(), state, appErrorCode);
			} else {
				log.debug("Closing DataChannel to {} after {} ms (state={})",
						remotePeerId, elapsedMs(), state);
			}
		}
		transitionTo(ChannelState.CLOSING);

		cancelTimer(connectTimerId);
		connectTimerId = -1L;
		cancelTimer(keepaliveTimerId);
		keepaliveTimerId = -1L;
		cancelQuicTimer();

		Connection conn = quicConn;
		if (log.isDebugEnabled() && quicEstablished && conn != null) {
			try {
				Stats stats = conn.stats();
				log.debug("DataChannel summary for {} (sent={} pkts/{} B, recv={} pkts/{} B, lost={}, retrans={})",
						remotePeerId, stats.sent(), stats.sentBytes(), stats.recv(), stats.recvBytes(),
						stats.lost(), stats.retrans());
			} catch (RuntimeException ignored) {
			}
		}
		if (conn != null && !conn.isClosed() && !conn.isDraining()) {
			try {
				conn.close(true, appErrorCode, reason.getBytes(StandardCharsets.UTF_8));
				driveQuicSend();
			} catch (RuntimeException e) {
				log.debug("Error sending QUIC CONNECTION_CLOSE: {}", e.getMessage());
			}
		}
		if (!skipSignalingClose && initialSignalSent) {
			// Also retire any lingering signaling snapshot (e.g., DHT OFFER/ANSWER) with a CLOSE tombstone.
			try {
				CompletableFuture<Void> closeSend = signaling.send(remotePeerId, SignalMessage.builder(SignalType.CLOSE, sessionId)
						.reasonCode((int) appErrorCode)
						.build());
				if (closeSend != null && !closeSend.isDone()) {
					// Bound wait so a stalled SignalingChannel cannot hold a peer slot indefinitely.
					long closeWaitMs = Math.max(1L,
							Math.min(config.getConnectTimeout().toMillis(), SIGNALING_CLOSE_TIMEOUT_MS));
					signalingCloseTimerId = context.setTimer(closeWaitMs, id -> {
						signalingCloseTimerId = -1L;
						log.debug("Timed out after {} ms waiting for signaling CLOSE to {}", closeWaitMs, remotePeerId);
						signalingClosePromise.tryComplete();
					});
					closeSend.whenComplete((ignored, err) -> runOnContext(() -> {
						cancelTimer(signalingCloseTimerId);
						signalingCloseTimerId = -1L;
						signalingClosePromise.tryComplete();
					}));
				} else {
					signalingClosePromise.tryComplete();
				}
			} catch (RuntimeException e) {
				log.debug("Error sending signaling CLOSE to {}: {}", remotePeerId, e.getMessage());
				signalingClosePromise.tryComplete();
			}
		} else {
			signalingClosePromise.tryComplete();
		}

		IceAgent agent = iceAgent;
		if (agent != null && !iceClosing) {
			iceClosing = true;
			try {
				agent.initiateClose(nowNanos());
				// Bound graceful TURN DELETE wait so unreachable TURN servers cannot stall disposal.
				closeTimerId = context.setTimer(GRACEFUL_CLOSE_TIMEOUT_MS, id -> {
					closeTimerId = -1L;
					finalizeClose();
				});
				driveIce();
				return;
			} catch (RuntimeException e) {
				log.debug("ICE initiateClose failed: {}", e.getMessage());
			}
		}

		finalizeClose();
	}

	private void finalizeClose() {
		if (disposed) {
			return;
		}
		disposed = true;

		cancelTimer(iceTimerId);
		iceTimerId = -1L;
		cancelQuicTimer();
		cancelTimer(connectTimerId);
		connectTimerId = -1L;
		cancelTimer(keepaliveTimerId);
		keepaliveTimerId = -1L;
		cancelTimer(closeTimerId);
		closeTimerId = -1L;

		Connection conn = quicConn;
		quicConn = null;
		if (conn != null) {
			try {
				conn.close();
			} catch (RuntimeException ignored) {
			}
		}

		Config cfg = quicConfig;
		quicConfig = null;
		if (cfg != null) {
			try {
				cfg.close();
			} catch (RuntimeException ignored) {
			}
		}

		IceAgent agent = iceAgent;
		iceAgent = null;
		if (agent != null) {
			try {
				agent.close();
			} catch (RuntimeException ignored) {
			}
		}

		cachedUdpTxChannel = null;
		cachedUdpTxFrom = null;
		iceTxRoute.reset();
		pendingUdpFlushChannel = null;
		if (pendingUdpFlushExtra != null) {
			pendingUdpFlushExtra.clear();
		}
		udpPendingFlushPackets = 0;
		for (DatagramChannel ch : udpSockets.values()) {
			ch.flush();
			ch.close();
		}
		udpSockets.clear();

		for (NetSocket sock : tcpSockets.values()) {
			sock.close();
		}
		tcpSockets.clear();

		for (NetClient client : tcpClients.values()) {
			client.close();
		}
		tcpClients.clear();

		for (NetClient client : pendingNetClients) {
			client.close();
		}
		pendingNetClients.clear();
		loggedRemoteCandidates = null;

		Throwable cause = terminalCause;
		ChannelException streamCloseErr = cause instanceof ChannelException ce
				? ce
				: new ChannelException(ChannelException.ErrorCode.CLOSED, "Channel closed", cause);
		List<DataStream> remainingStreams = new ArrayList<>(streams.values());
		streams.clear();
		streamsWithPendingWrites.clear();
		readyWriteStreams.clear();
		for (DataStream stream : remainingStreams) {
			stream.failAll(streamCloseErr);
		}

		ChannelState finalState = cause != null ? ChannelState.FAILED : ChannelState.CLOSED;
		if (silentYield) {
			state = finalState;
		} else {
			transitionTo(finalState);
		}

		readyPromise.tryFail(cause != null ? cause
				: new ChannelException(ChannelException.ErrorCode.CLOSED, "Channel closed before connecting"));
		closePromise.tryComplete();

		if (onTerminateCallback != null) {
			try {
				onTerminateCallback.accept(this);
			} catch (RuntimeException e) {
				log.warn("Error in channel terminate callback", e);
			}
		}

		if (!silentYield) {
			invokeListener(() -> listener.onClosed(this, cause));
		}
	}

	// ---- Helpers --------------------------------------------------------------------------------

	private void transitionTo(ChannelState newState) {
		if (state == newState) {
			return;
		}
		state = newState;
		if (!silentYield) {
			invokeListener(() -> listener.onStateChanged(this, newState));
		}
	}

	private void invokeListener(Runnable action) {
		try {
			action.run();
		} catch (RuntimeException e) {
			log.warn("Unhandled exception in DataChannelListener", e);
		}
	}

	void runOnContext(Runnable action) {
		context.run(action);
	}

	void deferOnContext(Runnable action) {
		context.defer(action);
	}

	private void cancelTimer(long timerId) {
		if (timerId >= 0L) {
			context.cancelTimer(timerId);
		}
	}

	private long nowNanos() {
		long delta = MonotonicClock.elapsedNanos() - startNanos;
		return delta < 0L ? 0L : delta;
	}

	private long elapsedMs() {
		return TimeUnit.NANOSECONDS.toMillis(nowNanos());
	}

	private static String describeSelectedPath(SelectedPair pair) {
		Candidate local = pair.local();
		Candidate remote = pair.remote();
		SelectedTurn localTurn = pair.localTurn();
		boolean localRelayed = localTurn != null
				|| (local != null && local.type() == CandidateType.RELAYED);
		boolean remoteRelayed = remote != null && remote.type() == CandidateType.RELAYED;
		String localDesc = local != null ? local.type().name() : "UNKNOWN";
		if (localTurn != null) {
			localDesc = localDesc + "/TURN-" + localTurn.transport();
		}
		String remoteDesc = remote != null ? remote.type().name() : "UNKNOWN";
		return (localRelayed || remoteRelayed ? "relayed" : "direct")
				+ " (" + localDesc + " <-> " + remoteDesc + ")";
	}

	private static String formatInitialRtt(Connection conn) {
		try {
			PathStats ps = conn.pathStats(0);
			return String.format(Locale.ROOT, "%.1f ms", ps.rtt() / 1_000_000.0);
		} catch (RuntimeException e) {
			return "n/a";
		}
	}

	private List<InetAddress> selectLocalBindAddresses() throws SocketException {
		if (!config.getBindAddresses().isEmpty()) {
			return config.getBindAddresses();
		}
		Set<InetAddress> result = new LinkedHashSet<>();
		Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
		while (ifaces != null && ifaces.hasMoreElements()) {
			NetworkInterface iface = ifaces.nextElement();
			if (!iface.isUp() || iface.isLoopback() || iface.isPointToPoint() || iface.isVirtual()) {
				continue;
			}
			Enumeration<InetAddress> addrs = iface.getInetAddresses();
			while (addrs.hasMoreElements()) {
				InetAddress addr = addrs.nextElement();
				if (addr.isLoopbackAddress() || addr.isAnyLocalAddress()
						|| addr.isMulticastAddress() || addr.isLinkLocalAddress()) {
					continue;
				}
				result.add(stripScopeId(addr));
			}
		}
		if (result.isEmpty()) {
			result.add(InetAddress.getLoopbackAddress());
		}
		return new ArrayList<>(result);
	}

	private static @Nullable InetAddress selectOutboundLocalIp(InetSocketAddress target,
			List<InetAddress> hostIps) {
		InetAddress targetAddr = target.getAddress();
		if (targetAddr.isLoopbackAddress()) {
			return targetAddr;
		}
		// Query the OS routing table with a connected UDP socket (sends no network packets).
		try (java.net.DatagramSocket probe = new java.net.DatagramSocket()) {
			probe.connect(targetAddr, target.getPort());
			InetAddress local = probe.getLocalAddress();
			if (local != null && !local.isAnyLocalAddress()) {
				return stripScopeId(local);
			}
		} catch (IOException ignored) {
			// Fall back to discovered host interface list below.
		}
		boolean wantV6 = targetAddr instanceof Inet6Address;
		for (InetAddress ip : hostIps) {
			if ((ip instanceof Inet6Address) == wantV6) {
				return ip;
			}
		}
		return null;
	}

	private static InetAddress stripScopeId(InetAddress addr) {
		if (addr instanceof Inet6Address) {
			try {
				return InetAddress.getByAddress(addr.getAddress());
			} catch (UnknownHostException ignored) {
				return addr;
			}
		}
		return addr;
	}

	private static InetSocketAddress normalizeSocketAddress(InetSocketAddress addr) {
		InetAddress ip = addr.getAddress();
		if (ip instanceof Inet6Address ipv6 && ipv6.getScopeId() != 0) {
			return new InetSocketAddress(stripScopeId(ipv6), addr.getPort());
		}
		return addr;
	}

	private static InetSocketAddress toInetSocketAddress(SocketAddress addr) {
		try {
			String host = addr.hostAddress() != null ? addr.hostAddress() : addr.host();
			InetAddress ip = stripScopeId(InetAddress.getByName(host));
			return new InetSocketAddress(ip, addr.port());
		} catch (UnknownHostException e) {
			throw new IllegalStateException("Failed to parse bound socket address " + addr, e);
		}
	}

	private static byte[] randomBytes(int len) {
		byte[] out = new byte[len];
		RANDOM.nextBytes(out);
		return out;
	}

	private static Throwable unwrapCompletionException(Throwable err) {
		Throwable cur = err;
		while ((cur instanceof java.util.concurrent.CompletionException
				|| cur instanceof java.util.concurrent.ExecutionException) && cur.getCause() != null) {
			cur = cur.getCause();
		}
		return cur;
	}

	private static final class ResolvedIceServer {
		final IceServer server;
		final InetSocketAddress serverAddress;
		final @Nullable InetAddress outboundIp;

		ResolvedIceServer(IceServer server, InetSocketAddress serverAddress, @Nullable InetAddress outboundIp) {
			this.server = server;
			this.serverAddress = serverAddress;
			this.outboundIp = outboundIp;
		}
	}

	private static final class NetworkDiscovery {
		final List<InetAddress> hostIps;
		final List<ResolvedIceServer> servers;

		NetworkDiscovery(List<InetAddress> hostIps, List<ResolvedIceServer> servers) {
			this.hostIps = hostIps;
			this.servers = servers;
		}
	}

	private final class UdpChannelHandler extends ChannelInboundHandlerAdapter {
		@Nullable InetSocketAddress localAddr;

		@Override
		public void channelRead(ChannelHandlerContext ctx, Object msg) {
			if (!(msg instanceof DatagramPacket pkt)) {
				ReferenceCountUtil.release(msg);
				return;
			}
			try {
				InetSocketAddress local = localAddr;
				if (local == null || disposed) {
					return;
				}
				ContextInternal prev = ctxInternal.beginDispatch();
				try {
					onUdpDatagram(local, pkt);
				} catch (Throwable t) {
					ctxInternal.reportException(t);
				} finally {
					ctxInternal.endDispatch(prev);
				}
			} finally {
				pkt.release();
			}
		}

		@Override
		public void channelReadComplete(ChannelHandlerContext ctx) {
			if (!udpBatchFedQuic || disposed) {
				udpBatchFedQuic = false;
				return;
			}
			udpBatchFedQuic = false;
			ContextInternal prev = ctxInternal.beginDispatch();
			try {
				driveQuicAfterRecv();
			} catch (Throwable t) {
				ctxInternal.reportException(t);
			} finally {
				ctxInternal.endDispatch(prev);
			}
		}

		@Override
		public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
			log.debug("UDP socket error on {}: {}", localAddr, cause.getMessage());
		}
	}

	private static final class SocketTuple {
		final InetSocketAddress local;
		final InetSocketAddress remote;

		SocketTuple(InetSocketAddress local, InetSocketAddress remote) {
			this.local = local;
			this.remote = remote;
		}

		@Override
		public boolean equals(Object other) {
			if (this == other)
				return true;

			if (other instanceof SocketTuple that)
				return local.equals(that.local) && remote.equals(that.remote);

			return false;
		}

		@Override
		public int hashCode() {
			return Objects.hash(local, remote);
		}
	}
}
