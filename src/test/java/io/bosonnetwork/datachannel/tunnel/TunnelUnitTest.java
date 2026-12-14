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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;

import io.vertx.core.Vertx;
import org.junit.jupiter.api.Test;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.datachannel.ChannelException;
import io.bosonnetwork.datachannel.CongestionControl;
import io.bosonnetwork.datachannel.DataChannelConfig;
import io.bosonnetwork.datachannel.DataChannelManager;
import io.bosonnetwork.datachannel.IncomingOffer;
import io.bosonnetwork.datachannel.SignalMessage;
import io.bosonnetwork.datachannel.SignalType;
import io.bosonnetwork.datachannel.SignalingChannel;
import io.bosonnetwork.utils.StringUtils;

class TunnelUnitTest {
	@Test
	void tunnelEndpointValidationAndFormatting() {
		TunnelEndpoint ep = TunnelEndpoint.of(" 127.0.0.1 ", 8080);
		assertEquals("127.0.0.1", ep.getHost());
		assertEquals(8080, ep.getPort());
		assertFalse(ep.isEphemeral());
		assertEquals("127.0.0.1:8080", ep.toString());
		assertSame(ep, ep.requireConnectable());
		assertEquals(ep, TunnelEndpoint.localhost(8080));
		assertEquals(ep.hashCode(), TunnelEndpoint.localhost(8080).hashCode());

		TunnelEndpoint eph = TunnelEndpoint.ephemeralLocalhost();
		assertEquals("127.0.0.1", eph.getHost());
		assertEquals(0, eph.getPort());
		assertTrue(eph.isEphemeral());
		assertThrows(IllegalArgumentException.class, eph::requireConnectable);

		TunnelEndpoint ipv6 = TunnelEndpoint.of("::1", 443);
		assertEquals("[::1]:443", ipv6.toString());

		assertThrows(IllegalArgumentException.class, () -> TunnelEndpoint.of("   ", 80));
		assertThrows(IllegalArgumentException.class,
				() -> TunnelEndpoint.of("a".repeat(TunnelEndpoint.MAX_HOST_BYTES + 1), 80));
		assertThrows(IllegalArgumentException.class, () -> TunnelEndpoint.of("127.0.0.1", -1));
		assertThrows(IllegalArgumentException.class, () -> TunnelEndpoint.of("127.0.0.1", 65536));
	}

	@Test
	void tunnelAppDataOfferAndAnswerRoundTripsAndValidation() throws Exception {
		TunnelEndpoint target = TunnelEndpoint.localhost(8080);
		byte[] fwdBytes = TunnelAppData.encodeOffer(TunnelMode.FORWARD, target);
		assertTrue(fwdBytes.length <= SignalMessage.MAX_APP_DATA_BYTES);
		TunnelAppData.Offer fwdDecoded = TunnelAppData.decodeOffer(fwdBytes);
		assertEquals(TunnelMode.FORWARD, fwdDecoded.mode);
		assertEquals(target, fwdDecoded.requestedEndpoint);

		byte[] fwdPresetBytes = TunnelAppData.encodeOffer(TunnelMode.FORWARD, null);
		TunnelAppData.Offer fwdPresetDecoded = TunnelAppData.decodeOffer(fwdPresetBytes);
		assertEquals(TunnelMode.FORWARD, fwdPresetDecoded.mode);
		assertNull(fwdPresetDecoded.requestedEndpoint);

		TunnelEndpoint revBind = TunnelEndpoint.ephemeralLocalhost();
		byte[] revBytes = TunnelAppData.encodeOffer(TunnelMode.REVERSE, revBind);
		TunnelAppData.Offer revDecoded = TunnelAppData.decodeOffer(revBytes);
		assertEquals(TunnelMode.REVERSE, revDecoded.mode);
		assertEquals(revBind, revDecoded.requestedEndpoint);

		TunnelEndpoint bound = TunnelEndpoint.localhost(54321);
		byte[] ansBytes = TunnelAppData.encodeAnswer(bound);
		assertTrue(ansBytes.length <= SignalMessage.MAX_APP_DATA_BYTES);
		TunnelAppData.Answer ansDecoded = TunnelAppData.decodeAnswer(ansBytes);
		assertEquals(bound, ansDecoded.boundEndpoint);

		TunnelAppData.Answer emptyAnsDecoded = TunnelAppData.decodeAnswer(TunnelAppData.encodeAnswer(null));
		assertNull(emptyAnsDecoded.boundEndpoint);

		// Invalid combinations rejected cleanly with SIGNALING_ERROR.
		assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR,
				assertThrows(ChannelException.class,
						() -> TunnelAppData.encodeOffer(TunnelMode.FORWARD, TunnelEndpoint.ephemeralLocalhost())).getCode());
		assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR,
				assertThrows(ChannelException.class,
						() -> TunnelAppData.encodeAnswer(TunnelEndpoint.ephemeralLocalhost())).getCode());
		assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR,
				assertThrows(ChannelException.class, () -> TunnelAppData.decodeOffer(new byte[0])).getCode());
		assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR,
				assertThrows(ChannelException.class,
						() -> TunnelAppData.decodeOffer(new byte[]{(byte) 0xFF, 0x01})).getCode());

		// Raw CBOR offer with host but missing port is rejected.
		ByteArrayOutputStream hostOnly = new ByteArrayOutputStream();
		byte[] hostBytes = "127.0.0.1".getBytes(StandardCharsets.UTF_8);
		hostOnly.write(0xA3); // map(3)
		hostOnly.write(0x00); hostOnly.write(0x01); // 0: version=1
		hostOnly.write(0x01); hostOnly.write(0x01); // 1: FORWARD
		hostOnly.write(0x02); hostOnly.write(0x60 + hostBytes.length); hostOnly.writeBytes(hostBytes);
		assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR,
				assertThrows(ChannelException.class,
						() -> TunnelAppData.decodeOffer(hostOnly.toByteArray())).getCode());

		// Raw CBOR offer with unknown version is rejected.
		ByteArrayOutputStream badVer = new ByteArrayOutputStream();
		badVer.write(0xA2);
		badVer.write(0x00); badVer.write(0x02); // version=2
		badVer.write(0x01); badVer.write(0x01);
		assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR,
				assertThrows(ChannelException.class,
						() -> TunnelAppData.decodeOffer(badVer.toByteArray())).getCode());

		assertEquals(TunnelMode.FORWARD, TunnelMode.fromWireCode(1));
		assertEquals(TunnelMode.REVERSE, TunnelMode.fromWireCode(2));
		assertThrows(IllegalArgumentException.class, () -> TunnelMode.fromWireCode(99));
	}

	@Test
	void tunnelPolicyEnforcesPeerScopingAndExactEndpointMatching() throws Exception {
		Id alice = Id.random();
		Id charlie = Id.random();
		TunnelEndpoint sharedTarget = TunnelEndpoint.localhost(8080);
		TunnelEndpoint aliceTarget = TunnelEndpoint.localhost(5432);
		TunnelEndpoint aliceReverse = TunnelEndpoint.ephemeralLocalhost();
		DataChannelConfig customCfg = DataChannelConfig.builder()
				.congestionControl(CongestionControl.BBR2)
				.build();

		TunnelPolicy policy = TunnelPolicy.builder()
				.allowForward(sharedTarget)
				.allowForward(alice, aliceTarget)
				.allowReverse(alice, aliceReverse)
				.channelConfig(customCfg)
				.build();

		Vertx vertx = Vertx.vertx();
		try {
			// Helper to capture real IncomingOffer objects for Alice and Charlie without network I/O.
			var aliceReqRef = new CompletableFuture<TunnelRequest>();
			var charlieReqRef = new CompletableFuture<TunnelRequest>();
			var sigSink = new java.util.concurrent.atomic.AtomicReference<java.util.function.BiConsumer<Id, SignalMessage>>();
			SignalingChannel manualSig = new SignalingChannel() {
				@Override
				public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
					return CompletableFuture.completedFuture(null);
				}

				@Override
				public AutoCloseable onMessage(java.util.function.BiConsumer<Id, SignalMessage> listener) {
					sigSink.set(listener);
					return () -> {};
				}
			};
			CryptoIdentity bob = new CryptoIdentity();
			try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, manualSig)
					.userId(bob.getId())
					.deviceIdentity(bob)
					.incomingOfferHandler(offer -> {
						if (offer.getRemotePeerId().equals(alice)) {
							aliceReqRef.complete(new TunnelRequest(offer, TunnelMode.FORWARD, null));
						} else {
							charlieReqRef.complete(new TunnelRequest(offer, TunnelMode.FORWARD, null));
						}
						offer.reject(Tunnel.REASON_REJECTED);
					})
					.build()) {
				byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
				SignalMessage aliceOffer = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
						.iceCredentials("ufrag1", "password1111111111111111")
						.certFingerprint(fp)
						.alpn(Tunnel.ALPN)
						.build();
				SignalMessage charlieOffer = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
						.iceCredentials("ufrag2", "password2222222222222222")
						.certFingerprint(fp)
						.alpn(Tunnel.ALPN)
						.build();
				sigSink.get().accept(alice, aliceOffer);
				sigSink.get().accept(charlie, charlieOffer);

				TunnelRequest aliceBase = aliceReqRef.get(5, java.util.concurrent.TimeUnit.SECONDS);
				TunnelRequest charlieBase = charlieReqRef.get(5, java.util.concurrent.TimeUnit.SECONDS);

				// 1. Alice omitting requested endpoint gets her peer-specific forward rule over wildcard fallback.
				TunnelDecision d1 = policy.authorize(aliceBase).join();
				assertTrue(d1.isApproved());
				assertEquals(aliceTarget, d1.getLocalEndpoint());
				assertSame(customCfg, d1.getChannelConfig());

				// 2. Charlie omitting requested endpoint gets the shared wildcard forward rule.
				TunnelDecision d2 = policy.authorize(charlieBase).join();
				assertTrue(d2.isApproved());
				assertEquals(sharedTarget, d2.getLocalEndpoint());

				bobMgr.closeAll().get(5, java.util.concurrent.TimeUnit.SECONDS);
			}

			// 3. Verify explicit endpoint matching, peer denial, and wildcard bind rejection via IncomingOffer.
			var explicitOffers = new java.util.concurrent.ConcurrentLinkedQueue<IncomingOffer>();
			try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, manualSig)
					.userId(bob.getId())
					.deviceIdentity(bob)
					.incomingOfferHandler(offer -> {
						explicitOffers.add(offer);
						offer.reject(Tunnel.REASON_REJECTED);
					})
					.build()) {
				byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
				for (Id p : new Id[]{alice, charlie}) {
					sigSink.get().accept(p, SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
							.iceCredentials("ufragX", "passwordXXXXXXXXXXXXXXXX")
							.certFingerprint(fp)
							.alpn(Tunnel.ALPN)
							.build());
				}
				long deadline = System.currentTimeMillis() + 5000L;
				while (explicitOffers.size() < 2 && System.currentTimeMillis() < deadline) {
					Thread.sleep(10);
				}
				IncomingOffer aliceIo = explicitOffers.poll();
				IncomingOffer charlieIo = explicitOffers.poll();

				// Alice allowed for 5432 and 8080, denied for unlisted 22.
				assertTrue(policy.authorize(new TunnelRequest(aliceIo, TunnelMode.FORWARD, aliceTarget)).join().isApproved());
				assertTrue(policy.authorize(new TunnelRequest(aliceIo, TunnelMode.FORWARD, sharedTarget)).join().isApproved());
				TunnelDecision deniedPort = policy.authorize(
						new TunnelRequest(aliceIo, TunnelMode.FORWARD, TunnelEndpoint.localhost(22))).join();
				assertFalse(deniedPort.isApproved());
				assertEquals(Tunnel.REASON_UNAUTHORIZED, deniedPort.getReasonCode());

				// Charlie denied for Alice's private 5432 and for reverse forwarding.
				TunnelDecision charlieDeniedFwd = policy.authorize(
						new TunnelRequest(charlieIo, TunnelMode.FORWARD, aliceTarget)).join();
				assertFalse(charlieDeniedFwd.isApproved());
				assertEquals(Tunnel.REASON_UNAUTHORIZED, charlieDeniedFwd.getReasonCode());

				TunnelDecision charlieDeniedRev = policy.authorize(
						new TunnelRequest(charlieIo, TunnelMode.REVERSE, aliceReverse)).join();
				assertFalse(charlieDeniedRev.isApproved());
				assertEquals(Tunnel.REASON_UNAUTHORIZED, charlieDeniedRev.getReasonCode());

				// Alice allowed for 127.0.0.1:0 reverse, denied for 0.0.0.0:0 wildcard bind.
				assertTrue(policy.authorize(new TunnelRequest(aliceIo, TunnelMode.REVERSE, aliceReverse)).join().isApproved());
				TunnelDecision wildcardDenied = policy.authorize(
						new TunnelRequest(aliceIo, TunnelMode.REVERSE, TunnelEndpoint.ephemeral("0.0.0.0"))).join();
				assertFalse(wildcardDenied.isApproved());
				assertEquals(Tunnel.REASON_UNAUTHORIZED, wildcardDenied.getReasonCode());

				bobMgr.closeAll().get(5, java.util.concurrent.TimeUnit.SECONDS);
			}
		} finally {
			vertx.close().toCompletionStage().toCompletableFuture().get(5, java.util.concurrent.TimeUnit.SECONDS);
		}
	}
}
