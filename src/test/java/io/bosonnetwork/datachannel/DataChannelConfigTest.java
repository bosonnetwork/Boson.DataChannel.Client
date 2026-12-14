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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;

class DataChannelConfigTest {
	@Test
	void defaultsUseCubicCongestionControl() {
		DataChannelConfig defaults = DataChannelConfig.defaults();
		assertEquals(DataChannelConfig.DEFAULT_ALPN, defaults.getAlpn());
		assertEquals(CongestionControl.CUBIC, defaults.getCongestionControl());
		assertEquals(DataChannelConfig.DEFAULT_CONGESTION_CONTROL, defaults.getCongestionControl());
		assertEquals(DataChannelConfig.DEFAULT_CONNECT_TIMEOUT, defaults.getConnectTimeout());
		assertEquals(DataChannelConfig.DEFAULT_IDLE_TIMEOUT, defaults.getIdleTimeout());
		assertEquals(DataChannelConfig.DEFAULT_KEEPALIVE_INTERVAL, defaults.getKeepaliveInterval());
		assertEquals(DataChannelConfig.DEFAULT_MAX_OFFER_AGE, defaults.getMaxOfferAge());
		assertEquals(DataChannelConfig.DEFAULT_OFFER_ADMISSION_TIMEOUT, defaults.getOfferAdmissionTimeout());
		assertEquals(DataChannelConfig.DEFAULT_MAX_BIDI_STREAMS, defaults.getMaxBidiStreams());
		assertEquals(DataChannelConfig.DEFAULT_MAX_UNI_STREAMS, defaults.getMaxUniStreams());
		assertEquals(DataChannelConfig.DEFAULT_INITIAL_MAX_DATA, defaults.getInitialMaxData());
		assertEquals(DataChannelConfig.DEFAULT_INITIAL_MAX_STREAM_DATA, defaults.getInitialMaxStreamData());
		assertEquals(DataChannelConfig.DEFAULT_DATAGRAM_QUEUE_CAPACITY, defaults.getDatagramQueueCapacity());
		assertEquals(DataChannelConfig.DEFAULT_STREAM_READ_BUFFER_BYTES, defaults.getStreamReadBufferBytes());
		assertFalse(defaults.isRequireIdentityBinding());
		assertTrue(defaults.isTrickleIce());
		assertTrue(defaults.isEnableHostCandidates());
		assertTrue(defaults.getBindAddresses().isEmpty());
	}

	@Test
	void congestionControlSetterAcceptsAllAlgorithmsAndRejectsNull() {
		for (CongestionControl algo : CongestionControl.values()) {
			DataChannelConfig cfg = DataChannelConfig.builder()
					.congestionControl(algo)
					.build();
			assertEquals(algo, cfg.getCongestionControl());
		}

		assertThrows(NullPointerException.class,
				() -> DataChannelConfig.builder().congestionControl(null));

		String maxAlpn = "a".repeat(SignalMessage.MAX_ALPN_BYTES);
		assertEquals(maxAlpn, DataChannelConfig.builder().alpn(maxAlpn).build().getAlpn());
		assertThrows(IllegalArgumentException.class,
				() -> DataChannelConfig.builder().alpn("a".repeat(SignalMessage.MAX_ALPN_BYTES + 1)));
		assertThrows(IllegalArgumentException.class,
				() -> DataChannelConfig.builder().offerAdmissionTimeout(Duration.ofSeconds(-1)));
		assertEquals(Duration.ZERO,
				DataChannelConfig.builder().offerAdmissionTimeout(Duration.ZERO).build().getOfferAdmissionTimeout());
	}

	@Test
	void toBuilderPreservesAllFieldsAndIsolatesDerivedCopy() throws Exception {
		InetAddress addr1 = InetAddress.getByName("127.0.0.1");
		InetAddress addr2 = InetAddress.getByName("::1");

		DataChannelConfig original = DataChannelConfig.builder()
				.alpn("boson-tunnel/1")
				.congestionControl(CongestionControl.BBR2)
				.connectTimeout(Duration.ofSeconds(45))
				.idleTimeout(Duration.ofSeconds(90))
				.keepaliveInterval(Duration.ofSeconds(10))
				.maxOfferAge(Duration.ofMinutes(2))
				.offerAdmissionTimeout(Duration.ofSeconds(75))
				.maxBidiStreams(64)
				.maxUniStreams(32)
				.initialMaxData(8L * 1024L * 1024L)
				.initialMaxStreamData(2L * 1024L * 1024L)
				.datagramQueueCapacity(64)
				.streamReadBufferBytes(512 * 1024)
				.requireIdentityBinding(true)
				.trickleIce(false)
				.enableHostCandidates(false)
				.bindAddresses(List.of(addr1))
				.build();

		DataChannelConfig copy = original.toBuilder().build();
		assertEquals(original.getAlpn(), copy.getAlpn());
		assertEquals(original.getCongestionControl(), copy.getCongestionControl());
		assertEquals(original.getConnectTimeout(), copy.getConnectTimeout());
		assertEquals(original.getIdleTimeout(), copy.getIdleTimeout());
		assertEquals(original.getKeepaliveInterval(), copy.getKeepaliveInterval());
		assertEquals(original.getMaxOfferAge(), copy.getMaxOfferAge());
		assertEquals(original.getOfferAdmissionTimeout(), copy.getOfferAdmissionTimeout());
		assertEquals(original.getMaxBidiStreams(), copy.getMaxBidiStreams());
		assertEquals(original.getMaxUniStreams(), copy.getMaxUniStreams());
		assertEquals(original.getInitialMaxData(), copy.getInitialMaxData());
		assertEquals(original.getInitialMaxStreamData(), copy.getInitialMaxStreamData());
		assertEquals(original.getDatagramQueueCapacity(), copy.getDatagramQueueCapacity());
		assertEquals(original.getStreamReadBufferBytes(), copy.getStreamReadBufferBytes());
		assertEquals(original.isRequireIdentityBinding(), copy.isRequireIdentityBinding());
		assertEquals(original.isTrickleIce(), copy.isTrickleIce());
		assertEquals(original.isEnableHostCandidates(), copy.isEnableHostCandidates());
		assertEquals(original.getBindAddresses(), copy.getBindAddresses());

		DataChannelConfig derived = original.toBuilder()
				.alpn("boson-other/1")
				.congestionControl(CongestionControl.RENO)
				.bindAddresses(List.of(addr2))
				.build();
		assertEquals("boson-tunnel/1", original.getAlpn());
		assertEquals(CongestionControl.BBR2, original.getCongestionControl());
		assertEquals(List.of(addr1), original.getBindAddresses());

		assertEquals("boson-other/1", derived.getAlpn());
		assertEquals(CongestionControl.RENO, derived.getCongestionControl());
		assertEquals(List.of(addr2), derived.getBindAddresses());
		assertEquals(Duration.ofSeconds(45), derived.getConnectTimeout());
		assertTrue(derived.isRequireIdentityBinding());
	}
}
