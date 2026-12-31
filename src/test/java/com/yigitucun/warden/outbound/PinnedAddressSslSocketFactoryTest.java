package com.yigitucun.warden.outbound;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class PinnedAddressSslSocketFactoryTest {

	@Test
	void createSocketConnectsStrictlyToPinnedAddressWithoutDnsResolution() throws Exception {
		InetAddress loopback = InetAddress.getByName("127.0.0.1");
		SSLSocketFactory delegate = mock(SSLSocketFactory.class);
		PinnedAddressSslSocketFactory factory = new PinnedAddressSslSocketFactory(
				delegate, loopback, "expected.warden.test", 2000);

		try (ServerSocket server = new ServerSocket(0, 1, loopback)) {
			int port = server.getLocalPort();
			AtomicReference<String> receivedPayload = new AtomicReference<>();
			CountDownLatch accepted = new CountDownLatch(1);
			Thread acceptThread = Thread.ofVirtual().start(() -> {
				try (Socket peer = server.accept();
						InputStream in = peer.getInputStream();
						OutputStream out = peer.getOutputStream()) {
					byte[] buf = new byte[4];
					int read = in.readNBytes(buf, 0, 4);
					receivedPayload.set(new String(buf, 0, read, StandardCharsets.US_ASCII));
					out.write("PONG".getBytes(StandardCharsets.US_ASCII));
					out.flush();
				}
				catch (IOException ignored) {
				}
				finally {
					accepted.countDown();
				}
			});

			try (Socket socket = factory.createSocket()) {
				// Unresolved hostname that MUST NOT trigger a second DNS lookup
				InetSocketAddress unresolvedEvil = InetSocketAddress.createUnresolved("evil.example", port);
				socket.connect(unresolvedEvil, 2000);

				assertThat(socket.isConnected()).isTrue();
				assertThat(socket.getInetAddress()).isEqualTo(loopback);
				assertThat(socket.getPort()).isEqualTo(port);

				socket.getOutputStream().write("PING".getBytes(StandardCharsets.US_ASCII));
				socket.getOutputStream().flush();
				byte[] reply = socket.getInputStream().readNBytes(4);
				assertThat(new String(reply, StandardCharsets.US_ASCII)).isEqualTo("PONG");
			}

			assertThat(accepted.await(3, TimeUnit.SECONDS)).isTrue();
			acceptThread.join(3000);
			assertThat(receivedPayload.get()).isEqualTo("PING");
		}
	}

	@Test
	void createSocketIgnoresReboundIpAndWorksForSingleArgConnect() throws Exception {
		InetAddress loopback = InetAddress.getByName("127.0.0.1");
		SSLSocketFactory delegate = mock(SSLSocketFactory.class);
		PinnedAddressSslSocketFactory factory = new PinnedAddressSslSocketFactory(
				delegate, loopback, "expected.warden.test", 2000);

		try (ServerSocket server = new ServerSocket(0, 2, loopback)) {
			int port = server.getLocalPort();
			Thread acceptThread = Thread.ofVirtual().start(() -> {
				for (int i = 0; i < 2; i++) {
					try (Socket peer = server.accept()) {
						peer.getOutputStream().write('K');
					}
					catch (IOException ignored) {
					}
				}
			});

			// 1. Two-arg connect with a rebound metadata IP (169.254.169.254) MUST still connect to loopback
			InetAddress metadataIp = InetAddress.getByAddress(new byte[] { (byte) 169, (byte) 254, (byte) 169, (byte) 254 });
			try (Socket s1 = factory.createSocket()) {
				s1.connect(new InetSocketAddress(metadataIp, port), 2000);
				assertThat(s1.getInetAddress()).isEqualTo(loopback);
				assertThat(s1.getInputStream().read()).isEqualTo('K');
			}

			// 2. Single-arg connect with unresolved host MUST also connect strictly to pinnedAddress
			try (Socket s2 = factory.createSocket()) {
				s2.connect(InetSocketAddress.createUnresolved("rebind.evil.invalid", port));
				assertThat(s2.getInetAddress()).isEqualTo(loopback);
				assertThat(s2.getInputStream().read()).isEqualTo('K');
			}

			acceptThread.join(3000);
		}
	}

	@Test
	void createSocketRejectsNonInetSocketAddressAndInvalidPorts() throws Exception {
		InetAddress loopback = InetAddress.getByName("127.0.0.1");
		SSLSocketFactory delegate = mock(SSLSocketFactory.class);
		PinnedAddressSslSocketFactory factory = new PinnedAddressSslSocketFactory(
				delegate, loopback, "expected.warden.test", 1000);

		SocketAddress customAddress = new SocketAddress() {
		};

		try (Socket s1 = factory.createSocket()) {
			assertThatThrownBy(() -> s1.connect(null, 1000))
					.isInstanceOf(IllegalArgumentException.class);
		}
		try (Socket s2 = factory.createSocket()) {
			assertThatThrownBy(() -> s2.connect(customAddress, 1000))
					.isInstanceOf(IllegalArgumentException.class);
		}
		try (Socket s3 = factory.createSocket()) {
			assertThatThrownBy(() -> s3.connect(InetSocketAddress.createUnresolved("evil.example", 0), 1000))
					.isInstanceOf(IllegalArgumentException.class);
		}
	}

	@Test
	void wrapSocketPreservesExpectedHostSniAndHttpsHostnameVerification() throws Exception {
		InetAddress loopback = InetAddress.getByName("127.0.0.1");
		SSLSocketFactory delegate = mock(SSLSocketFactory.class);
		SSLSocket sslSocket = mock(SSLSocket.class);
		SSLParameters sslParameters = new SSLParameters();
		when(sslSocket.getSSLParameters()).thenReturn(sslParameters);
		when(delegate.createSocket(org.mockito.ArgumentMatchers.any(Socket.class), anyString(), anyInt(), anyBoolean()))
				.thenReturn(sslSocket);

		PinnedAddressSslSocketFactory factory = new PinnedAddressSslSocketFactory(
				delegate, loopback, "trusted.idp.example", 1500);

		try (Socket raw = factory.createSocket()) {
			Socket wrapped = factory.createSocket(raw, "spoofed.evil.example", 443, true);
			assertThat(wrapped).isSameAs(sslSocket);
			verify(delegate).createSocket(raw, "trusted.idp.example", 443, true);
			assertThat(sslParameters.getEndpointIdentificationAlgorithm()).isEqualTo("HTTPS");
			verify(sslSocket).setSSLParameters(eq(sslParameters));
		}
	}

}
