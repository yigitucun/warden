package com.yigitucun.warden.outbound;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.util.Objects;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * {@link SSLSocketFactory} that connects strictly to a pre-validated {@link InetAddress}
 * (preventing DNS-rebinding TOCTOU) while preserving TLS SNI and HTTPS hostname verification
 * against the original {@code expectedHost}.
 */
public final class PinnedAddressSslSocketFactory extends SSLSocketFactory {

	private final SSLSocketFactory delegate;
	private final InetAddress pinnedAddress;
	private final String expectedHost;
	private final int connectTimeoutMs;

	public PinnedAddressSslSocketFactory(
			SSLSocketFactory delegate,
			InetAddress pinnedAddress,
			String expectedHost,
			int connectTimeoutMs
	) {
		this.delegate = Objects.requireNonNull(delegate, "delegate must not be null");
		this.pinnedAddress = Objects.requireNonNull(pinnedAddress, "pinnedAddress must not be null");
		this.expectedHost = Objects.requireNonNull(expectedHost, "expectedHost must not be null");
		this.connectTimeoutMs = Math.max(0, connectTimeoutMs);
	}

	@Override
	public String[] getDefaultCipherSuites() {
		return this.delegate.getDefaultCipherSuites();
	}

	@Override
	public String[] getSupportedCipherSuites() {
		return this.delegate.getSupportedCipherSuites();
	}

	@Override
	public Socket createSocket() {
		return new PinnedSocket(this.pinnedAddress, this.connectTimeoutMs);
	}

	@Override
	public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
		Socket wrapped = this.delegate.createSocket(s, this.expectedHost, port, autoClose);
		enableHttpsEndpointVerification(wrapped);
		return wrapped;
	}

	@Override
	public Socket createSocket(String host, int port) throws IOException {
		return connectPinned(port);
	}

	@Override
	public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
		return connectPinned(port);
	}

	@Override
	public Socket createSocket(InetAddress host, int port) throws IOException {
		return connectPinned(port);
	}

	@Override
	public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
		return connectPinned(port);
	}

	private Socket connectPinned(int port) throws IOException {
		validatePort(port);
		Socket rawSocket = new PinnedSocket(this.pinnedAddress, this.connectTimeoutMs);
		try {
			rawSocket.connect(new InetSocketAddress(this.pinnedAddress, port), this.connectTimeoutMs);
			Socket sslSocket = this.delegate.createSocket(rawSocket, this.expectedHost, port, true);
			enableHttpsEndpointVerification(sslSocket);
			return sslSocket;
		}
		catch (IOException | RuntimeException ex) {
			try {
				rawSocket.close();
			}
			catch (IOException suppressed) {
				ex.addSuppressed(suppressed);
			}
			throw ex;
		}
	}

	private static void validatePort(int port) {
		if (port <= 0 || port > 65535) {
			throw new IllegalArgumentException("Invalid target port: " + port);
		}
	}

	private static void enableHttpsEndpointVerification(Socket socket) {
		if (socket instanceof SSLSocket sslSocket) {
			SSLParameters params = sslSocket.getSSLParameters();
			params.setEndpointIdentificationAlgorithm("HTTPS");
			sslSocket.setSSLParameters(params);
		}
	}

	/**
	 * Unconnected {@link Socket} whose {@code connect(...)} methods ignore any hostname or IP
	 * provided in the {@link SocketAddress} argument and connect unconditionally to the
	 * pre-validated {@code pinnedAddress}, preserving only the validated target port.
	 */
	private static final class PinnedSocket extends Socket {

		private final InetAddress pinnedAddress;
		private final int defaultConnectTimeoutMs;

		private PinnedSocket(InetAddress pinnedAddress, int defaultConnectTimeoutMs) {
			this.pinnedAddress = pinnedAddress;
			this.defaultConnectTimeoutMs = defaultConnectTimeoutMs;
		}

		@Override
		public void connect(SocketAddress endpoint) throws IOException {
			connect(endpoint, this.defaultConnectTimeoutMs);
		}

		@Override
		public void connect(SocketAddress endpoint, int timeout) throws IOException {
			if (!(endpoint instanceof InetSocketAddress inetEndpoint)) {
				throw new IllegalArgumentException("Pinned socket requires an InetSocketAddress endpoint");
			}
			int port = inetEndpoint.getPort();
			validatePort(port);
			super.connect(new InetSocketAddress(this.pinnedAddress, port), timeout);
		}

	}

}
