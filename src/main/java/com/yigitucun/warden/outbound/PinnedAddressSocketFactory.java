package com.yigitucun.warden.outbound;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.util.Objects;

import javax.net.SocketFactory;

/**
 * {@link SocketFactory} that connects strictly to a pre-validated {@link InetAddress}
 * (preventing DNS-rebinding TOCTOU) for plain TCP protocols such as SMTP before STARTTLS
 * or before an SSL socket wrapper upgrades the connection.
 */
public final class PinnedAddressSocketFactory extends SocketFactory {

	private final InetAddress pinnedAddress;
	private final int connectTimeoutMs;

	public PinnedAddressSocketFactory(InetAddress pinnedAddress, int connectTimeoutMs) {
		this.pinnedAddress = Objects.requireNonNull(pinnedAddress, "pinnedAddress must not be null");
		this.connectTimeoutMs = Math.max(0, connectTimeoutMs);
	}

	public InetAddress pinnedAddress() {
		return this.pinnedAddress;
	}

	@Override
	public Socket createSocket() {
		return new PinnedSocket(this.pinnedAddress, this.connectTimeoutMs);
	}

	@Override
	public Socket createSocket(String host, int port) throws IOException {
		return connectPinned(port, null, 0);
	}

	@Override
	public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
		return connectPinned(port, localHost, localPort);
	}

	@Override
	public Socket createSocket(InetAddress host, int port) throws IOException {
		return connectPinned(port, null, 0);
	}

	@Override
	public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
		return connectPinned(port, localAddress, localPort);
	}

	private Socket connectPinned(int port, InetAddress localAddress, int localPort) throws IOException {
		validatePort(port);
		Socket socket = new PinnedSocket(this.pinnedAddress, this.connectTimeoutMs);
		try {
			if (localAddress != null || localPort > 0) {
				socket.bind(new InetSocketAddress(localAddress, Math.max(0, localPort)));
			}
			socket.connect(new InetSocketAddress(this.pinnedAddress, port), this.connectTimeoutMs);
			return socket;
		}
		catch (IOException | RuntimeException ex) {
			try {
				socket.close();
			}
			catch (IOException suppressed) {
				ex.addSuppressed(suppressed);
			}
			throw ex;
		}
	}

	static void validatePort(int port) {
		if (port <= 0 || port > 65535) {
			throw new IllegalArgumentException("Invalid target port: " + port);
		}
	}

	/**
	 * Unconnected {@link Socket} whose {@code connect(...)} methods ignore any hostname or IP
	 * provided in the {@link SocketAddress} argument and connect unconditionally to the
	 * pre-validated {@code pinnedAddress}, preserving only the validated target port.
	 */
	static final class PinnedSocket extends Socket {

		private final InetAddress pinnedAddress;
		private final int defaultConnectTimeoutMs;

		PinnedSocket(InetAddress pinnedAddress, int defaultConnectTimeoutMs) {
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
			int effectiveTimeout = timeout > 0 ? timeout : this.defaultConnectTimeoutMs;
			super.connect(new InetSocketAddress(this.pinnedAddress, port), effectiveTimeout);
		}

	}

}
