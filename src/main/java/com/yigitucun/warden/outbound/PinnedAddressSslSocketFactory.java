package com.yigitucun.warden.outbound;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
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
		return new PinnedAddressSocketFactory.PinnedSocket(this.pinnedAddress, this.connectTimeoutMs);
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
		PinnedAddressSocketFactory.validatePort(port);
		Socket rawSocket = new PinnedAddressSocketFactory.PinnedSocket(this.pinnedAddress, this.connectTimeoutMs);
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

	private static void enableHttpsEndpointVerification(Socket socket) {
		if (socket instanceof SSLSocket sslSocket) {
			SSLParameters params = sslSocket.getSSLParameters();
			params.setEndpointIdentificationAlgorithm("HTTPS");
			sslSocket.setSSLParameters(params);
		}
	}

}
