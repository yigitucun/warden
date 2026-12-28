package com.yigitucun.warden.outbound;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;

import org.jspecify.annotations.Nullable;

/**
 * Native-image-safe, SSRF-hardened outbound HTTP/HTTPS client that pins sockets to
 * pre-validated IP addresses resolved once by {@link OutboundUrlValidator}.
 *
 * <p>Disables redirects ({@code setInstanceFollowRedirects(false)}) and proxies
 * ({@link Proxy#NO_PROXY}), enforces bounded response size caps, and applies a hard
 * post-header body-read deadline to defeat Slowloris stalls and trickles.
 */
public final class PinnedOutboundHttpClient {

	private static final int READ_BUFFER_SIZE = 8192;
	private static final ScheduledThreadPoolExecutor BODY_TIMEOUT_EXECUTOR = createBodyTimeoutExecutor();

	private final OutboundUrlValidator urlValidator;
	private final @Nullable SSLSocketFactory sslSocketFactory;

	public PinnedOutboundHttpClient(OutboundUrlValidator urlValidator) {
		this(urlValidator, null);
	}

	public PinnedOutboundHttpClient(OutboundUrlValidator urlValidator, @Nullable SSLSocketFactory sslSocketFactory) {
		this.urlValidator = Objects.requireNonNull(urlValidator, "urlValidator must not be null");
		this.sslSocketFactory = sslSocketFactory;
	}

	public OutboundHttpResponse execute(OutboundHttpRequest request) {
		OutboundUrlValidator.ResolvedTarget target;
		try {
			target = this.urlValidator.validateAndResolveTarget(request.url(), request.fieldName(), request.maxUrlLength());
		}
		catch (IllegalArgumentException ex) {
			throw new OutboundHttpException(OutboundHttpException.Reason.INVALID_URL, ex.getMessage(), ex);
		}
		return executeResolved(target, request);
	}

	public OutboundHttpResponse executeResolved(
			OutboundUrlValidator.ResolvedTarget target,
			OutboundHttpRequest request
	) {
		URI uri = target.uri();
		String scheme = uri.getScheme();
		boolean isHttps = "https".equalsIgnoreCase(scheme);
		if (!isHttps && !("http".equalsIgnoreCase(scheme) && this.urlValidator.isAllowInsecureTargets())) {
			throw new OutboundHttpException(
					OutboundHttpException.Reason.INVALID_URL,
					request.fieldName() + " must use https:// scheme"
			);
		}
		if (target.addresses().isEmpty()) {
			throw new OutboundHttpException(
					OutboundHttpException.Reason.INVALID_URL,
					request.fieldName() + " resolved to no IP addresses"
			);
		}

		String expectedHost = uri.getHost();
		int connectTimeoutMs = Math.max(1, (int) request.connectTimeout().toMillis());
		int readTimeoutMs = Math.max(1, (int) Math.min(request.readTimeout().toMillis(), request.bodyReadTimeout().toMillis()));
		SSLSocketFactory defaultSsl = isHttps
				? (this.sslSocketFactory != null ? this.sslSocketFactory : HttpsURLConnection.getDefaultSSLSocketFactory())
				: null;

		IOException lastIo = null;
		for (InetAddress pinnedAddress : target.addresses()) {
			HttpURLConnection conn = null;
			try {
				URI connectUri = isHttps ? uri : buildPinnedHttpUri(uri, pinnedAddress);
				conn = (HttpURLConnection) connectUri.toURL().openConnection(Proxy.NO_PROXY);
				conn.setInstanceFollowRedirects(false);
				conn.setConnectTimeout(connectTimeoutMs);
				conn.setReadTimeout(readTimeoutMs);
				conn.setRequestMethod(request.method());
				if (!isHttps) {
					conn.setRequestProperty("Host", formatHostHeader(uri));
				}
				for (Map.Entry<String, String> header : request.headers().entrySet()) {
					conn.setRequestProperty(header.getKey(), header.getValue());
				}
				if (isHttps) {
					if (!(conn instanceof HttpsURLConnection httpsConn)) {
						throw new OutboundHttpException(
								OutboundHttpException.Reason.INVALID_URL,
								request.fieldName() + " did not resolve to an HTTPS connection"
						);
					}
					httpsConn.setSSLSocketFactory(new PinnedAddressSslSocketFactory(
							defaultSsl, pinnedAddress, expectedHost, connectTimeoutMs));
				}

				if (request.body() != null && request.body().length > 0) {
					conn.setDoOutput(true);
					conn.setFixedLengthStreamingMode(request.body().length);
					try (OutputStream os = conn.getOutputStream()) {
						os.write(request.body());
					}
				}

				int statusCode = conn.getResponseCode();
				boolean isSuccess = statusCode >= 200 && statusCode < 300;
				if (!isSuccess && !request.readErrorBody()) {
					drainQuietly(conn.getErrorStream());
					return new OutboundHttpResponse(statusCode, "");
				}
				if (isSuccess) {
					long contentLength = conn.getContentLengthLong();
					if (contentLength > request.maxResponseBytes() && request.truncateBodyOnOverflow() == false) {
						closeQuietly(conn.getInputStream());
						throw new OutboundHttpException(
								OutboundHttpException.Reason.BODY_TOO_LARGE,
								"Outbound response exceeds maximum allowed size of " + request.maxResponseBytes() + " bytes"
						);
					}
				}

				InputStream stream = isSuccess ? conn.getInputStream() : conn.getErrorStream();
				String body = readCappedBody(
						stream,
						conn,
						request.bodyReadTimeout(),
						request.maxResponseBytes(),
						!isSuccess || request.truncateBodyOnOverflow()
				);
				return new OutboundHttpResponse(statusCode, body);
			}
			catch (OutboundHttpException ex) {
				throw ex;
			}
			catch (IOException ex) {
				lastIo = ex;
			}
			finally {
				if (conn != null) {
					conn.disconnect();
				}
			}
		}

		throw new OutboundHttpException(
				OutboundHttpException.Reason.IO_ERROR,
				lastIo != null && lastIo.getMessage() != null ? lastIo.getMessage() : "Outbound HTTP request failed",
				lastIo
		);
	}

	private static String readCappedBody(
			@Nullable InputStream bodyStream,
			HttpURLConnection conn,
			Duration bodyReadTimeout,
			int maxResponseBytes,
			boolean truncateOnOverflow
	) throws IOException {
		if (bodyStream == null) {
			return "";
		}
		long timeoutMillis = Math.max(1L, bodyReadTimeout.toMillis());
		long deadlineNanos = System.nanoTime() + bodyReadTimeout.toNanos();
		Object cancelLock = new Object();
		AtomicBoolean finished = new AtomicBoolean(false);
		AtomicBoolean timedOut = new AtomicBoolean(false);
		Thread readerThread = Thread.currentThread();
		ScheduledFuture<?> timeoutTask = BODY_TIMEOUT_EXECUTOR.schedule(() -> {
			synchronized (cancelLock) {
				if (finished.get()) {
					return;
				}
				timedOut.set(true);
				readerThread.interrupt();
			}
			// Disconnect outside lock and before closing stream so monitor contention on InputStream cannot delay abort.
			conn.disconnect();
		}, timeoutMillis, TimeUnit.MILLISECONDS);

		try (InputStream in = bodyStream) {
			ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(4096, maxResponseBytes));
			byte[] buffer = new byte[Math.min(READ_BUFFER_SIZE, maxResponseBytes + 1)];
			int totalRead = 0;
			while (true) {
				if (timedOut.get() || System.nanoTime() >= deadlineNanos) {
					timedOut.set(true);
					throw new OutboundHttpException(
							OutboundHttpException.Reason.BODY_TIMEOUT,
							"Response body read timed out after " + timeoutMillis + " ms"
					);
				}
				int maxToRead = truncateOnOverflow
						? Math.min(buffer.length, maxResponseBytes - totalRead)
						: Math.min(buffer.length, (maxResponseBytes - totalRead) + 1);
				if (maxToRead <= 0) {
					break;
				}
				int read = in.read(buffer, 0, maxToRead);
				if (read == -1) {
					break;
				}
				totalRead += read;
				if (!truncateOnOverflow && totalRead > maxResponseBytes) {
					throw new OutboundHttpException(
							OutboundHttpException.Reason.BODY_TOO_LARGE,
							"Outbound response exceeds maximum allowed size of " + maxResponseBytes + " bytes"
					);
				}
				out.write(buffer, 0, read);
			}
			if (timedOut.get()) {
				throw new OutboundHttpException(
						OutboundHttpException.Reason.BODY_TIMEOUT,
						"Response body read timed out after " + timeoutMillis + " ms"
				);
			}
			return out.toString(StandardCharsets.UTF_8);
		}
		catch (IOException ex) {
			if (timedOut.get()) {
				throw new OutboundHttpException(
						OutboundHttpException.Reason.BODY_TIMEOUT,
						"Response body read timed out after " + timeoutMillis + " ms",
						ex
				);
			}
			throw ex;
		}
		finally {
			timeoutTask.cancel(false);
			synchronized (cancelLock) {
				finished.set(true);
				if (timedOut.get()) {
					Thread.interrupted();
				}
			}
		}
	}

	private static URI buildPinnedHttpUri(URI original, InetAddress pinnedAddress) {
		String ipLiteral = pinnedAddress instanceof Inet6Address
				? "[" + pinnedAddress.getHostAddress() + "]"
				: pinnedAddress.getHostAddress();
		StringBuilder sb = new StringBuilder();
		sb.append(original.getScheme()).append("://").append(ipLiteral);
		if (original.getPort() != -1) {
			sb.append(':').append(original.getPort());
		}
		String rawPath = original.getRawPath();
		sb.append(rawPath == null || rawPath.isEmpty() ? "/" : rawPath);
		if (original.getRawQuery() != null) {
			sb.append('?').append(original.getRawQuery());
		}
		return URI.create(sb.toString());
	}

	private static String formatHostHeader(URI uri) {
		String host = uri.getHost();
		int port = uri.getPort();
		if (port == -1 || ("http".equalsIgnoreCase(uri.getScheme()) && port == 80)
				|| ("https".equalsIgnoreCase(uri.getScheme()) && port == 443)) {
			return host;
		}
		return host + ":" + port;
	}

	private static void drainQuietly(@Nullable InputStream stream) {
		if (stream == null) {
			return;
		}
		try (InputStream in = stream) {
			byte[] buf = new byte[512];
			while (in.read(buf) != -1) {
				// discard
			}
		}
		catch (IOException ignored) {
		}
	}

	private static void closeQuietly(@Nullable InputStream stream) {
		if (stream == null) {
			return;
		}
		try {
			stream.close();
		}
		catch (IOException ignored) {
		}
	}

	private static ScheduledThreadPoolExecutor createBodyTimeoutExecutor() {
		ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1, runnable -> {
			Thread thread = new Thread(runnable, "warden-outbound-body-timeout");
			thread.setDaemon(true);
			return thread;
		});
		executor.setRemoveOnCancelPolicy(true);
		return executor;
	}

	public record OutboundHttpRequest(
			String url,
			String fieldName,
			int maxUrlLength,
			String method,
			Map<String, String> headers,
			byte @Nullable [] body,
			Duration connectTimeout,
			Duration readTimeout,
			Duration bodyReadTimeout,
			int maxResponseBytes,
			boolean readErrorBody,
			boolean truncateBodyOnOverflow
	) {
	}

	public record OutboundHttpResponse(int statusCode, String body) {
	}

	public static final class OutboundHttpException extends RuntimeException {

		public enum Reason {
			INVALID_URL,
			BODY_TOO_LARGE,
			BODY_TIMEOUT,
			IO_ERROR,
			INTERRUPTED
		}

		private final Reason reason;

		public OutboundHttpException(Reason reason, String message) {
			super(message);
			this.reason = reason;
		}

		public OutboundHttpException(Reason reason, String message, @Nullable Throwable cause) {
			super(message, cause);
			this.reason = reason;
		}

		public Reason reason() {
			return this.reason;
		}

	}

}
