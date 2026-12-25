package com.yigitucun.warden.client.application;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * SSRF-hardened validator for OAuth2 client {@code jwk_set_url} endpoints.
 *
 * <p>Requires {@code https://} and rejects loopback, private (RFC1918), link-local /
 * cloud metadata ({@code 169.254.0.0/16}, {@code fe80::/10}), unique-local IPv6
 * ({@code fc00::/7}), CGNAT, multicast, unspecified, documentation, and {@code *.local}
 * addresses.
 */
public class ClientJwkSetUrlValidator {

	@FunctionalInterface
	public interface DnsResolver {
		InetAddress[] resolve(String host) throws UnknownHostException;
	}

	public record ResolvedJwkSetTarget(URI uri, List<InetAddress> addresses) {

		public ResolvedJwkSetTarget {
			Objects.requireNonNull(uri, "uri must not be null");
			addresses = addresses == null ? List.of() : List.copyOf(addresses);
		}

	}

	private static final int MAX_URL_LENGTH = 2048;
	private static final Pattern IPV4_LITERAL_PATTERN = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
	private static final Pattern DECIMAL_OR_HEX_IP_PATTERN = Pattern.compile("^(?:0x[0-9a-fA-F]+|\\d+)$");

	private final boolean allowInsecureTargets;
	private final DnsResolver dnsResolver;

	public ClientJwkSetUrlValidator() {
		this(false, InetAddress::getAllByName);
	}

	public ClientJwkSetUrlValidator(boolean allowInsecureTargets) {
		this(allowInsecureTargets, InetAddress::getAllByName);
	}

	public ClientJwkSetUrlValidator(boolean allowInsecureTargets, DnsResolver dnsResolver) {
		this.allowInsecureTargets = allowInsecureTargets;
		this.dnsResolver = Objects.requireNonNull(dnsResolver, "dnsResolver must not be null");
	}

	/**
	 * Validates URL syntax, scheme, literal IP/hostname restrictions, and DNS results
	 * when the hostname resolves. Intended for admin save validation so offline test
	 * environments can still store syntactically valid public HTTPS hostnames while
	 * blocking all loopback/private/metadata targets deterministically.
	 */
	public String validateForSave(String rawUrl) {
		URI uri = validateBaseUri(rawUrl);
		String host = uri.getHost();
		try {
			InetAddress[] resolved = this.dnsResolver.resolve(host);
			if (resolved != null) {
				for (InetAddress address : resolved) {
					if (address == null || isBlockedAddress(address)) {
						throw new IllegalArgumentException("jwk_set_url resolves to a disallowed IP address");
					}
				}
			}
		}
		catch (UnknownHostException ignored) {
			// Fail closed at runtime fetch in validateAndResolve().
		}
		return uri.toString();
	}

	/**
	 * Validates URL syntax, scheme, hostname, and DNS resolution strictly (failing closed
	 * on unresolvable hostnames). Intended immediately before outbound HTTP fetches.
	 */
	public URI validateAndResolve(String rawUrl) {
		return validateAndResolveTarget(rawUrl).uri();
	}

	/**
	 * Validates URL syntax, scheme, hostname, and DNS resolution strictly and returns
	 * the validated IP addresses so callers can pin outbound sockets and prevent DNS rebinding.
	 */
	public ResolvedJwkSetTarget validateAndResolveTarget(String rawUrl) {
		URI uri = validateBaseUri(rawUrl);
		InetAddress[] resolvedAddresses;
		try {
			resolvedAddresses = this.dnsResolver.resolve(uri.getHost());
		}
		catch (UnknownHostException ex) {
			throw new IllegalArgumentException("jwk_set_url hostname could not be resolved", ex);
		}
		if (resolvedAddresses == null || resolvedAddresses.length == 0) {
			throw new IllegalArgumentException("jwk_set_url hostname resolved to no IP addresses");
		}
		for (InetAddress address : resolvedAddresses) {
			if (address == null || isBlockedAddress(address)) {
				throw new IllegalArgumentException("jwk_set_url resolves to a disallowed IP address");
			}
		}
		return new ResolvedJwkSetTarget(uri, List.of(resolvedAddresses));
	}

	private URI validateBaseUri(String rawUrl) {
		if (rawUrl == null || rawUrl.isBlank()) {
			throw new IllegalArgumentException("jwk_set_url must not be blank");
		}
		String trimmed = rawUrl.trim();
		if (trimmed.length() > MAX_URL_LENGTH) {
			throw new IllegalArgumentException("jwk_set_url must not exceed " + MAX_URL_LENGTH + " characters");
		}
		if (trimmed.contains("*")) {
			throw new IllegalArgumentException("jwk_set_url must not contain wildcards");
		}

		URI uri;
		try {
			uri = new URI(trimmed);
		}
		catch (URISyntaxException ex) {
			throw new IllegalArgumentException("jwk_set_url is not a valid URI", ex);
		}

		String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
		if (!"https".equals(scheme)) {
			if (!("http".equals(scheme) && this.allowInsecureTargets)) {
				throw new IllegalArgumentException("jwk_set_url must use https:// scheme");
			}
		}
		if (uri.getRawUserInfo() != null) {
			throw new IllegalArgumentException("jwk_set_url must not contain userinfo credentials");
		}
		if (uri.getRawFragment() != null) {
			throw new IllegalArgumentException("jwk_set_url must not contain a fragment");
		}
		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			throw new IllegalArgumentException("jwk_set_url must include a valid hostname");
		}
		int port = uri.getPort();
		if (port != -1 && (port < 1 || port > 65535)) {
			throw new IllegalArgumentException("jwk_set_url contains an invalid port");
		}

		String lowerHost = stripIpv6Brackets(host.toLowerCase(Locale.ROOT));
		String canonicalHost = stripTrailingDots(lowerHost);
		if (canonicalHost.isEmpty()) {
			throw new IllegalArgumentException("jwk_set_url must include a valid hostname");
		}
		if (canonicalHost.equals("localhost") || canonicalHost.endsWith(".localhost")) {
			if (!this.allowInsecureTargets) {
				throw new IllegalArgumentException("jwk_set_url must not target localhost");
			}
		}
		if (canonicalHost.endsWith(".local") || canonicalHost.endsWith(".internal")) {
			throw new IllegalArgumentException("jwk_set_url must not target internal or .local hostnames");
		}
		if (isObfuscatedNumericIpv4(canonicalHost)) {
			throw new IllegalArgumentException("jwk_set_url must not use obfuscated numeric IP addresses");
		}
		if (isIpLiteral(canonicalHost)) {
			try {
				InetAddress literal = InetAddress.getByName(canonicalHost);
				if (isBlockedAddress(literal)) {
					throw new IllegalArgumentException("jwk_set_url targets a disallowed IP address");
				}
			}
			catch (UnknownHostException ex) {
				throw new IllegalArgumentException("jwk_set_url contains an invalid IP address", ex);
			}
		}
		return uri;
	}

	private static String stripTrailingDots(String host) {
		int end = host.length();
		while (end > 0 && host.charAt(end - 1) == '.') {
			end--;
		}
		return host.substring(0, end);
	}

	private static boolean isObfuscatedNumericIpv4(String host) {
		if (host.contains(":")) {
			return false;
		}
		String[] labels = host.split("\\.", -1);
		for (String label : labels) {
			if (label.isEmpty() || !DECIMAL_OR_HEX_IP_PATTERN.matcher(label).matches()) {
				return false;
			}
		}
		if (labels.length != 4) {
			return true;
		}
		for (String label : labels) {
			if (label.startsWith("0x") || (label.length() > 1 && label.startsWith("0"))) {
				return true;
			}
		}
		return false;
	}

	private static boolean isIpLiteral(String host) {
		return host.contains(":") || IPV4_LITERAL_PATTERN.matcher(host).matches();
	}

	private static String stripIpv6Brackets(String host) {
		if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
			return host.substring(1, host.length() - 1);
		}
		return host;
	}

	boolean isBlockedAddress(InetAddress address) {
		if (address.isLoopbackAddress()) {
			return !this.allowInsecureTargets;
		}
		if (address.isAnyLocalAddress()
				|| address.isLinkLocalAddress()
				|| address.isSiteLocalAddress()
				|| address.isMulticastAddress()) {
			return true;
		}
		byte[] bytes = address.getAddress();
		if (address instanceof Inet4Address || bytes.length == 4) {
			return isBlockedIpv4(bytes);
		}
		if (address instanceof Inet6Address || bytes.length == 16) {
			return isBlockedIpv6(bytes);
		}
		return true;
	}

	private boolean isBlockedIpv4(byte[] ip) {
		int b0 = ip[0] & 0xFF;
		int b1 = ip[1] & 0xFF;
		int b2 = ip[2] & 0xFF;

		if (b0 == 0) {
			return true;
		}
		if (b0 == 10) {
			return true;
		}
		if (b0 == 100 && (b1 & 0xC0) == 64) {
			return true;
		}
		if (b0 == 127) {
			return !this.allowInsecureTargets;
		}
		if (b0 == 169 && b1 == 254) {
			return true;
		}
		if (b0 == 172 && (b1 & 0xF0) == 16) {
			return true;
		}
		if (b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2)) {
			return true;
		}
		if (b0 == 192 && b1 == 168) {
			return true;
		}
		if (b0 == 198 && (b1 == 18 || b1 == 19)) {
			return true;
		}
		if (b0 == 198 && b1 == 51 && b2 == 100) {
			return true;
		}
		if (b0 == 203 && b1 == 0 && b2 == 113) {
			return true;
		}
		return b0 >= 224;
	}

	private boolean isBlockedIpv6(byte[] ip) {
		int b0 = ip[0] & 0xFF;
		int b1 = ip[1] & 0xFF;

		if ((b0 & 0xFE) == 0xFC) {
			return true;
		}
		if (b0 == 0xFE && ((b1 & 0xC0) == 0x80 || (b1 & 0xC0) == 0xC0)) {
			return true;
		}
		if (b0 == 0xFF) {
			return true;
		}
		if (isIpv4MappedIpv6(ip)) {
			return isBlockedIpv4(new byte[] { ip[12], ip[13], ip[14], ip[15] });
		}
		if (isNat64Prefix(ip)) {
			return isBlockedIpv4(new byte[] { ip[12], ip[13], ip[14], ip[15] });
		}
		return b0 == 0x20 && b1 == 0x01 && (ip[2] & 0xFF) == 0x0D && (ip[3] & 0xFF) == 0xB8;
	}

	private static boolean isIpv4MappedIpv6(byte[] ip) {
		for (int i = 0; i < 10; i++) {
			if (ip[i] != 0) {
				return false;
			}
		}
		return (ip[10] & 0xFF) == 0xFF && (ip[11] & 0xFF) == 0xFF;
	}

	private static boolean isNat64Prefix(byte[] ip) {
		if ((ip[0] & 0xFF) != 0x00 || (ip[1] & 0xFF) != 0x64
				|| (ip[2] & 0xFF) != 0xFF || (ip[3] & 0xFF) != 0x9B) {
			return false;
		}
		for (int i = 4; i < 12; i++) {
			if (ip[i] != 0) {
				return false;
			}
		}
		return true;
	}

}
