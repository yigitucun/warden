package com.yigitucun.warden.outbound;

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
 * Unified SSRF-hardened URL and IP validator for outbound HTTP/HTTPS integrations
 * (webhooks, external Identity Providers, and OAuth2 client remote JWKS).
 *
 * <p>Requires {@code https://} by default and blocks loopback, private (RFC1918),
 * link-local / cloud metadata ({@code 169.254.0.0/16}, {@code fe80::/10}),
 * unique-local IPv6 ({@code fc00::/7}), CGNAT, multicast, unspecified, documentation,
 * discard, NAT64, IPv4-mapped/compatible, 6to4 ({@code 2002::/16}), Teredo
 * ({@code 2001:0000::/32}), obfuscated numeric IPv4 literals, and {@code *.local} /
 * {@code *.internal} hostnames.
 */
public class OutboundUrlValidator {

	@FunctionalInterface
	public interface DnsResolver {
		InetAddress[] resolve(String host) throws UnknownHostException;
	}

	public record ResolvedTarget(URI uri, List<InetAddress> addresses) {

		public ResolvedTarget {
			Objects.requireNonNull(uri, "uri must not be null");
			addresses = addresses == null ? List.of() : List.copyOf(addresses);
		}

	}

	public record ResolvedHost(String host, int port, List<InetAddress> addresses) {

		public ResolvedHost {
			Objects.requireNonNull(host, "host must not be null");
			addresses = addresses == null ? List.of() : List.copyOf(addresses);
		}

	}

	public static final int DEFAULT_MAX_URL_LENGTH = 2048;
	public static final int DEFAULT_MAX_HOST_LENGTH = 255;

	private static final Pattern IPV4_LITERAL_PATTERN = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
	private static final Pattern DECIMAL_OR_HEX_IP_PATTERN = Pattern.compile("^(?:0x[0-9a-fA-F]+|\\d+)$");

	private final boolean allowInsecureTargets;
	private final DnsResolver dnsResolver;

	public OutboundUrlValidator() {
		this(false, InetAddress::getAllByName);
	}

	public OutboundUrlValidator(boolean allowInsecureTargets) {
		this(allowInsecureTargets, InetAddress::getAllByName);
	}

	public OutboundUrlValidator(boolean allowInsecureTargets, DnsResolver dnsResolver) {
		this.allowInsecureTargets = allowInsecureTargets;
		this.dnsResolver = Objects.requireNonNull(dnsResolver, "dnsResolver must not be null");
	}

	public boolean isAllowInsecureTargets() {
		return this.allowInsecureTargets;
	}

	/**
	 * Validates URL syntax, scheme, literal IP/hostname restrictions, and DNS results
	 * when the hostname resolves. Intended for admin save validation so offline test
	 * environments can still store syntactically valid public HTTPS hostnames while
	 * blocking all loopback/private/metadata/transition targets deterministically.
	 */
	public String validateForSave(String rawUrl, String fieldName, int maxLength) {
		URI uri = validateBaseUri(rawUrl, fieldName, maxLength);
		String host = uri.getHost();
		try {
			InetAddress[] resolved = this.dnsResolver.resolve(host);
			if (resolved != null) {
				for (InetAddress address : resolved) {
					if (address == null || isBlockedAddress(address)) {
						throw new IllegalArgumentException(fieldName + " resolves to a disallowed IP address");
					}
				}
			}
		}
		catch (UnknownHostException ignored) {
			// Fail closed at runtime fetch in validateAndResolveTarget().
		}
		return uri.toString();
	}

	/**
	 * Validates URL syntax, scheme, hostname, and DNS resolution strictly (failing closed
	 * on unresolvable hostnames) and returns the validated IP addresses so callers can pin
	 * outbound sockets and eliminate DNS-rebinding TOCTOU windows.
	 */
	public ResolvedTarget validateAndResolveTarget(String rawUrl, String fieldName, int maxLength) {
		URI uri = validateBaseUri(rawUrl, fieldName, maxLength);
		InetAddress[] resolvedAddresses;
		try {
			resolvedAddresses = this.dnsResolver.resolve(uri.getHost());
		}
		catch (UnknownHostException ex) {
			throw new IllegalArgumentException(fieldName + " hostname could not be resolved", ex);
		}
		if (resolvedAddresses == null || resolvedAddresses.length == 0) {
			throw new IllegalArgumentException(fieldName + " hostname resolved to no IP addresses");
		}
		for (InetAddress address : resolvedAddresses) {
			if (address == null || isBlockedAddress(address)) {
				throw new IllegalArgumentException(fieldName + " resolves to a disallowed IP address");
			}
		}
		return new ResolvedTarget(uri, List.of(resolvedAddresses));
	}

	/**
	 * Validates a raw hostname (such as a custom SMTP relay host) and port at save time,
	 * enforcing literal IP/hostname SSRF rules and checking DNS results when resolvable.
	 */
	public String validateHostForSave(String rawHost, int port, String fieldName) {
		ValidatedHost validated = validateBaseHost(rawHost, port, fieldName);
		try {
			InetAddress[] resolved = this.dnsResolver.resolve(validated.canonicalHost());
			if (resolved != null) {
				for (InetAddress address : resolved) {
					if (address == null || isBlockedHostAddress(address)) {
						throw new IllegalArgumentException(fieldName + " resolves to a disallowed IP address");
					}
				}
			}
		}
		catch (UnknownHostException ignored) {
			// Fail closed at runtime connect in validateAndResolveHost().
		}
		return validated.normalizedHost();
	}

	/**
	 * Validates a raw hostname and port strictly at connect time (failing closed on
	 * unresolvable hostnames) and returns pre-validated {@link InetAddress} targets
	 * so outbound TCP/TLS sockets can be pinned against DNS-rebinding TOCTOU.
	 */
	public ResolvedHost validateAndResolveHost(String rawHost, int port, String fieldName) {
		ValidatedHost validated = validateBaseHost(rawHost, port, fieldName);
		InetAddress[] resolvedAddresses;
		try {
			resolvedAddresses = this.dnsResolver.resolve(validated.canonicalHost());
		}
		catch (UnknownHostException ex) {
			throw new IllegalArgumentException(fieldName + " hostname could not be resolved", ex);
		}
		if (resolvedAddresses == null || resolvedAddresses.length == 0) {
			throw new IllegalArgumentException(fieldName + " hostname resolved to no IP addresses");
		}
		for (InetAddress address : resolvedAddresses) {
			if (address == null || isBlockedHostAddress(address)) {
				throw new IllegalArgumentException(fieldName + " resolves to a disallowed IP address");
			}
		}
		return new ResolvedHost(validated.normalizedHost(), port, List.of(resolvedAddresses));
	}

	private ValidatedHost validateBaseHost(String rawHost, int port, String fieldName) {
		if (rawHost == null || rawHost.isBlank()) {
			throw new IllegalArgumentException(fieldName + " must not be blank");
		}
		if (port < 1 || port > 65535) {
			throw new IllegalArgumentException(fieldName + " port must be between 1 and 65535");
		}
		String trimmed = rawHost.trim();
		if (trimmed.length() > DEFAULT_MAX_HOST_LENGTH) {
			throw new IllegalArgumentException(fieldName + " must not exceed " + DEFAULT_MAX_HOST_LENGTH + " characters");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (Character.isWhitespace(c) || c < 0x20 || c == 0x7F
					|| c == '*' || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@') {
				throw new IllegalArgumentException(fieldName + " contains invalid characters");
			}
		}
		String unbracketed = stripIpv6Brackets(trimmed);
		int firstColon = unbracketed.indexOf(':');
		if (firstColon >= 0 && unbracketed.indexOf(':', firstColon + 1) < 0) {
			throw new IllegalArgumentException(fieldName + " must be a hostname or IP literal without a port");
		}
		String lowerHost = unbracketed.toLowerCase(Locale.ROOT);
		String canonicalHost = stripTrailingDots(lowerHost);
		if (canonicalHost.isEmpty()) {
			throw new IllegalArgumentException(fieldName + " must include a valid hostname");
		}
		if (!this.allowInsecureTargets) {
			if (canonicalHost.equals("localhost") || canonicalHost.endsWith(".localhost")) {
				throw new IllegalArgumentException(fieldName + " must not target localhost");
			}
			if (canonicalHost.endsWith(".local") || canonicalHost.endsWith(".internal")) {
				throw new IllegalArgumentException(fieldName + " must not target internal or .local hostnames");
			}
		}
		if (isObfuscatedNumericIpv4(canonicalHost)) {
			throw new IllegalArgumentException(fieldName + " must not use obfuscated numeric IP addresses");
		}
		if (isIpLiteral(canonicalHost)) {
			try {
				InetAddress literal = InetAddress.getByName(canonicalHost);
				if (isBlockedHostAddress(literal)) {
					throw new IllegalArgumentException(fieldName + " targets a disallowed IP address");
				}
			}
			catch (UnknownHostException ex) {
				throw new IllegalArgumentException(fieldName + " contains an invalid IP address", ex);
			}
		}
		return new ValidatedHost(trimmed, canonicalHost);
	}

	private boolean isBlockedHostAddress(InetAddress address) {
		if (!this.allowInsecureTargets) {
			return isBlockedAddress(address);
		}
		return address.isAnyLocalAddress() || address.isMulticastAddress();
	}

	private record ValidatedHost(String normalizedHost, String canonicalHost) {
	}

	private URI validateBaseUri(String rawUrl, String fieldName, int maxLength) {
		if (rawUrl == null || rawUrl.isBlank()) {
			throw new IllegalArgumentException(fieldName + " must not be blank");
		}
		String trimmed = rawUrl.trim();
		if (trimmed.length() > maxLength) {
			throw new IllegalArgumentException(fieldName + " must not exceed " + maxLength + " characters");
		}
		if (trimmed.contains("*")) {
			throw new IllegalArgumentException(fieldName + " must not contain wildcards");
		}

		URI uri;
		try {
			uri = new URI(trimmed);
		}
		catch (URISyntaxException ex) {
			throw new IllegalArgumentException(fieldName + " is not a valid URI", ex);
		}

		String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
		if (!"https".equals(scheme)) {
			if (!("http".equals(scheme) && this.allowInsecureTargets)) {
				throw new IllegalArgumentException(fieldName + " must use https:// scheme");
			}
		}
		if (uri.getRawUserInfo() != null) {
			throw new IllegalArgumentException(fieldName + " must not contain userinfo credentials");
		}
		if (uri.getRawFragment() != null) {
			throw new IllegalArgumentException(fieldName + " must not contain a fragment");
		}
		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			throw new IllegalArgumentException(fieldName + " must include a valid hostname");
		}
		int port = uri.getPort();
		if (port != -1 && (port < 1 || port > 65535)) {
			throw new IllegalArgumentException(fieldName + " contains an invalid port");
		}

		String lowerHost = stripIpv6Brackets(host.toLowerCase(Locale.ROOT));
		String canonicalHost = stripTrailingDots(lowerHost);
		if (canonicalHost.isEmpty()) {
			throw new IllegalArgumentException(fieldName + " must include a valid hostname");
		}
		if (canonicalHost.equals("localhost") || canonicalHost.endsWith(".localhost")) {
			if (!this.allowInsecureTargets) {
				throw new IllegalArgumentException(fieldName + " must not target localhost");
			}
		}
		if (canonicalHost.endsWith(".local") || canonicalHost.endsWith(".internal")) {
			throw new IllegalArgumentException(fieldName + " must not target internal or .local hostnames");
		}
		if (isObfuscatedNumericIpv4(canonicalHost)) {
			throw new IllegalArgumentException(fieldName + " must not use obfuscated numeric IP addresses");
		}
		if (isIpLiteral(canonicalHost)) {
			try {
				InetAddress literal = InetAddress.getByName(canonicalHost);
				if (isBlockedAddress(literal)) {
					throw new IllegalArgumentException(fieldName + " targets a disallowed IP address");
				}
			}
			catch (UnknownHostException ex) {
				throw new IllegalArgumentException(fieldName + " contains an invalid IP address", ex);
			}
		}
		return uri;
	}

	public boolean isBlockedAddress(InetAddress address) {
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

		// 0.0.0.0/8 (unspecified / current network)
		if (b0 == 0) {
			return true;
		}
		// 10.0.0.0/8 (RFC1918)
		if (b0 == 10) {
			return true;
		}
		// 100.64.0.0/10 (CGNAT, RFC6598)
		if (b0 == 100 && (b1 & 0xC0) == 64) {
			return true;
		}
		// 127.0.0.0/8 (loopback)
		if (b0 == 127) {
			return !this.allowInsecureTargets;
		}
		// 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
		if (b0 == 169 && b1 == 254) {
			return true;
		}
		// 172.16.0.0/12 (RFC1918)
		if (b0 == 172 && (b1 & 0xF0) == 16) {
			return true;
		}
		// 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
		if (b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2)) {
			return true;
		}
		// 192.168.0.0/16 (RFC1918)
		if (b0 == 192 && b1 == 168) {
			return true;
		}
		// 198.18.0.0/15 (benchmarking)
		if (b0 == 198 && (b1 == 18 || b1 == 19)) {
			return true;
		}
		// 198.51.100.0/24 (TEST-NET-2)
		if (b0 == 198 && b1 == 51 && b2 == 100) {
			return true;
		}
		// 203.0.113.0/24 (TEST-NET-3)
		if (b0 == 203 && b1 == 0 && b2 == 113) {
			return true;
		}
		// 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
		return b0 >= 224;
	}

	private boolean isBlockedIpv6(byte[] ip) {
		int b0 = ip[0] & 0xFF;
		int b1 = ip[1] & 0xFF;
		int b2 = ip[2] & 0xFF;
		int b3 = ip[3] & 0xFF;

		// fc00::/7 (Unique Local Address: fc00:: - fdff::)
		if ((b0 & 0xFE) == 0xFC) {
			return true;
		}
		// fe80::/10 (Link-local) and fec0::/10 (Site-local)
		if (b0 == 0xFE && ((b1 & 0xC0) == 0x80 || (b1 & 0xC0) == 0xC0)) {
			return true;
		}
		// ff00::/8 (Multicast)
		if (b0 == 0xFF) {
			return true;
		}
		// 0100::/64 (Discard-Only, RFC6666)
		if (b0 == 0x01 && b1 == 0x00 && b2 == 0x00 && b3 == 0x00
				&& ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0) {
			return true;
		}
		// 2002::/16 (6to4 transition prefix, RFC3056)
		if (b0 == 0x20 && b1 == 0x02) {
			return true;
		}
		// 2001:0000::/32 (Teredo transition prefix, RFC4380)
		if (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x00) {
			return true;
		}
		// 2001:db8::/32 (documentation)
		if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8) {
			return true;
		}
		// 64:ff9b:1::/48 (NAT64 local-use, RFC8215)
		if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B && ip[4] == 0x00 && ip[5] == 0x01) {
			return true;
		}
		// ::ffff:0:0/96 (IPv4-mapped IPv6)
		if (isIpv4MappedIpv6(ip)) {
			return isBlockedIpv4(new byte[] { ip[12], ip[13], ip[14], ip[15] });
		}
		// ::/96 (deprecated IPv4-compatible IPv6)
		if (isIpv4CompatibleIpv6(ip)) {
			return isBlockedIpv4(new byte[] { ip[12], ip[13], ip[14], ip[15] });
		}
		// 64:ff9b::/96 (NAT64 well-known prefix)
		if (isNat64Prefix(ip)) {
			return isBlockedIpv4(new byte[] { ip[12], ip[13], ip[14], ip[15] });
		}
		return false;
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

	private static boolean isIpv4MappedIpv6(byte[] ip) {
		for (int i = 0; i < 10; i++) {
			if (ip[i] != 0) {
				return false;
			}
		}
		return (ip[10] & 0xFF) == 0xFF && (ip[11] & 0xFF) == 0xFF;
	}

	private static boolean isIpv4CompatibleIpv6(byte[] ip) {
		for (int i = 0; i < 12; i++) {
			if (ip[i] != 0) {
				return false;
			}
		}
		return true;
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
