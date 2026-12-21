package com.yigitucun.warden.webhook.application;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Objects;

/**
 * Validates outbound webhook target URLs against SSRF attacks.
 *
 * <p>Requires {@code https://} by default and blocks loopback, private (RFC1918),
 * link-local / cloud metadata ({@code 169.254.0.0/16}, {@code fe80::/10}),
 * unique-local IPv6 ({@code fc00::/7}), multicast, CGNAT, and unspecified addresses.
 * When {@code allowInsecureTargets} is explicitly enabled (dev/tests only),
 * {@code http://} and loopback addresses ({@code 127.0.0.0/8}, {@code ::1}) are permitted.
 */
public class WebhookUrlValidator {

	@FunctionalInterface
	public interface DnsResolver {
		InetAddress[] resolve(String host) throws UnknownHostException;
	}

	private static final int MAX_URL_LENGTH = 2048;

	private final boolean allowInsecureTargets;
	private final DnsResolver dnsResolver;

	public WebhookUrlValidator(boolean allowInsecureTargets) {
		this(allowInsecureTargets, InetAddress::getAllByName);
	}

	public WebhookUrlValidator(boolean allowInsecureTargets, DnsResolver dnsResolver) {
		this.allowInsecureTargets = allowInsecureTargets;
		this.dnsResolver = Objects.requireNonNull(dnsResolver, "dnsResolver must not be null");
	}

	public URI validateAndResolve(String rawUrl) {
		if (rawUrl == null || rawUrl.isBlank()) {
			throw new WebhookValidationException("Target URL is required.");
		}
		String trimmed = rawUrl.trim();
		if (trimmed.length() > MAX_URL_LENGTH) {
			throw new WebhookValidationException("Target URL must not exceed " + MAX_URL_LENGTH + " characters.");
		}

		URI uri;
		try {
			uri = new URI(trimmed);
		}
		catch (URISyntaxException ex) {
			throw new WebhookValidationException("Target URL is not a valid URI.");
		}

		String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
		if (!"https".equals(scheme)) {
			if (!("http".equals(scheme) && this.allowInsecureTargets)) {
				throw new WebhookValidationException("Target URL must use the https:// scheme.");
			}
		}

		if (uri.getRawUserInfo() != null) {
			throw new WebhookValidationException("Target URL must not contain userinfo credentials.");
		}

		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			throw new WebhookValidationException("Target URL must include a valid hostname.");
		}

		int port = uri.getPort();
		if (port != -1 && (port < 1 || port > 65535)) {
			throw new WebhookValidationException("Target URL contains an invalid port.");
		}

		InetAddress[] resolvedAddresses;
		try {
			resolvedAddresses = this.dnsResolver.resolve(host);
		}
		catch (UnknownHostException ex) {
			throw new WebhookValidationException("Target URL hostname could not be resolved.");
		}
		if (resolvedAddresses == null || resolvedAddresses.length == 0) {
			throw new WebhookValidationException("Target URL hostname resolved to no IP addresses.");
		}

		for (InetAddress address : resolvedAddresses) {
			if (address == null || isBlockedAddress(address)) {
				throw new WebhookValidationException("Target URL resolves to a disallowed IP address.");
			}
		}

		return uri;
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
		// 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast 255.255.255.255)
		return b0 >= 224;
	}

	private boolean isBlockedIpv6(byte[] ip) {
		int b0 = ip[0] & 0xFF;
		int b1 = ip[1] & 0xFF;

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

		// ::ffff:0:0/96 (IPv4-mapped IPv6)
		if (isIpv4MappedIpv6(ip)) {
			byte[] ipv4 = new byte[] { ip[12], ip[13], ip[14], ip[15] };
			return isBlockedIpv4(ipv4);
		}

		// 64:ff9b::/96 (NAT64 well-known prefix)
		if (isNat64Prefix(ip)) {
			byte[] ipv4 = new byte[] { ip[12], ip[13], ip[14], ip[15] };
			return isBlockedIpv4(ipv4);
		}

		// 2001:db8::/32 (documentation)
		if (b0 == 0x20 && b1 == 0x01 && (ip[2] & 0xFF) == 0x0D && (ip[3] & 0xFF) == 0xB8) {
			return true;
		}

		return false;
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
