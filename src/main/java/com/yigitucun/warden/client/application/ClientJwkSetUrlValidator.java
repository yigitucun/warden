package com.yigitucun.warden.client.application;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Objects;

import com.yigitucun.warden.outbound.OutboundUrlValidator;

/**
 * SSRF-hardened validator for OAuth2 client {@code jwk_set_url} endpoints.
 * Delegates all URL, scheme, literal IP, and DNS checks to {@link OutboundUrlValidator}.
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

	private static final String FIELD_NAME = "jwk_set_url";
	private static final int MAX_URL_LENGTH = 2048;

	private final OutboundUrlValidator delegate;

	public ClientJwkSetUrlValidator() {
		this(false, InetAddress::getAllByName);
	}

	public ClientJwkSetUrlValidator(boolean allowInsecureTargets) {
		this(allowInsecureTargets, InetAddress::getAllByName);
	}

	public ClientJwkSetUrlValidator(boolean allowInsecureTargets, DnsResolver dnsResolver) {
		Objects.requireNonNull(dnsResolver, "dnsResolver must not be null");
		this.delegate = new OutboundUrlValidator(allowInsecureTargets, dnsResolver::resolve);
	}

	public String validateForSave(String rawUrl) {
		return this.delegate.validateForSave(rawUrl, FIELD_NAME, MAX_URL_LENGTH);
	}

	public URI validateAndResolve(String rawUrl) {
		return validateAndResolveTarget(rawUrl).uri();
	}

	public ResolvedJwkSetTarget validateAndResolveTarget(String rawUrl) {
		OutboundUrlValidator.ResolvedTarget target =
				this.delegate.validateAndResolveTarget(rawUrl, FIELD_NAME, MAX_URL_LENGTH);
		return new ResolvedJwkSetTarget(target.uri(), target.addresses());
	}

	boolean isBlockedAddress(InetAddress address) {
		return this.delegate.isBlockedAddress(address);
	}

}
