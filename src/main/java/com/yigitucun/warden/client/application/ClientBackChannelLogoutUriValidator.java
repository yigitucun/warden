package com.yigitucun.warden.client.application;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Objects;

import com.yigitucun.warden.outbound.OutboundUrlValidator;

/**
 * SSRF-hardened validator for OAuth2/OIDC client {@code backchannel_logout_uri} endpoints.
 * Delegates all URL, scheme, literal IP, and DNS checks to {@link OutboundUrlValidator}.
 */
public class ClientBackChannelLogoutUriValidator {

	public static final String FIELD_NAME = "backchannel_logout_uri";
	public static final int MAX_URL_LENGTH = 1000;

	@FunctionalInterface
	public interface DnsResolver {
		InetAddress[] resolve(String host) throws UnknownHostException;
	}

	public record ResolvedLogoutTarget(URI uri, List<InetAddress> addresses) {

		public ResolvedLogoutTarget {
			Objects.requireNonNull(uri, "uri must not be null");
			addresses = addresses == null ? List.of() : List.copyOf(addresses);
		}

	}

	private final OutboundUrlValidator delegate;

	public ClientBackChannelLogoutUriValidator() {
		this(false, InetAddress::getAllByName);
	}

	public ClientBackChannelLogoutUriValidator(boolean allowInsecureTargets) {
		this(allowInsecureTargets, InetAddress::getAllByName);
	}

	public ClientBackChannelLogoutUriValidator(boolean allowInsecureTargets, DnsResolver dnsResolver) {
		Objects.requireNonNull(dnsResolver, "dnsResolver must not be null");
		this.delegate = new OutboundUrlValidator(allowInsecureTargets, dnsResolver::resolve);
	}

	public boolean isAllowInsecureTargets() {
		return this.delegate.isAllowInsecureTargets();
	}

	public String validateForSave(String rawUrl) {
		return this.delegate.validateForSave(rawUrl, FIELD_NAME, MAX_URL_LENGTH);
	}

	public ResolvedLogoutTarget validateAndResolveTarget(String rawUrl) {
		OutboundUrlValidator.ResolvedTarget target =
				this.delegate.validateAndResolveTarget(rawUrl, FIELD_NAME, MAX_URL_LENGTH);
		return new ResolvedLogoutTarget(target.uri(), target.addresses());
	}

	public boolean isBlockedAddress(InetAddress address) {
		return this.delegate.isBlockedAddress(address);
	}

}
