package com.yigitucun.warden.webhook.application;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Objects;

import com.yigitucun.warden.outbound.OutboundUrlValidator;

/**
 * Validates outbound webhook target URLs against SSRF attacks by delegating to
 * {@link OutboundUrlValidator} and translating failures to {@link WebhookValidationException}.
 */
public class WebhookUrlValidator {

	@FunctionalInterface
	public interface DnsResolver {
		InetAddress[] resolve(String host) throws UnknownHostException;
	}

	private static final String FIELD_NAME = "Target URL";
	private static final int MAX_URL_LENGTH = 2048;

	private final OutboundUrlValidator delegate;

	public WebhookUrlValidator(boolean allowInsecureTargets) {
		this(allowInsecureTargets, InetAddress::getAllByName);
	}

	public WebhookUrlValidator(boolean allowInsecureTargets, DnsResolver dnsResolver) {
		Objects.requireNonNull(dnsResolver, "dnsResolver must not be null");
		this.delegate = new OutboundUrlValidator(allowInsecureTargets, dnsResolver::resolve);
	}

	public boolean isAllowInsecureTargets() {
		return this.delegate.isAllowInsecureTargets();
	}

	public URI validateAndResolve(String rawUrl) {
		return validateAndResolveTarget(rawUrl).uri();
	}

	public OutboundUrlValidator.ResolvedTarget validateAndResolveTarget(String rawUrl) {
		try {
			return this.delegate.validateAndResolveTarget(rawUrl, FIELD_NAME, MAX_URL_LENGTH);
		}
		catch (IllegalArgumentException ex) {
			throw new WebhookValidationException(ex.getMessage());
		}
	}

	boolean isBlockedAddress(InetAddress address) {
		return this.delegate.isBlockedAddress(address);
	}

}
