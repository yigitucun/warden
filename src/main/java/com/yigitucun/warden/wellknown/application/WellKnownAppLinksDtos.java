package com.yigitucun.warden.wellknown.application;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

public final class WellKnownAppLinksDtos {

	private WellKnownAppLinksDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record AppleAppSiteAssociation(
			AppleAppLinks applinks,
			AppleWebCredentials webcredentials
	) {
	}

	public record AppleAppLinks(List<AppleAppLinkDetail> details) {
	}

	public record AppleAppLinkDetail(
			List<String> appIDs,
			List<AppleAppLinkComponent> components
	) {
	}

	public record AppleAppLinkComponent(@JsonProperty("/") String path) {
	}

	public record AppleWebCredentials(List<String> apps) {
	}

	public record AndroidAssetLink(
			List<String> relation,
			AndroidAssetLinkTarget target
	) {
	}

	public record AndroidAssetLinkTarget(
			String namespace,
			@JsonProperty("package_name") String packageName,
			@JsonProperty("sha256_cert_fingerprints") List<String> sha256CertFingerprints
	) {
	}

}
