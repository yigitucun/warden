package com.yigitucun.warden.organization.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Optional;

import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.context.request.WebRequest;

@Controller
public class OrganizationBrandingCssController {

	private static final MediaType TEXT_CSS_UTF8 = new MediaType("text", "css", StandardCharsets.UTF_8);
	private static final Duration CACHE_MAX_AGE = Duration.ofSeconds(60);

	private final OrganizationLookup organizationLookup;

	public OrganizationBrandingCssController(OrganizationLookup organizationLookup) {
		this.organizationLookup = organizationLookup;
	}

	@GetMapping(
			value = "/realms/{realm}/organizations/{orgPublicId}/branding.css",
			produces = "text/css; charset=UTF-8"
	)
	public ResponseEntity<String> brandingCss(
			@PathVariable("orgPublicId") String orgPublicId,
			WebRequest webRequest
	) {
		Realm realm = RealmContext.current();
		Optional<Organization> orgOpt = this.organizationLookup.findByIdentifier(realm.id(), orgPublicId)
				.filter(org -> org.publicId().equals(orgPublicId));
		if (orgOpt.isEmpty()) {
			return ResponseEntity.notFound().build();
		}

		String css = renderCss(orgOpt.get());
		String eTag = computeETag(css);
		CacheControl cacheControl = CacheControl.maxAge(CACHE_MAX_AGE).cachePublic().mustRevalidate();

		if (webRequest.checkNotModified(eTag)) {
			return ResponseEntity.status(HttpStatus.NOT_MODIFIED)
					.cacheControl(cacheControl)
					.eTag(eTag)
					.build();
		}

		return ResponseEntity.ok()
				.contentType(TEXT_CSS_UTF8)
				.cacheControl(cacheControl)
				.eTag(eTag)
				.body(css);
	}

	public static String renderCss(Organization org) {
		if (org == null) {
			return "";
		}
		StringBuilder lightProps = new StringBuilder();
		StringBuilder darkProps = new StringBuilder();
		if (isValidHexColor(org.primaryColor())) {
			String primary = org.primaryColor().toLowerCase(Locale.ROOT);
			String primaryFg = RealmBranding.computePrimaryForeground(primary);
			lightProps.append("  --primary: ").append(primary).append(";\n");
			lightProps.append("  --primary-foreground: ").append(primaryFg).append(";\n");
			lightProps.append("  --wb-primary: ").append(primary).append(";\n");
			lightProps.append("  --wb-primary-label: ").append(primaryFg).append(";\n");
			lightProps.append("  --wb-focus: ").append(primary).append(";\n");
			lightProps.append("  --wb-link: ").append(primary).append(";\n");
			darkProps.append("  --primary: ").append(primary).append(";\n");
			darkProps.append("  --primary-foreground: ").append(primaryFg).append(";\n");
			darkProps.append("  --wb-primary: ").append(primary).append(";\n");
			darkProps.append("  --wb-primary-label: ").append(primaryFg).append(";\n");
			darkProps.append("  --wb-focus: ").append(primary).append(";\n");
			darkProps.append("  --wb-link: ").append(primary).append(";\n");
		}
		if (isValidHexColor(org.pageBackgroundColor())) {
			String bg = org.pageBackgroundColor().toLowerCase(Locale.ROOT);
			String contrastingFg = RealmBranding.computePrimaryForeground(bg);
			boolean isDarkBackground = "#fafafa".equalsIgnoreCase(contrastingFg)
					|| "#ffffff".equalsIgnoreCase(contrastingFg);
			String pageFg = isDarkBackground ? "#fafafa" : "#09090b";
			String pageMuted = isDarkBackground ? "#a1a1aa" : "#52525b";
			if (isDarkBackground) {
				darkProps.append("  --background: ").append(bg).append(";\n");
			}
			else {
				lightProps.append("  --background: ").append(bg).append(";\n");
			}
			lightProps.append("  --wb-page-bg: ").append(bg).append(";\n");
			lightProps.append("  --wb-page-foreground: ").append(pageFg).append(";\n");
			lightProps.append("  --wb-page-muted: ").append(pageMuted).append(";\n");
			lightProps.append("  --wb-page-bg-image: none;\n");
			darkProps.append("  --wb-page-bg: ").append(bg).append(";\n");
			darkProps.append("  --wb-page-foreground: ").append(pageFg).append(";\n");
			darkProps.append("  --wb-page-muted: ").append(pageMuted).append(";\n");
			darkProps.append("  --wb-page-bg-image: none;\n");
		}
		StringBuilder css = new StringBuilder();
		if (!lightProps.isEmpty()) {
			css.append(":root:not(.dark) {\n").append(lightProps).append("}\n");
		}
		if (!darkProps.isEmpty()) {
			if (!css.isEmpty()) {
				css.append("\n");
			}
			css.append(".dark {\n").append(darkProps).append("}\n");
		}
		return css.toString();
	}

	private static boolean isValidHexColor(String value) {
		return value != null && RealmBranding.HEX_COLOR_PATTERN.matcher(value).matches();
	}

	private static String computeETag(String css) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(css.getBytes(StandardCharsets.UTF_8));
			return "\"" + HexFormat.of().formatHex(hash, 0, 16) + "\"";
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm not available", ex);
		}
	}

}
