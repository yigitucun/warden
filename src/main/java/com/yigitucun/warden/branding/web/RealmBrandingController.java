package com.yigitucun.warden.branding.web;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;

import com.yigitucun.warden.branding.application.BrandingThemeCssRenderer;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.context.request.WebRequest;

@Controller
public class RealmBrandingController {

	private static final MediaType TEXT_CSS_UTF8 = new MediaType("text", "css", StandardCharsets.UTF_8);
	private static final Duration CACHE_MAX_AGE = Duration.ofSeconds(60);

	private final RealmBrandingService realmBrandingService;
	private final BrandingThemeCssRenderer themeCssRenderer;

	@Autowired
	public RealmBrandingController(
			RealmBrandingService realmBrandingService,
			BrandingThemeCssRenderer themeCssRenderer
	) {
		this.realmBrandingService = realmBrandingService;
		this.themeCssRenderer = themeCssRenderer;
	}

	public RealmBrandingController(RealmBrandingService realmBrandingService) {
		this(realmBrandingService, new BrandingThemeCssRenderer());
	}

	@GetMapping(value = "/realms/{realm}/branding.css", produces = "text/css; charset=UTF-8")
	public ResponseEntity<String> brandingCss(WebRequest webRequest) {
		Realm realm = RealmContext.current();
		RealmBranding branding = this.realmBrandingService.getOrDefaults(realm.id());
		String css = this.realmBrandingService.renderCss(branding);
		return buildCssResponse(css, webRequest);
	}

	@GetMapping(value = "/realms/{realm}/branding/theme.css", produces = "text/css; charset=UTF-8")
	public ResponseEntity<String> themeCss(WebRequest webRequest) {
		Realm realm = RealmContext.current();
		RealmBranding branding = this.realmBrandingService.getOrDefaults(realm.id());
		String css = this.themeCssRenderer.renderForRealm(branding);
		return buildCssResponse(css, webRequest);
	}

	private static ResponseEntity<String> buildCssResponse(String css, WebRequest webRequest) {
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
