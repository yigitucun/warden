package com.yigitucun.warden.wellknown.web;

import java.util.List;

import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AndroidAssetLink;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AppleAppSiteAssociation;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class WellKnownAppLinksController {

	private static final String CACHE_CONTROL_HEADER = "public, max-age=300";

	private final WellKnownAppLinksService appLinksService;

	public WellKnownAppLinksController(WellKnownAppLinksService appLinksService) {
		this.appLinksService = appLinksService;
	}

	@GetMapping(path = "/.well-known/apple-app-site-association", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<AppleAppSiteAssociation> appleAppSiteAssociation() {
		return ResponseEntity.ok()
				.header(HttpHeaders.CACHE_CONTROL, CACHE_CONTROL_HEADER)
				.contentType(MediaType.APPLICATION_JSON)
				.body(this.appLinksService.buildAppleAppSiteAssociation());
	}

	@GetMapping(path = "/.well-known/assetlinks.json", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<List<AndroidAssetLink>> androidAssetLinks() {
		return ResponseEntity.ok()
				.header(HttpHeaders.CACHE_CONTROL, CACHE_CONTROL_HEADER)
				.contentType(MediaType.APPLICATION_JSON)
				.body(this.appLinksService.buildAndroidAssetLinks());
	}

}
