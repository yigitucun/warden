package com.yigitucun.warden.web;

import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.realm.application.RealmContext;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

@ControllerAdvice
public class WardenWebModelAdvice {

	private final WardenLocalizer localizer;
	private final RealmBrandingService realmBrandingService;

	public WardenWebModelAdvice(WardenLocalizer localizer, RealmBrandingService realmBrandingService) {
		this.localizer = localizer;
		this.realmBrandingService = realmBrandingService;
	}

	@ModelAttribute("localizer")
	public WardenLocalizer localizer() {
		return this.localizer;
	}

	@ModelAttribute("realmBranding")
	public RealmBranding realmBranding() {
		return RealmContext.currentOptional()
				.map(realm -> this.realmBrandingService.getOrDefaults(realm.id()))
				.orElse(null);
	}

}
