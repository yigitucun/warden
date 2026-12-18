package com.yigitucun.warden.web;

import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

@ControllerAdvice
public class WardenWebModelAdvice {

	private final WardenLocalizer localizer;

	public WardenWebModelAdvice(WardenLocalizer localizer) {
		this.localizer = localizer;
	}

	@ModelAttribute("localizer")
	public WardenLocalizer localizer() {
		return this.localizer;
	}

}
