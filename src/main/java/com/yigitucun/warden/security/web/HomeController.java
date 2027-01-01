package com.yigitucun.warden.security.web;

import com.yigitucun.warden.security.application.LoginCompletionService;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class HomeController {

	private final LoginCompletionService loginCompletionService;

	public HomeController(LoginCompletionService loginCompletionService) {
		this.loginCompletionService = loginCompletionService;
	}

	@GetMapping("/")
	public String home(Authentication authentication) {
		if (this.loginCompletionService.isMasterAdmin(authentication)) {
			return "redirect:/admin";
		}
		String accountPath = this.loginCompletionService.resolveAccountPath(authentication);
		if (accountPath != null) {
			return "redirect:" + accountPath;
		}
		return "redirect:/admin";
	}

}
