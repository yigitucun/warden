package com.yigitucun.warden.oauth2.web;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

@Controller
public class OAuth2DeviceVerificationController {

	@GetMapping("/realms/{realm}/oauth2/device_verification")
	public String deviceVerification(
			@RequestParam(name = OAuth2ParameterNames.USER_CODE, required = false) String userCode,
			@RequestParam(name = "activated", required = false) String activated,
			@RequestParam(name = "denied", required = false) String denied,
			@RequestParam(name = "error", required = false) String error,
			HttpServletRequest request,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = RealmContext.current();
		WardenUserDetails principal = requirePrincipalInRealm(authentication, realm);

		model.addAttribute("realmName", realm.name());
		model.addAttribute("realmDisplayName", realm.displayName() != null ? realm.displayName() : realm.name());
		model.addAttribute("principalName", principal.getUsername());
		model.addAttribute("userCode", StringUtils.hasText(userCode) ? userCode.trim() : "");
		model.addAttribute("activated", activated != null || request.getParameterMap().containsKey("activated"));
		model.addAttribute("denied", denied != null || request.getParameterMap().containsKey("denied"));
		model.addAttribute("invalidCodeError", StringUtils.hasText(error));
		model.addAttribute("formAction", "/realms/" + realm.name() + "/oauth2/device_verification");
		model.addAttribute("csrfParameterName", csrfToken.getParameterName());
		model.addAttribute("csrfToken", csrfToken.getToken());
		return "pages/device_verification";
	}

	private static WardenUserDetails requirePrincipalInRealm(Authentication authentication, Realm realm) {
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Authentication required");
		}
		if (!realm.id().equals(userDetails.getRealmId())) {
			throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Cross-realm device verification access denied");
		}
		return userDetails;
	}

}
