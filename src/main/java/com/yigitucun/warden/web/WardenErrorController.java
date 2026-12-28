package com.yigitucun.warden.web;

import java.util.Optional;

import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.application.LoginCompletionService;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.webmvc.error.ErrorController;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

@Controller
@RequestMapping("${server.error.path:${error.path:/error}}")
public class WardenErrorController implements ErrorController {

	private static final String REALMS_PREFIX = "/realms/";

	private final WardenLocalizer localizer;
	private final RealmService realmService;
	private final RealmBrandingService realmBrandingService;
	private final LoginCompletionService loginCompletionService;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	public WardenErrorController(
			WardenLocalizer localizer,
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			LoginCompletionService loginCompletionService
	) {
		this.localizer = localizer;
		this.realmService = realmService;
		this.realmBrandingService = realmBrandingService;
		this.loginCompletionService = loginCompletionService;
	}

	@RequestMapping(produces = MediaType.TEXT_HTML_VALUE)
	public String handleHtmlError(
			HttpServletRequest request,
			HttpServletResponse response,
			Authentication authentication,
			Model model
	) {
		HttpStatus status = resolveStatus(request);
		response.setStatus(status.value());

		String keyPrefix = resolveMessagePrefix(status);
		String descriptionKey = status == HttpStatus.TOO_MANY_REQUESTS
				? keyPrefix + ".message"
				: keyPrefix + ".description";
		model.addAttribute("statusCode", status.value());
		model.addAttribute("errorTitle", this.localizer.text(keyPrefix + ".title"));
		model.addAttribute("errorDescription", this.localizer.text(descriptionKey));

		Optional<Realm> realm = resolveErrorRealm(request);
		if (realm.isPresent()) {
			model.addAttribute("realmName", realm.get().name());
			model.addAttribute("realmBranding", this.realmBrandingService.getOrDefaults(realm.get().id()));
		}
		else {
			model.addAttribute("realmName", null);
		}

		boolean isAuthenticated = authentication != null && authentication.isAuthenticated()
				&& !"anonymousUser".equals(authentication.getPrincipal());
		boolean isAdmin = isAuthenticated && this.loginCompletionService.isMasterAdmin(authentication);
		String accountPortalUrl = null;
		if (isAuthenticated && !isAdmin && (status == HttpStatus.FORBIDDEN || status == HttpStatus.NOT_FOUND)) {
			accountPortalUrl = this.loginCompletionService.resolveAccountPath(authentication);
		}
		model.addAttribute("accountPortalUrl", accountPortalUrl);
		model.addAttribute("isAdmin", isAdmin);
		return "pages/error";
	}

	@RequestMapping
	@ResponseBody
	public ResponseEntity<String> handleJsonError(HttpServletRequest request) {
		HttpStatus status = resolveStatus(request);
		ObjectNode body = this.jsonMapper.createObjectNode();
		body.put("status", status.value());
		body.put("error", status.getReasonPhrase());
		return ResponseEntity.status(status)
				.contentType(MediaType.APPLICATION_JSON)
				.body(this.jsonMapper.writeValueAsString(body));
	}

	private Optional<Realm> resolveErrorRealm(HttpServletRequest request) {
		Optional<Realm> current = RealmContext.currentOptional();
		if (current.isPresent()) {
			return current;
		}
		Object uriAttr = request.getAttribute(RequestDispatcher.ERROR_REQUEST_URI);
		if (!(uriAttr instanceof String errorUri) || errorUri.isBlank()) {
			return Optional.empty();
		}
		String contextPath = request.getContextPath();
		String path = contextPath != null && !contextPath.isEmpty() && errorUri.startsWith(contextPath)
				? errorUri.substring(contextPath.length())
				: errorUri;
		if (!path.startsWith(REALMS_PREFIX)) {
			return Optional.empty();
		}
		String remainder = path.substring(REALMS_PREFIX.length());
		int slashIndex = remainder.indexOf('/');
		String slug = slashIndex >= 0 ? remainder.substring(0, slashIndex) : remainder;
		if (slug.isBlank()) {
			return Optional.empty();
		}
		return this.realmService.findByName(slug).filter(Realm::enabled);
	}

	private static HttpStatus resolveStatus(HttpServletRequest request) {
		Object statusAttr = request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE);
		if (statusAttr instanceof Integer code) {
			HttpStatus resolved = HttpStatus.resolve(code);
			if (resolved != null) {
				return resolved;
			}
		}
		else if (statusAttr != null) {
			try {
				HttpStatus resolved = HttpStatus.resolve(Integer.parseInt(statusAttr.toString()));
				if (resolved != null) {
					return resolved;
				}
			}
			catch (NumberFormatException ignored) {
				// Fall back to 500
			}
		}
		return HttpStatus.INTERNAL_SERVER_ERROR;
	}

	private static String resolveMessagePrefix(HttpStatus status) {
		return switch (status.value()) {
			case 400 -> "error.400";
			case 401 -> "error.401";
			case 403 -> "error.403";
			case 404 -> "error.404";
			case 429 -> "error.429";
			case 503 -> "error.503";
			default -> "error.500";
		};
	}

}
