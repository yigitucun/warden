package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.domain.RealmForwardAuth;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/forward-auth")
public class AdminForwardAuthController {

	private static final String HX_REQUEST_HEADER = "HX-Request";

	private final RealmService realmService;
	private final RealmForwardAuthService forwardAuthService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;
	private final WardenPublicUrl publicUrl;

	public AdminForwardAuthController(
			RealmService realmService,
			RealmForwardAuthService forwardAuthService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer,
			WardenPublicUrl publicUrl
	) {
		this.realmService = realmService;
		this.forwardAuthService = forwardAuthService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
		this.publicUrl = publicUrl;
	}

	@GetMapping
	public String settings(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmForwardAuth config = this.forwardAuthService.getOrDefaults(realm.id());
		AdminLayoutModel layout = this.layoutSupport.createLayout("forward-auth", realm.name(), authentication, csrfToken);

		populatePageModel(model, layout, realm, config, config.allowedHostsText(), request);
		if (!model.containsAttribute("forwardAuthErrorMessage")) {
			model.addAttribute("forwardAuthErrorMessage", null);
		}
		if (!model.containsAttribute("forwardAuthStatusMessage")) {
			model.addAttribute("forwardAuthStatusMessage", null);
		}
		return "pages/admin/forwardauth/settings";
	}

	@PostMapping
	public String save(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			@RequestParam(name = "allowedHosts", defaultValue = "") String allowedHostsText,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		List<String> parsedHosts = RealmForwardAuthService.parseAllowedHostsText(allowedHostsText);
		try {
			RealmForwardAuth saved = this.forwardAuthService.save(realm.id(), enabled, parsedHosts);
			String details = "enabled=" + saved.enabled() + ", allowedHostsCount=" + saved.allowedHosts().size();
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.REALM_FORWARD_AUTH_UPDATED,
					"REALM_FORWARD_AUTH",
					realm.id().toString(),
					request,
					details
			);
			String statusMessage = this.localizer.text("admin.forwardAuth.status.saved");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("forward-auth", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("enabled", saved.enabled());
				model.addAttribute("allowedHostsText", saved.allowedHostsText());
				model.addAttribute("forwardAuthErrorMessage", null);
				model.addAttribute("forwardAuthStatusMessage", statusMessage);
				return "pages/admin/forwardauth/forwardAuthForm";
			}
			redirectAttributes.addFlashAttribute("forwardAuthStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/forward-auth";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = ex.getMessage() != null && !ex.getMessage().isBlank()
					? ex.getMessage()
					: this.localizer.text("admin.forwardAuth.error.invalid");
			AdminLayoutModel layout = this.layoutSupport.createLayout("forward-auth", realm.name(), authentication, csrfToken);
			populatePageModel(model, layout, realm, new RealmForwardAuth(realm.id(), enabled, List.of(), null), allowedHostsText, request);
			model.addAttribute("forwardAuthErrorMessage", errorMessage);
			model.addAttribute("forwardAuthStatusMessage", null);
			if (isHtmxRequest(hxRequest)) {
				return "pages/admin/forwardauth/forwardAuthForm";
			}
			return "pages/admin/forwardauth/settings";
		}
	}

	private void populatePageModel(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			RealmForwardAuth config,
			String allowedHostsText,
			HttpServletRequest request
	) {
		String endpointUrl = buildEndpointUrl(request, realm.name());
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("enabled", config.enabled());
		model.addAttribute("allowedHostsText", allowedHostsText);
		model.addAttribute("endpointUrl", endpointUrl);
		model.addAttribute("traefikSnippet", buildTraefikSnippet(endpointUrl));
		model.addAttribute("caddySnippet", buildCaddySnippet(endpointUrl));
		model.addAttribute("nginxSnippet", buildNginxSnippet(endpointUrl, this.publicUrl.baseUrl(), realm.name()));
	}

	private static String buildEndpointUrl(HttpServletRequest request, String realmName) {
		String scheme = request.getScheme();
		String host = request.getServerName();
		int port = request.getServerPort();
		boolean defaultPort = ("http".equalsIgnoreCase(scheme) && port == 80)
				|| ("https".equalsIgnoreCase(scheme) && port == 443)
				|| port <= 0;
		String base = defaultPort ? scheme + "://" + host : scheme + "://" + host + ":" + port;
		return base + request.getContextPath() + "/realms/" + realmName + "/outpost/auth";
	}

	private static String buildTraefikSnippet(String endpointUrl) {
		return """
				http:
				  middlewares:
				    warden-auth:
				      forwardAuth:
				        address: "%s"
				        trustForwardHeader: true
				        authResponseHeaders:
				          - X-Warden-User
				          - X-Warden-Subject
				          - X-Warden-Email
				          - X-Warden-Roles
				          - X-Warden-Groups
				          - X-Warden-Realm""".formatted(endpointUrl);
	}

	private static String buildCaddySnippet(String endpointUrl) {
		return """
				forward_auth %s {
				    uri /realms/.../outpost/auth
				    copy_headers X-Warden-User X-Warden-Subject X-Warden-Email X-Warden-Roles X-Warden-Groups X-Warden-Realm
				}""".formatted(extractOrigin(endpointUrl))
				.replace("/realms/.../outpost/auth", extractPath(endpointUrl));
	}

	private static String buildNginxSnippet(String endpointUrl, String publicBaseUrl, String realmName) {
		return """
				location = /_warden_auth {
				    internal;
				    proxy_pass %s?mode=401;
				    proxy_pass_request_body off;
				    proxy_set_header Content-Length "";
				    proxy_set_header X-Forwarded-Proto $scheme;
				    proxy_set_header X-Forwarded-Host $http_host;
				    proxy_set_header X-Forwarded-Uri $request_uri;
				}
				location @warden_login {
				    return 302 %s/realms/%s/login?rd=$scheme://$http_host$request_uri;
				}
				# In protected location:
				# auth_request /_warden_auth;
				# error_page 401 = @warden_login;
				# auth_request_set $warden_user $upstream_http_x_warden_user;
				# auth_request_set $warden_subject $upstream_http_x_warden_subject;
				# auth_request_set $warden_email $upstream_http_x_warden_email;
				# auth_request_set $warden_roles $upstream_http_x_warden_roles;
				# auth_request_set $warden_groups $upstream_http_x_warden_groups;
				# auth_request_set $warden_realm $upstream_http_x_warden_realm;
				# proxy_set_header X-Warden-User $warden_user;
				# proxy_set_header X-Warden-Subject $warden_subject;
				# proxy_set_header X-Warden-Email $warden_email;
				# proxy_set_header X-Warden-Roles $warden_roles;
				# proxy_set_header X-Warden-Groups $warden_groups;
				# proxy_set_header X-Warden-Realm $warden_realm;""".formatted(endpointUrl, publicBaseUrl, realmName);
	}

	private static String extractOrigin(String url) {
		int idx = url.indexOf("/realms/");
		return idx > 0 ? url.substring(0, idx) : url;
	}

	private static String extractPath(String url) {
		int idx = url.indexOf("/realms/");
		return idx > 0 ? url.substring(idx) : url;
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
