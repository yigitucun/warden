package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.jwk.application.JwkKeyNotFoundException;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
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
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

@Controller
@RequestMapping("/admin/realms/{realm}/keys")
public class AdminKeyController {

	private static final String HX_REQUEST_HEADER = "HX-Request";

	private final RealmService realmService;
	private final JwkKeyService jwkKeyService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminKeyController(
			RealmService realmService,
			JwkKeyService jwkKeyService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.jwkKeyService = jwkKeyService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("keys", realm.name(), authentication, csrfToken);
		List<AdminKeyView> keys = loadKeyViews(realm);
		String realmBaseUrl = ServletUriComponentsBuilder.fromCurrentContextPath()
				.path("/realms/{realm}")
				.buildAndExpand(realm.name())
				.toUriString();

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("keys", keys);
		model.addAttribute("discoveryUrl", realmBaseUrl + "/.well-known/openid-configuration");
		model.addAttribute("jwksUrl", realmBaseUrl + "/oauth2/jwks");
		if (!model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", null);
		}
		return "pages/admin/keys/list";
	}

	@PostMapping("/rotate")
	public String rotate(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "algorithm", required = false) String algorithm,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String normalizedAlgorithm;
		try {
			normalizedAlgorithm = JwkKey.normalizeAlgorithm(algorithm);
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage(), ex);
		}
		JwkKey rotated = this.jwkKeyService.rotateKey(realm.id(), normalizedAlgorithm);
		this.auditLogService.recordForActor(
				realm.id(), authentication, AuditAction.JWK_ROTATED, "JWK", rotated.kid(), request, rotated.algorithm());
		String statusMessage = this.localizer.text(
				"admin.keys.message.rotated", rotated.kid() + " · " + rotated.algorithm());

		if (isHtmxRequest(hxRequest)) {
			AdminLayoutModel layout = this.layoutSupport.createLayout("keys", realm.name(), authentication, csrfToken);
			model.addAttribute("layout", layout);
			model.addAttribute("realm", realm);
			model.addAttribute("keys", loadKeyViews(realm));
			model.addAttribute("statusMessage", statusMessage);
			return "pages/admin/keys/keysSection";
		}

		redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/keys";
	}

	@PostMapping("/{id}/revoke")
	public String revoke(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID keyId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			JwkKey revoked = this.jwkKeyService.revokeKey(realm.id(), keyId);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.JWK_REVOKED, "JWK", revoked.kid(), request, revoked.algorithm());
			String statusMessage = this.localizer.text("admin.keys.message.revoked", revoked.kid());

			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("keys", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("keys", loadKeyViews(realm));
				model.addAttribute("statusMessage", statusMessage);
				return "pages/admin/keys/keysSection";
			}

			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/keys";
		}
		catch (JwkKeyNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "JWK key not found: " + keyId, ex);
		}
	}

	private List<AdminKeyView> loadKeyViews(Realm realm) {
		return this.jwkKeyService.findAllByRealm(realm.id()).stream()
				.map(AdminKeyView::from)
				.toList();
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
