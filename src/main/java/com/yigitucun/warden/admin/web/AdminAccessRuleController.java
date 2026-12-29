package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.application.AccessRuleConflictException;
import com.yigitucun.warden.accesscontrol.application.AccessRuleNotFoundException;
import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.web.WardenLocalizer;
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
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/access-rules")
public class AdminAccessRuleController {

	private final RealmService realmService;
	private final AccessRuleService accessRuleService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminAccessRuleController(
			RealmService realmService,
			AccessRuleService accessRuleService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.accessRuleService = accessRuleService;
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
		populateModel(model, realm, authentication, csrfToken, "BLOCK", "DOMAIN", "", "", null);
		return "pages/admin/accessrules/list";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "ruleType", defaultValue = "BLOCK") String ruleTypeRaw,
			@RequestParam(name = "matchType", defaultValue = "DOMAIN") String matchTypeRaw,
			@RequestParam(name = "value", defaultValue = "") String value,
			@RequestParam(name = "reason", defaultValue = "") String reason,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = authentication != null ? authentication.getName() : null;

		try {
			AccessRuleType ruleType = AccessRuleType.parse(ruleTypeRaw);
			AccessRuleMatchType matchType = AccessRuleMatchType.parse(matchTypeRaw);
			RealmAccessRule created = this.accessRuleService.create(
					realm.id(),
					ruleType,
					matchType,
					value,
					reason,
					actorUserId,
					actorName,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			redirectAttributes.addFlashAttribute(
					"statusMessage",
					this.localizer.text("admin.accessRules.status.added", created.value())
			);
			return "redirect:/admin/realms/" + realm.name() + "/access-rules";
		}
		catch (AccessRuleConflictException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			populateModel(model, realm, authentication, csrfToken, ruleTypeRaw, matchTypeRaw, value, reason,
					this.localizer.text("admin.accessRules.error.duplicate"));
			return "pages/admin/accessrules/list";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = "DOMAIN".equalsIgnoreCase(matchTypeRaw)
					? this.localizer.text("admin.accessRules.error.invalidDomain")
					: this.localizer.text("admin.accessRules.error.invalidEmail");
			populateModel(model, realm, authentication, csrfToken, ruleTypeRaw, matchTypeRaw, value, reason, errorMessage);
			return "pages/admin/accessrules/list";
		}
	}

	@PostMapping("/{id}/delete")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID ruleId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = authentication != null ? authentication.getName() : null;
		try {
			this.accessRuleService.delete(
					realm.id(),
					ruleId,
					actorUserId,
					actorName,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			redirectAttributes.addFlashAttribute("statusMessage", this.localizer.text("admin.accessRules.status.deleted"));
			return "redirect:/admin/realms/" + realm.name() + "/access-rules";
		}
		catch (AccessRuleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
	}

	private void populateModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String ruleType,
			String matchType,
			String value,
			String reason,
			String errorMessage
	) {
		List<AdminBreadcrumbItem> breadcrumbs = List.of(
				new AdminBreadcrumbItem("admin.attackProtection.breadcrumb.security", null),
				new AdminBreadcrumbItem("admin.accessRules.title", null)
		);
		AdminLayoutModel layout = this.layoutSupport.createLayout("access-rules", realm.name(), authentication, csrfToken, breadcrumbs);
		List<RealmAccessRule> blockRules = this.accessRuleService.listByRealm(realm.id(), AccessRuleType.BLOCK, null);
		List<RealmAccessRule> allowRules = this.accessRuleService.listByRealm(realm.id(), AccessRuleType.ALLOW, null);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("blockRules", blockRules);
		model.addAttribute("allowRules", allowRules);
		model.addAttribute("ruleType", ruleType);
		model.addAttribute("matchType", matchType);
		model.addAttribute("value", value);
		model.addAttribute("reason", reason);
		model.addAttribute("errorMessage", errorMessage);
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static UUID resolveActorUserId(Authentication authentication) {
		if (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return userDetails.getUserId();
		}
		return null;
	}

}
