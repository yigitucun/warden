package com.yigitucun.warden.admin.web;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.organization.application.OrganizationNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.application.ScimTokenConflictException;
import com.yigitucun.warden.scim.application.ScimTokenCreated;
import com.yigitucun.warden.scim.application.ScimTokenNotFoundException;
import com.yigitucun.warden.scim.application.ScimTokenService;
import com.yigitucun.warden.scim.domain.ScimToken;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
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
@RequestMapping("/admin/realms/{realm}/scim")
public class AdminScimController {

	private final RealmService realmService;
	private final ScimTokenService scimTokenService;
	private final OrganizationService organizationService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenPublicUrl publicUrl;
	private final WardenLocalizer localizer;

	public AdminScimController(
			RealmService realmService,
			ScimTokenService scimTokenService,
			OrganizationService organizationService,
			AdminLayoutSupport layoutSupport,
			WardenPublicUrl publicUrl,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.scimTokenService = scimTokenService;
		this.organizationService = organizationService;
		this.layoutSupport = layoutSupport;
		this.publicUrl = publicUrl;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "organizationId", required = false) @Nullable UUID filterOrganizationId,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("scim", realm.name(), authentication, csrfToken);

		List<Organization> organizations = this.organizationService.findAllByRealm(realm.id());
		Map<UUID, Organization> organizationsById = new LinkedHashMap<>();
		for (Organization org : organizations) {
			organizationsById.put(org.id(), org);
		}

		Organization filteredOrganization = null;
		if (filterOrganizationId != null) {
			filteredOrganization = organizationsById.get(filterOrganizationId);
			if (filteredOrganization == null) {
				throw new ResponseStatusException(
						HttpStatus.NOT_FOUND, "Organization not found: " + filterOrganizationId);
			}
		}

		List<ScimToken> tokens = (filterOrganizationId != null)
				? this.scimTokenService.listByRealmAndOrganization(realm.id(), filterOrganizationId)
				: this.scimTokenService.listByRealm(realm.id());

		String scimBaseUrl = this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/scim/v2";
		Instant now = Instant.now();

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("scimBaseUrl", scimBaseUrl);
		model.addAttribute("tokens", tokens);
		model.addAttribute("organizations", organizations);
		model.addAttribute("organizationsById", organizationsById);
		model.addAttribute("filterOrganizationId", filterOrganizationId);
		model.addAttribute("filteredOrganization", filteredOrganization);
		model.addAttribute("nowInstant", now);
		model.addAttribute("minCustomDate", LocalDate.now(ZoneOffset.UTC).plusDays(1).toString());
		if (!model.containsAttribute("createdScimToken")) {
			model.addAttribute("createdScimToken", null);
		}
		if (!model.containsAttribute("createdScimTokenName")) {
			model.addAttribute("createdScimTokenName", null);
		}
		if (!model.containsAttribute("scimStatusMessage")) {
			model.addAttribute("scimStatusMessage", null);
		}
		if (!model.containsAttribute("scimErrorMessage")) {
			model.addAttribute("scimErrorMessage", null);
		}
		return "pages/admin/scim/list";
	}

	@PostMapping("/tokens")
	public String createToken(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "organizationId", defaultValue = "") String organizationIdRaw,
			@RequestParam(name = "expirationPreset", defaultValue = "never") String expirationPreset,
			@RequestParam(name = "customExpiresAt", defaultValue = "") String customExpiresAtRaw,
			@RequestParam(name = "filterOrganizationId", defaultValue = "") String filterOrganizationIdRaw,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String redirectUrl = buildRedirectUrl(realm, filterOrganizationIdRaw);

		UUID organizationId;
		try {
			organizationId = parseOptionalUuid(organizationIdRaw);
		}
		catch (IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("scimErrorMessage",
					this.localizer.text("admin.scim.error.invalidOrganization"));
			return redirectUrl;
		}

		Instant expiresAt;
		try {
			expiresAt = resolveExpiration(expirationPreset, customExpiresAtRaw, Instant.now());
		}
		catch (ScimUiValidationException ex) {
			redirectAttributes.addFlashAttribute("scimErrorMessage", ex.getMessage());
			return redirectUrl;
		}

		try {
			ScimTokenCreated created = this.scimTokenService.createToken(
					realm.id(),
					organizationId,
					name,
					expiresAt,
					resolveActorUserId(authentication),
					resolveActorUsername(authentication),
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			redirectAttributes.addFlashAttribute("createdScimToken", created.rawToken());
			redirectAttributes.addFlashAttribute("createdScimTokenName", created.token().name());
			redirectAttributes.addFlashAttribute("scimStatusMessage",
					this.localizer.text("admin.scim.flash.created", created.token().name()));
		}
		catch (OrganizationNotFoundException ex) {
			redirectAttributes.addFlashAttribute("scimErrorMessage",
					this.localizer.text("admin.scim.error.invalidOrganization"));
		}
		catch (IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("scimErrorMessage", ex.getMessage());
		}
		return redirectUrl;
	}

	@PostMapping("/tokens/{tokenId}/revoke")
	public String revokeToken(
			@PathVariable("realm") String realmName,
			@PathVariable("tokenId") UUID tokenId,
			@RequestParam(name = "filterOrganizationId", defaultValue = "") String filterOrganizationIdRaw,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		ScimToken existing = this.scimTokenService.findById(realm.id(), tokenId)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "SCIM token not found: " + tokenId));

		this.scimTokenService.revokeToken(
				realm.id(),
				tokenId,
				resolveActorUserId(authentication),
				resolveActorUsername(authentication),
				request.getRemoteAddr(),
				request.getHeader("User-Agent")
		);
		redirectAttributes.addFlashAttribute("scimStatusMessage",
				this.localizer.text("admin.scim.flash.revoked", existing.name()));
		return buildRedirectUrl(realm, filterOrganizationIdRaw);
	}

	@PostMapping("/tokens/{tokenId}/delete")
	public String deleteToken(
			@PathVariable("realm") String realmName,
			@PathVariable("tokenId") UUID tokenId,
			@RequestParam(name = "filterOrganizationId", defaultValue = "") String filterOrganizationIdRaw,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String redirectUrl = buildRedirectUrl(realm, filterOrganizationIdRaw);
		try {
			ScimToken deleted = this.scimTokenService.deleteToken(
					realm.id(),
					tokenId,
					resolveActorUserId(authentication),
					resolveActorUsername(authentication),
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			redirectAttributes.addFlashAttribute("scimStatusMessage",
					this.localizer.text("admin.scim.flash.deleted", deleted.name()));
		}
		catch (ScimTokenNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "SCIM token not found: " + tokenId, ex);
		}
		catch (ScimTokenConflictException ex) {
			redirectAttributes.addFlashAttribute("scimErrorMessage",
					this.localizer.text("admin.scim.error.deleteActiveToken"));
		}
		return redirectUrl;
	}

	private @Nullable Instant resolveExpiration(String presetRaw, String customDateRaw, Instant now) {
		String preset = presetRaw == null ? "never" : presetRaw.trim().toLowerCase(Locale.ROOT);
		return switch (preset) {
			case "", "never" -> null;
			case "30d" -> now.plus(Duration.ofDays(30));
			case "90d" -> now.plus(Duration.ofDays(90));
			case "365d" -> now.plus(Duration.ofDays(365));
			case "custom" -> {
				if (customDateRaw == null || customDateRaw.isBlank()) {
					throw new ScimUiValidationException(this.localizer.text("admin.scim.error.customDateRequired"));
				}
				LocalDate parsedDate;
				try {
					parsedDate = LocalDate.parse(customDateRaw.trim());
				}
				catch (DateTimeParseException ex) {
					throw new ScimUiValidationException(this.localizer.text("admin.scim.error.invalidExpiration"));
				}
				Instant endOfDayUtc = parsedDate.atTime(23, 59, 59).toInstant(ZoneOffset.UTC);
				if (!endOfDayUtc.isAfter(now)) {
					throw new ScimUiValidationException(this.localizer.text("admin.scim.error.customDatePast"));
				}
				yield endOfDayUtc;
			}
			default -> throw new ScimUiValidationException(this.localizer.text("admin.scim.error.invalidExpiration"));
		};
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static String buildRedirectUrl(Realm realm, @Nullable String filterOrganizationIdRaw) {
		String base = "redirect:/admin/realms/" + realm.name() + "/scim";
		if (filterOrganizationIdRaw == null || filterOrganizationIdRaw.isBlank()) {
			return base;
		}
		try {
			UUID parsed = UUID.fromString(filterOrganizationIdRaw.trim());
			return base + "?organizationId=" + parsed;
		}
		catch (IllegalArgumentException ex) {
			return base;
		}
	}

	private static @Nullable UUID parseOptionalUuid(@Nullable String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		return UUID.fromString(raw.trim());
	}

	private static @Nullable UUID resolveActorUserId(@Nullable Authentication authentication) {
		if (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return userDetails.getUserId();
		}
		return null;
	}

	private static @Nullable String resolveActorUsername(@Nullable Authentication authentication) {
		return authentication != null ? authentication.getName() : null;
	}

	private static final class ScimUiValidationException extends RuntimeException {

		private ScimUiValidationException(String message) {
			super(message);
		}

	}

}
