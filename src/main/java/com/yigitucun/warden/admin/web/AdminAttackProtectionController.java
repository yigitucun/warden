package com.yigitucun.warden.admin.web;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.yigitucun.warden.accesscontrol.application.DisposableEmailChecker;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.application.BotDetectionProviderVerifier.BotProviderTestResult;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService;
import com.yigitucun.warden.attackprotection.application.BreachedPasswordService.HibpConnectivityResult;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.IpAllowListMatcher;
import com.yigitucun.warden.attackprotection.domain.IpThrottleMode;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AdminAttackProtectionController {

	private static final String ACTIVE_NAV = "attack-protection";
	private static final String CRUMB_SECURITY = "admin.attackProtection.breadcrumb.security";
	private static final String CRUMB_ATTACK_PROTECTION = "admin.nav.attackProtection";

	private final RealmService realmService;
	private final AttackProtectionSettingsService settingsService;
	private final TurnstileService turnstileService;
	private final BreachedPasswordService breachedPasswordService;
	private final DisposableEmailChecker disposableEmailChecker;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminAttackProtectionController(
			RealmService realmService,
			AttackProtectionSettingsService settingsService,
			TurnstileService turnstileService,
			BreachedPasswordService breachedPasswordService,
			DisposableEmailChecker disposableEmailChecker,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.settingsService = settingsService;
		this.turnstileService = turnstileService;
		this.breachedPasswordService = breachedPasswordService;
		this.disposableEmailChecker = disposableEmailChecker;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping("/admin/attack-protection")
	public String redirectOverviewToActiveRealm(Authentication authentication) {
		String activeRealm = this.layoutSupport.resolveActiveRealmName(authentication);
		return "redirect:/admin/realms/" + activeRealm + "/attack-protection";
	}

	@GetMapping("/admin/attack-protection/{section:bot-detection|ip-throttling|brute-force|breached-passwords|signup-protection}")
	public String redirectSectionToActiveRealm(
			@PathVariable("section") String section,
			Authentication authentication
	) {
		String activeRealm = this.layoutSupport.resolveActiveRealmName(authentication);
		return "redirect:/admin/realms/" + activeRealm + "/attack-protection/" + section;
	}

	@GetMapping("/admin/realms/{realm}/attack-protection")
	public String overview(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realm.id());
		List<AdminBreadcrumbItem> breadcrumbs = List.of(
				new AdminBreadcrumbItem(CRUMB_SECURITY, null),
				new AdminBreadcrumbItem(CRUMB_ATTACK_PROTECTION, null)
		);
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("settings", settings);
		return "pages/admin/attackprotection/overview";
	}

	@GetMapping("/admin/realms/{realm}/attack-protection/bot-detection")
	public String botDetectionForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realm.id());
		populateBotDetectionModel(
				model, realm, settings, authentication, csrfToken,
				settings.turnstileEnabled(),
				settings.botProvider(),
				emptyIfNull(settings.turnstileSiteKey()),
				emptyIfNull(settings.turnstileIpAllowlist()),
				settings.turnstileLoginPolicy(),
				settings.turnstileSignupPolicy(),
				settings.turnstilePasswordResetPolicy(),
				Integer.toString(settings.turnstileFailureThreshold()),
				settings.turnstileFailOpen(),
				Integer.toString(settings.altchaDifficulty()),
				Integer.toString(settings.altchaChallengeTtlSeconds()),
				false,
				null,
				Map.of()
		);
		return "pages/admin/attackprotection/botDetection";
	}

	@PostMapping("/admin/realms/{realm}/attack-protection/bot-detection")
	public String updateBotDetection(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "turnstileEnabled", defaultValue = "false") boolean turnstileEnabled,
			@RequestParam(name = "botProvider", defaultValue = "TURNSTILE") String botProviderRaw,
			@RequestParam(name = "turnstileSiteKey", defaultValue = "") String turnstileSiteKey,
			@RequestParam(name = "turnstileSecretKey", defaultValue = "") String turnstileSecretKey,
			@RequestParam(name = "clearTurnstileSecret", defaultValue = "false") boolean clearTurnstileSecret,
			@RequestParam(name = "turnstileIpAllowlist", defaultValue = "") String turnstileIpAllowlist,
			@RequestParam(name = "turnstileLoginPolicy", defaultValue = "NEVER") String loginPolicyRaw,
			@RequestParam(name = "turnstileSignupPolicy", defaultValue = "NEVER") String signupPolicyRaw,
			@RequestParam(name = "turnstilePasswordResetPolicy", defaultValue = "NEVER") String resetPolicyRaw,
			@RequestParam(name = "turnstileFailureThreshold", required = false) String thresholdRaw,
			@RequestParam(name = "turnstileFailOpen", defaultValue = "false") boolean failOpen,
			@RequestParam(name = "altchaDifficulty", required = false) String altchaDifficultyRaw,
			@RequestParam(name = "altchaChallengeTtlSeconds", required = false) String altchaTtlRaw,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection current = this.settingsService.getOrDefaults(realm.id());
		Map<String, String> fieldErrors = new LinkedHashMap<>();

		BotDetectionProvider botProvider = parseBotProvider(botProviderRaw, fieldErrors);
		BotDetectionProvider effectiveProvider = botProvider != null ? botProvider : current.botProvider();

		TurnstilePolicy loginPolicy = parseTurnstilePolicy(loginPolicyRaw, "turnstileLoginPolicy", fieldErrors);
		TurnstilePolicy signupPolicy = parseTurnstilePolicy(signupPolicyRaw, "turnstileSignupPolicy", fieldErrors);
		TurnstilePolicy resetPolicy = parseTurnstilePolicy(resetPolicyRaw, "turnstilePasswordResetPolicy", fieldErrors);

		boolean anyAfterFailures = loginPolicy == TurnstilePolicy.AFTER_FAILURES
				|| signupPolicy == TurnstilePolicy.AFTER_FAILURES
				|| resetPolicy == TurnstilePolicy.AFTER_FAILURES;

		int effectiveThreshold = current.turnstileFailureThreshold();
		String thresholdDisplay = thresholdRaw != null ? thresholdRaw : Integer.toString(current.turnstileFailureThreshold());
		if (anyAfterFailures || (thresholdRaw != null && !thresholdRaw.isBlank())) {
			Integer parsed = parseIntInRange(
					thresholdRaw,
					RealmAttackProtection.MIN_TURNSTILE_FAILURE_THRESHOLD,
					RealmAttackProtection.MAX_TURNSTILE_FAILURE_THRESHOLD,
					"turnstileFailureThreshold",
					fieldErrors
			);
			if (parsed != null) {
				effectiveThreshold = parsed;
			}
		}

		int effectiveDifficulty = current.altchaDifficulty();
		String difficultyDisplay = altchaDifficultyRaw != null ? altchaDifficultyRaw : Integer.toString(current.altchaDifficulty());
		if (effectiveProvider == BotDetectionProvider.ALTCHA && altchaDifficultyRaw != null && !altchaDifficultyRaw.isBlank()) {
			Integer parsed = parseIntInRange(
					altchaDifficultyRaw,
					RealmAttackProtection.MIN_ALTCHA_DIFFICULTY,
					RealmAttackProtection.MAX_ALTCHA_DIFFICULTY,
					"altchaDifficulty",
					fieldErrors
			);
			if (parsed != null) {
				effectiveDifficulty = parsed;
			}
		}

		int effectiveAltchaTtl = current.altchaChallengeTtlSeconds();
		String altchaTtlDisplay = altchaTtlRaw != null ? altchaTtlRaw : Integer.toString(current.altchaChallengeTtlSeconds());
		if (effectiveProvider == BotDetectionProvider.ALTCHA && altchaTtlRaw != null && !altchaTtlRaw.isBlank()) {
			Integer parsed = parseIntInRange(
					altchaTtlRaw,
					RealmAttackProtection.MIN_ALTCHA_TTL_SECONDS,
					RealmAttackProtection.MAX_ALTCHA_TTL_SECONDS,
					"altchaChallengeTtlSeconds",
					fieldErrors
			);
			if (parsed != null) {
				effectiveAltchaTtl = parsed;
			}
		}

		String validatedAllowlist = validateAllowlistField(turnstileIpAllowlist, "turnstileIpAllowlist", fieldErrors);

		String trimmedSiteKey = turnstileSiteKey.trim();
		if (effectiveProvider.requiresRemoteKeys()) {
			if (trimmedSiteKey.length() > RealmAttackProtection.MAX_TURNSTILE_SITE_KEY_LENGTH) {
				fieldErrors.put("turnstileSiteKey", this.localizer.text(
						"admin.attackProtection.error.siteKeyTooLong",
						RealmAttackProtection.MAX_TURNSTILE_SITE_KEY_LENGTH
				));
			}
			if (turnstileEnabled && trimmedSiteKey.isEmpty()) {
				fieldErrors.put("turnstileSiteKey", this.localizer.text("admin.attackProtection.error.siteKeyRequired"));
			}
			boolean hasNewSecret = !turnstileSecretKey.trim().isEmpty();
			boolean providerChanged = current.botProvider() != effectiveProvider;
			boolean willHaveSecret = hasNewSecret || (!clearTurnstileSecret && !providerChanged && current.hasTurnstileSecret());
			if (turnstileEnabled && !willHaveSecret) {
				fieldErrors.put("turnstileSecretKey", this.localizer.text("admin.attackProtection.error.secretKeyRequired"));
			}
		}

		if (!fieldErrors.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateBotDetectionModel(
					model, realm, current, authentication, csrfToken,
					turnstileEnabled,
					effectiveProvider,
					trimmedSiteKey,
					turnstileIpAllowlist,
					loginPolicy != null ? loginPolicy : current.turnstileLoginPolicy(),
					signupPolicy != null ? signupPolicy : current.turnstileSignupPolicy(),
					resetPolicy != null ? resetPolicy : current.turnstilePasswordResetPolicy(),
					thresholdDisplay,
					failOpen,
					difficultyDisplay,
					altchaTtlDisplay,
					clearTurnstileSecret,
					this.localizer.text("admin.attackProtection.error.validation"),
					fieldErrors
			);
			return "pages/admin/attackprotection/botDetection";
		}

		RealmAttackProtection saved = this.settingsService.updateBotDetection(
				realm.id(),
				turnstileEnabled,
				effectiveProvider,
				trimmedSiteKey,
				turnstileSecretKey,
				clearTurnstileSecret,
				validatedAllowlist,
				loginPolicy,
				signupPolicy,
				resetPolicy,
				effectiveThreshold,
				failOpen,
				effectiveDifficulty,
				effectiveAltchaTtl
		);

		// Never log the bot provider secret key value!
		String auditDetails = "section=bot_detection"
				+ ", provider=" + saved.botProvider().name()
				+ ", enabled=" + saved.turnstileEnabled()
				+ ", loginPolicy=" + saved.turnstileLoginPolicy().name()
				+ ", signupPolicy=" + saved.turnstileSignupPolicy().name()
				+ ", passwordResetPolicy=" + saved.turnstilePasswordResetPolicy().name()
				+ ", threshold=" + saved.turnstileFailureThreshold()
				+ ", secretConfigured=" + saved.hasTurnstileSecret()
				+ ", failOpen=" + saved.turnstileFailOpen()
				+ ", allowlistCount=" + countAllowlistEntries(saved.turnstileIpAllowlist());
		recordUpdatedAudit(realm, authentication, request, auditDetails);

		redirectAttributes.addFlashAttribute("statusMessage", this.localizer.text("admin.attackProtection.status.turnstileSaved"));
		return "redirect:/admin/realms/" + realm.name() + "/attack-protection/bot-detection";
	}

	@PostMapping("/admin/realms/{realm}/attack-protection/bot-detection/test")
	public String testBotDetectionProvider(
			@PathVariable("realm") String realmName,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		BotProviderTestResult result = this.turnstileService.testProvider(realm.id());
		model.addAttribute("result", result);
		return "pages/admin/attackprotection/botTestResult";
	}

	@GetMapping("/admin/realms/{realm}/attack-protection/ip-throttling")
	public String ipThrottlingForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realm.id());
		populateIpThrottlingModel(
				model, realm, settings, authentication, csrfToken,
				settings.ipThrottleEnabled(),
				settings.ipThrottleMode(),
				settings.ipThrottleUseCustom(),
				Integer.toString(settings.effectiveIpDistinctUsernamesThreshold()),
				Integer.toString(settings.effectiveIpMaxFailedAttempts()),
				Integer.toString(settings.effectiveIpThrottleWindowSeconds()),
				Integer.toString(settings.effectiveIpBlockDurationSeconds()),
				emptyIfNull(settings.ipThrottleAllowlist()),
				null,
				Map.of()
		);
		return "pages/admin/attackprotection/ipThrottling";
	}

	@PostMapping("/admin/realms/{realm}/attack-protection/ip-throttling")
	public String updateIpThrottling(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "ipThrottleEnabled", defaultValue = "false") boolean ipThrottleEnabled,
			@RequestParam(name = "ipThrottleMode", defaultValue = "ACTIVE") String ipThrottleModeRaw,
			@RequestParam(name = "ipThrottleUseCustom", defaultValue = "false") boolean useCustom,
			@RequestParam(name = "ipDistinctUsernamesThreshold", required = false) String distinctRaw,
			@RequestParam(name = "ipMaxFailedAttempts", required = false) String maxAttemptsRaw,
			@RequestParam(name = "ipThrottleWindowSeconds", required = false) String windowRaw,
			@RequestParam(name = "ipBlockDurationSeconds", required = false) String blockDurationRaw,
			@RequestParam(name = "ipThrottleAllowlist", defaultValue = "") String allowlist,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection current = this.settingsService.getOrDefaults(realm.id());
		Map<String, String> fieldErrors = new LinkedHashMap<>();

		IpThrottleMode mode = parseIpThrottleMode(ipThrottleModeRaw, fieldErrors);
		String validatedAllowlist = validateAllowlistField(allowlist, "ipThrottleAllowlist", fieldErrors);

		int distinct = RealmAttackProtection.DEFAULT_IP_DISTINCT_USERNAMES_THRESHOLD;
		int maxAttempts = RealmAttackProtection.DEFAULT_IP_MAX_FAILED_ATTEMPTS;
		int windowSeconds = RealmAttackProtection.DEFAULT_IP_THROTTLE_WINDOW_SECONDS;
		int blockDurationSeconds = RealmAttackProtection.DEFAULT_IP_BLOCK_DURATION_SECONDS;

		String distinctDisplay = distinctRaw != null ? distinctRaw : Integer.toString(current.effectiveIpDistinctUsernamesThreshold());
		String maxAttemptsDisplay = maxAttemptsRaw != null ? maxAttemptsRaw : Integer.toString(current.effectiveIpMaxFailedAttempts());
		String windowDisplay = windowRaw != null ? windowRaw : Integer.toString(current.effectiveIpThrottleWindowSeconds());
		String blockDurationDisplay = blockDurationRaw != null ? blockDurationRaw : Integer.toString(current.effectiveIpBlockDurationSeconds());

		if (useCustom) {
			Integer parsedDistinct = parseIntInRange(
					distinctRaw,
					RealmAttackProtection.MIN_IP_DISTINCT_USERNAMES_THRESHOLD,
					RealmAttackProtection.MAX_IP_DISTINCT_USERNAMES_THRESHOLD,
					"ipDistinctUsernamesThreshold",
					fieldErrors
			);
			Integer parsedMax = parseIntInRange(
					maxAttemptsRaw,
					RealmAttackProtection.MIN_IP_MAX_FAILED_ATTEMPTS,
					RealmAttackProtection.MAX_IP_MAX_FAILED_ATTEMPTS,
					"ipMaxFailedAttempts",
					fieldErrors
			);
			Integer parsedWindow = parseIntInRange(
					windowRaw,
					RealmAttackProtection.MIN_IP_THROTTLE_WINDOW_SECONDS,
					RealmAttackProtection.MAX_IP_THROTTLE_WINDOW_SECONDS,
					"ipThrottleWindowSeconds",
					fieldErrors
			);
			Integer parsedBlock = parseIntInRange(
					blockDurationRaw,
					RealmAttackProtection.MIN_IP_BLOCK_DURATION_SECONDS,
					RealmAttackProtection.MAX_IP_BLOCK_DURATION_SECONDS,
					"ipBlockDurationSeconds",
					fieldErrors
			);
			if (parsedDistinct != null) {
				distinct = parsedDistinct;
			}
			if (parsedMax != null) {
				maxAttempts = parsedMax;
			}
			if (parsedWindow != null) {
				windowSeconds = parsedWindow;
			}
			if (parsedBlock != null) {
				blockDurationSeconds = parsedBlock;
			}
		}

		if (!fieldErrors.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateIpThrottlingModel(
					model, realm, current, authentication, csrfToken,
					ipThrottleEnabled,
					mode != null ? mode : current.ipThrottleMode(),
					useCustom,
					distinctDisplay,
					maxAttemptsDisplay,
					windowDisplay,
					blockDurationDisplay,
					allowlist,
					this.localizer.text("admin.attackProtection.error.validation"),
					fieldErrors
			);
			return "pages/admin/attackprotection/ipThrottling";
		}

		RealmAttackProtection saved = this.settingsService.updateIpThrottling(
				realm.id(),
				ipThrottleEnabled,
				mode,
				useCustom,
				distinct,
				maxAttempts,
				windowSeconds,
				blockDurationSeconds,
				validatedAllowlist
		);
		String auditDetails = "section=ip_throttling"
				+ ", enabled=" + saved.ipThrottleEnabled()
				+ ", mode=" + saved.ipThrottleMode().name()
				+ ", useCustom=" + saved.ipThrottleUseCustom()
				+ ", distinctUsernamesThreshold=" + saved.ipDistinctUsernamesThreshold()
				+ ", maxFailedAttempts=" + saved.ipMaxFailedAttempts()
				+ ", windowSeconds=" + saved.ipThrottleWindowSeconds()
				+ ", blockDurationSeconds=" + saved.ipBlockDurationSeconds()
				+ ", allowlistCount=" + countAllowlistEntries(saved.ipThrottleAllowlist());
		recordUpdatedAudit(realm, authentication, request, auditDetails);

		redirectAttributes.addFlashAttribute("statusMessage", this.localizer.text("admin.attackProtection.status.ipThrottlingSaved"));
		return "redirect:/admin/realms/" + realm.name() + "/attack-protection/ip-throttling";
	}

	@GetMapping("/admin/realms/{realm}/attack-protection/brute-force")
	public String bruteForceForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realm.id());
		populateBruteForceModel(
				model, realm, settings, authentication, csrfToken,
				settings.bruteForceEnabled(),
				settings.bruteForceUseCustom(),
				Integer.toString(settings.effectiveMaxFailedAttempts()),
				Integer.toString(settings.effectiveFailureWindowSeconds()),
				Integer.toString(settings.effectiveLockoutDurationSeconds()),
				emptyIfNull(settings.bruteForceAllowlist()),
				null,
				Map.of()
		);
		return "pages/admin/attackprotection/bruteForce";
	}

	@PostMapping("/admin/realms/{realm}/attack-protection/brute-force")
	public String updateBruteForce(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "bruteForceEnabled", defaultValue = "false") boolean bruteForceEnabled,
			@RequestParam(name = "bruteForceUseCustom", defaultValue = "false") boolean useCustom,
			@RequestParam(name = "maxFailedAttempts", required = false) String maxAttemptsRaw,
			@RequestParam(name = "failureWindowSeconds", required = false) String windowRaw,
			@RequestParam(name = "lockoutDurationSeconds", required = false) String lockoutDurationRaw,
			@RequestParam(name = "bruteForceAllowlist", defaultValue = "") String allowlist,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection current = this.settingsService.getOrDefaults(realm.id());
		Map<String, String> fieldErrors = new LinkedHashMap<>();

		String validatedAllowlist = validateAllowlistField(allowlist, "bruteForceAllowlist", fieldErrors);

		int maxAttempts = RealmAttackProtection.DEFAULT_MAX_FAILED_ATTEMPTS;
		int windowSeconds = RealmAttackProtection.DEFAULT_FAILURE_WINDOW_SECONDS;
		int lockoutDurationSeconds = RealmAttackProtection.DEFAULT_LOCKOUT_DURATION_SECONDS;

		String maxAttemptsDisplay = maxAttemptsRaw != null ? maxAttemptsRaw : Integer.toString(current.effectiveMaxFailedAttempts());
		String windowDisplay = windowRaw != null ? windowRaw : Integer.toString(current.effectiveFailureWindowSeconds());
		String lockoutDisplay = lockoutDurationRaw != null ? lockoutDurationRaw : Integer.toString(current.effectiveLockoutDurationSeconds());

		if (useCustom) {
			Integer parsedMax = parseIntInRange(
					maxAttemptsRaw,
					RealmAttackProtection.MIN_MAX_FAILED_ATTEMPTS,
					RealmAttackProtection.MAX_MAX_FAILED_ATTEMPTS,
					"maxFailedAttempts",
					fieldErrors
			);
			Integer parsedWindow = parseIntInRange(
					windowRaw,
					RealmAttackProtection.MIN_FAILURE_WINDOW_SECONDS,
					RealmAttackProtection.MAX_FAILURE_WINDOW_SECONDS,
					"failureWindowSeconds",
					fieldErrors
			);
			Integer parsedLockout = parseIntInRange(
					lockoutDurationRaw,
					RealmAttackProtection.MIN_LOCKOUT_DURATION_SECONDS,
					RealmAttackProtection.MAX_LOCKOUT_DURATION_SECONDS,
					"lockoutDurationSeconds",
					fieldErrors
			);
			if (parsedMax != null) {
				maxAttempts = parsedMax;
			}
			if (parsedWindow != null) {
				windowSeconds = parsedWindow;
			}
			if (parsedLockout != null) {
				lockoutDurationSeconds = parsedLockout;
			}
		}

		if (!fieldErrors.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateBruteForceModel(
					model, realm, current, authentication, csrfToken,
					bruteForceEnabled,
					useCustom,
					maxAttemptsDisplay,
					windowDisplay,
					lockoutDisplay,
					allowlist,
					this.localizer.text("admin.attackProtection.error.validation"),
					fieldErrors
			);
			return "pages/admin/attackprotection/bruteForce";
		}

		RealmAttackProtection saved = this.settingsService.updateBruteForce(
				realm.id(),
				bruteForceEnabled,
				useCustom,
				maxAttempts,
				windowSeconds,
				lockoutDurationSeconds,
				validatedAllowlist
		);
		String auditDetails = "section=brute_force"
				+ ", enabled=" + saved.bruteForceEnabled()
				+ ", useCustom=" + saved.bruteForceUseCustom()
				+ ", maxFailedAttempts=" + saved.maxFailedAttempts()
				+ ", failureWindowSeconds=" + saved.failureWindowSeconds()
				+ ", lockoutDurationSeconds=" + saved.lockoutDurationSeconds()
				+ ", allowlistCount=" + countAllowlistEntries(saved.bruteForceAllowlist());
		recordUpdatedAudit(realm, authentication, request, auditDetails);

		redirectAttributes.addFlashAttribute("statusMessage", this.localizer.text("admin.attackProtection.status.bruteForceSaved"));
		return "redirect:/admin/realms/" + realm.name() + "/attack-protection/brute-force";
	}

	@GetMapping("/admin/realms/{realm}/attack-protection/breached-passwords")
	public String breachedPasswordsForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realm.id());
		populateBreachedPasswordsModel(
				model, realm, settings, authentication, csrfToken,
				settings.hibpEnabled(),
				settings.hibpAction(),
				settings.hibpProtectSignup(),
				settings.hibpProtectPasswordReset(),
				settings.hibpProtectPasswordChange(),
				Integer.toString(settings.hibpTimeoutMs()),
				settings.hibpFailOpen(),
				null,
				Map.of()
		);
		return "pages/admin/attackprotection/breachedPasswords";
	}

	@PostMapping("/admin/realms/{realm}/attack-protection/breached-passwords")
	public String updateBreachedPasswords(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "hibpEnabled", defaultValue = "false") boolean hibpEnabled,
			@RequestParam(name = "hibpAction", defaultValue = "WARN") String hibpActionRaw,
			@RequestParam(name = "hibpProtectSignup", defaultValue = "false") boolean protectSignup,
			@RequestParam(name = "hibpProtectPasswordReset", defaultValue = "false") boolean protectPasswordReset,
			@RequestParam(name = "hibpProtectPasswordChange", defaultValue = "false") boolean protectPasswordChange,
			@RequestParam(name = "hibpTimeoutMs", defaultValue = "") String timeoutMsRaw,
			@RequestParam(name = "hibpFailOpen", defaultValue = "false") boolean hibpFailOpen,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection current = this.settingsService.getOrDefaults(realm.id());
		Map<String, String> fieldErrors = new LinkedHashMap<>();

		HibpAction action = parseHibpAction(hibpActionRaw, fieldErrors);
		Integer timeoutMs = parseIntInRange(
				timeoutMsRaw,
				RealmAttackProtection.MIN_HIBP_TIMEOUT_MS,
				RealmAttackProtection.MAX_HIBP_TIMEOUT_MS,
				"hibpTimeoutMs",
				fieldErrors
		);

		if (!fieldErrors.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateBreachedPasswordsModel(
					model, realm, current, authentication, csrfToken,
					hibpEnabled,
					action != null ? action : current.hibpAction(),
					protectSignup,
					protectPasswordReset,
					protectPasswordChange,
					timeoutMsRaw,
					hibpFailOpen,
					this.localizer.text("admin.attackProtection.error.validation"),
					fieldErrors
			);
			return "pages/admin/attackprotection/breachedPasswords";
		}

		RealmAttackProtection saved = this.settingsService.updateHibp(
				realm.id(),
				hibpEnabled,
				action,
				protectSignup,
				protectPasswordReset,
				protectPasswordChange,
				timeoutMs,
				hibpFailOpen
		);
		String auditDetails = "section=breached_passwords"
				+ ", enabled=" + saved.hibpEnabled()
				+ ", action=" + saved.hibpAction().name()
				+ ", protectSignup=" + saved.hibpProtectSignup()
				+ ", protectPasswordReset=" + saved.hibpProtectPasswordReset()
				+ ", protectPasswordChange=" + saved.hibpProtectPasswordChange()
				+ ", timeoutMs=" + saved.hibpTimeoutMs()
				+ ", failOpen=" + saved.hibpFailOpen();
		recordUpdatedAudit(realm, authentication, request, auditDetails);

		redirectAttributes.addFlashAttribute("statusMessage", this.localizer.text("admin.attackProtection.status.hibpSaved"));
		return "redirect:/admin/realms/" + realm.name() + "/attack-protection/breached-passwords";
	}

	@PostMapping("/admin/realms/{realm}/attack-protection/breached-passwords/test-hibp")
	public String testHibpConnection(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "hibpTimeoutMs", required = false) String timeoutMsRaw,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realm.id());
		int timeoutMs = settings.hibpTimeoutMs();
		if (timeoutMsRaw != null && !timeoutMsRaw.isBlank()) {
			try {
				timeoutMs = Integer.parseInt(timeoutMsRaw.trim());
			}
			catch (NumberFormatException ignored) {
				// Fallback to persisted timeout
			}
		}
		HibpConnectivityResult result = this.breachedPasswordService.testConnection(timeoutMs);
		model.addAttribute("testResult", result);
		return "pages/admin/attackprotection/hibpTestResult";
	}

	@GetMapping("/admin/realms/{realm}/attack-protection/signup-protection")
	public String signupProtectionForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realm.id());
		List<AdminBreadcrumbItem> breadcrumbs = detailBreadcrumbs(realm, "admin.attackProtection.signup.title");
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("settings", settings);
		model.addAttribute("disposableDomainCount", this.disposableEmailChecker.domainCount());
		return "pages/admin/attackprotection/signupProtection";
	}

	@PostMapping("/admin/realms/{realm}/attack-protection/signup-protection")
	public String updateSignupProtection(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "blockDisposableEmails", defaultValue = "false") boolean blockDisposableEmails,
			@RequestParam(name = "blockEmailSubaddresses", defaultValue = "false") boolean blockEmailSubaddresses,
			@RequestParam(name = "preventUserEnumeration", defaultValue = "false") boolean preventUserEnumeration,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		RealmAttackProtection saved = this.settingsService.updateSignupProtection(
				realm.id(),
				blockDisposableEmails,
				blockEmailSubaddresses,
				preventUserEnumeration
		);
		String auditDetails = "section=signup_protection"
				+ ", blockDisposableEmails=" + saved.blockDisposableEmails()
				+ ", blockEmailSubaddresses=" + saved.blockEmailSubaddresses()
				+ ", preventUserEnumeration=" + saved.preventUserEnumeration();
		recordUpdatedAudit(realm, authentication, request, auditDetails);
		redirectAttributes.addFlashAttribute("statusMessage", this.localizer.text("admin.attackProtection.status.signupSaved"));
		return "redirect:/admin/realms/" + realm.name() + "/attack-protection/signup-protection";
	}

	private void populateBotDetectionModel(
			Model model,
			Realm realm,
			RealmAttackProtection settings,
			Authentication authentication,
			CsrfToken csrfToken,
			boolean enabled,
			BotDetectionProvider botProvider,
			String siteKey,
			String ipAllowlist,
			TurnstilePolicy loginPolicy,
			TurnstilePolicy signupPolicy,
			TurnstilePolicy passwordResetPolicy,
			String failureThreshold,
			boolean failOpen,
			String altchaDifficulty,
			String altchaChallengeTtlSeconds,
			boolean clearSecret,
			String errorMessage,
			Map<String, String> fieldErrors
	) {
		List<AdminBreadcrumbItem> breadcrumbs = detailBreadcrumbs(realm, "admin.attackProtection.botDetection.title");
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("settings", settings);
		model.addAttribute("turnstileEnabled", enabled);
		model.addAttribute("botProvider", botProvider);
		model.addAttribute("turnstileSiteKey", siteKey);
		model.addAttribute("turnstileSecretConfigured", settings.hasTurnstileSecret() && settings.botProvider() == botProvider);
		model.addAttribute("clearTurnstileSecret", clearSecret);
		model.addAttribute("turnstileIpAllowlist", ipAllowlist);
		model.addAttribute("turnstileLoginPolicy", loginPolicy);
		model.addAttribute("turnstileSignupPolicy", signupPolicy);
		model.addAttribute("turnstilePasswordResetPolicy", passwordResetPolicy);
		model.addAttribute("turnstileFailureThreshold", failureThreshold);
		model.addAttribute("turnstileFailOpen", failOpen);
		model.addAttribute("altchaDifficulty", altchaDifficulty);
		model.addAttribute("altchaChallengeTtlSeconds", altchaChallengeTtlSeconds);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("fieldErrors", fieldErrors);
	}

	private void populateIpThrottlingModel(
			Model model,
			Realm realm,
			RealmAttackProtection settings,
			Authentication authentication,
			CsrfToken csrfToken,
			boolean enabled,
			IpThrottleMode mode,
			boolean useCustom,
			String distinctUsernames,
			String maxFailedAttempts,
			String windowSeconds,
			String blockDurationSeconds,
			String allowlist,
			String errorMessage,
			Map<String, String> fieldErrors
	) {
		List<AdminBreadcrumbItem> breadcrumbs = detailBreadcrumbs(realm, "admin.attackProtection.ipThrottle.title");
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("settings", settings);
		model.addAttribute("ipThrottleEnabled", enabled);
		model.addAttribute("ipThrottleMode", mode);
		model.addAttribute("ipThrottleUseCustom", useCustom);
		model.addAttribute("ipDistinctUsernamesThreshold", distinctUsernames);
		model.addAttribute("ipMaxFailedAttempts", maxFailedAttempts);
		model.addAttribute("ipThrottleWindowSeconds", windowSeconds);
		model.addAttribute("ipBlockDurationSeconds", blockDurationSeconds);
		model.addAttribute("ipThrottleAllowlist", allowlist);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("fieldErrors", fieldErrors);
	}

	private void populateBruteForceModel(
			Model model,
			Realm realm,
			RealmAttackProtection settings,
			Authentication authentication,
			CsrfToken csrfToken,
			boolean enabled,
			boolean useCustom,
			String maxFailedAttempts,
			String windowSeconds,
			String lockoutDurationSeconds,
			String allowlist,
			String errorMessage,
			Map<String, String> fieldErrors
	) {
		List<AdminBreadcrumbItem> breadcrumbs = detailBreadcrumbs(realm, "admin.attackProtection.bruteForce.title");
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("settings", settings);
		model.addAttribute("bruteForceEnabled", enabled);
		model.addAttribute("bruteForceUseCustom", useCustom);
		model.addAttribute("maxFailedAttempts", maxFailedAttempts);
		model.addAttribute("failureWindowSeconds", windowSeconds);
		model.addAttribute("lockoutDurationSeconds", lockoutDurationSeconds);
		model.addAttribute("bruteForceAllowlist", allowlist);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("fieldErrors", fieldErrors);
	}

	private void populateBreachedPasswordsModel(
			Model model,
			Realm realm,
			RealmAttackProtection settings,
			Authentication authentication,
			CsrfToken csrfToken,
			boolean enabled,
			HibpAction action,
			boolean protectSignup,
			boolean protectPasswordReset,
			boolean protectPasswordChange,
			String timeoutMs,
			boolean failOpen,
			String errorMessage,
			Map<String, String> fieldErrors
	) {
		List<AdminBreadcrumbItem> breadcrumbs = detailBreadcrumbs(realm, "admin.attackProtection.hibp.title");
		AdminLayoutModel layout = this.layoutSupport.createLayout(ACTIVE_NAV, realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("settings", settings);
		model.addAttribute("hibpEnabled", enabled);
		model.addAttribute("hibpAction", action);
		model.addAttribute("hibpProtectSignup", protectSignup);
		model.addAttribute("hibpProtectPasswordReset", protectPasswordReset);
		model.addAttribute("hibpProtectPasswordChange", protectPasswordChange);
		model.addAttribute("hibpTimeoutMs", timeoutMs);
		model.addAttribute("hibpFailOpen", failOpen);
		model.addAttribute("errorMessage", errorMessage);
		model.addAttribute("fieldErrors", fieldErrors);
	}

	private List<AdminBreadcrumbItem> detailBreadcrumbs(Realm realm, String detailLabelKey) {
		return List.of(
				new AdminBreadcrumbItem(CRUMB_SECURITY, null),
				new AdminBreadcrumbItem(CRUMB_ATTACK_PROTECTION, "/admin/realms/" + realm.name() + "/attack-protection"),
				new AdminBreadcrumbItem(detailLabelKey, null)
		);
	}

	private void recordUpdatedAudit(
			Realm realm,
			Authentication authentication,
			HttpServletRequest request,
			String auditDetails
	) {
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.ATTACK_PROTECTION_UPDATED,
				"REALM_ATTACK_PROTECTION",
				realm.id().toString(),
				request,
				auditDetails
		);
	}

	private String validateAllowlistField(String raw, String fieldName, Map<String, String> fieldErrors) {
		IpAllowListMatcher.ValidationResult validation = IpAllowListMatcher.validate(raw);
		if (validation.tooLong()) {
			fieldErrors.put(fieldName, this.localizer.text(
					"admin.attackProtection.error.allowlistTooLong",
					IpAllowListMatcher.MAX_ALLOWLIST_LENGTH
			));
			return "";
		}
		if (!validation.valid()) {
			fieldErrors.put(fieldName, this.localizer.text(
					"admin.attackProtection.error.allowlistInvalid",
					String.join(", ", validation.invalidEntries())
			));
			return "";
		}
		return validation.normalized();
	}

	private BotDetectionProvider parseBotProvider(String raw, Map<String, String> fieldErrors) {
		try {
			return BotDetectionProvider.parse(raw);
		}
		catch (IllegalArgumentException ex) {
			fieldErrors.put("botProvider", this.localizer.text("admin.attackProtection.error.invalidOption"));
			return null;
		}
	}

	private TurnstilePolicy parseTurnstilePolicy(String raw, String fieldName, Map<String, String> fieldErrors) {
		try {
			return TurnstilePolicy.parse(raw);
		}
		catch (IllegalArgumentException ex) {
			fieldErrors.put(fieldName, this.localizer.text("admin.attackProtection.error.invalidOption"));
			return null;
		}
	}

	private IpThrottleMode parseIpThrottleMode(String raw, Map<String, String> fieldErrors) {
		try {
			return IpThrottleMode.parse(raw);
		}
		catch (IllegalArgumentException ex) {
			fieldErrors.put("ipThrottleMode", this.localizer.text("admin.attackProtection.error.invalidOption"));
			return null;
		}
	}

	private HibpAction parseHibpAction(String raw, Map<String, String> fieldErrors) {
		try {
			return HibpAction.parse(raw);
		}
		catch (IllegalArgumentException ex) {
			fieldErrors.put("hibpAction", this.localizer.text("admin.attackProtection.error.invalidOption"));
			return null;
		}
	}

	private Integer parseIntInRange(
			String raw,
			int min,
			int max,
			String fieldName,
			Map<String, String> fieldErrors
	) {
		if (raw == null || raw.isBlank()) {
			fieldErrors.put(fieldName, this.localizer.text("admin.attackProtection.error.range", min, max));
			return null;
		}
		try {
			int value = Integer.parseInt(raw.trim());
			if (value < min || value > max) {
				fieldErrors.put(fieldName, this.localizer.text("admin.attackProtection.error.range", min, max));
				return null;
			}
			return value;
		}
		catch (NumberFormatException ex) {
			fieldErrors.put(fieldName, this.localizer.text("admin.attackProtection.error.range", min, max));
			return null;
		}
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static int countAllowlistEntries(String normalized) {
		if (normalized == null || normalized.isBlank()) {
			return 0;
		}
		return normalized.split("[\\r\\n,]+").length;
	}

	private static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

}
