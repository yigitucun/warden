package com.yigitucun.warden.attackprotection.web;

import com.yigitucun.warden.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.application.AltchaService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Issues signed self-hosted ALTCHA Proof-of-Work challenges for a realm and auth flow.
 */
@RestController
public class BotChallengeController {

	private final RealmService realmService;
	private final AttackProtectionSettingsService settingsService;
	private final AttackProtectionPolicyService policyService;
	private final AltchaService altchaService;

	public BotChallengeController(
			RealmService realmService,
			AttackProtectionSettingsService settingsService,
			AttackProtectionPolicyService policyService,
			AltchaService altchaService
	) {
		this.realmService = realmService;
		this.settingsService = settingsService;
		this.policyService = policyService;
		this.altchaService = altchaService;
	}

	@GetMapping(value = "/realms/{realm}/bot-challenge", produces = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<String> challenge(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "flow", defaultValue = "login") String flowRaw,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.findByName(realmName).orElse(null);
		if (realm == null || !realm.enabled()) {
			return ResponseEntity.notFound().build();
		}
		TurnstileFlow flow = parseFlow(flowRaw);
		if (flow == null) {
			return ResponseEntity.badRequest().build();
		}
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realm.id());
		if (!settings.turnstileEnabled() || settings.botProvider() != BotDetectionProvider.ALTCHA) {
			return ResponseEntity.notFound().build();
		}
		if (!this.policyService.isTurnstileRequired(realm.id(), flow, ClientIpResolver.resolve(request), null)) {
			return ResponseEntity.notFound().build();
		}
		AltchaService.AltchaChallenge challenge = this.altchaService.generateChallenge(realm.id(), flow, settings);
		return ResponseEntity.ok()
				.cacheControl(CacheControl.noStore())
				.contentType(MediaType.APPLICATION_JSON)
				.body(this.altchaService.serializeChallengeJson(challenge));
	}

	private static TurnstileFlow parseFlow(String raw) {
		if (raw == null) {
			return TurnstileFlow.LOGIN;
		}
		return switch (raw.trim().toLowerCase(java.util.Locale.ROOT)) {
			case "login" -> TurnstileFlow.LOGIN;
			case "signup" -> TurnstileFlow.SIGNUP;
			case "password_reset", "password-reset" -> TurnstileFlow.PASSWORD_RESET;
			default -> null;
		};
	}

}
