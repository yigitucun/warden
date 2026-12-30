package com.yigitucun.warden.security.application;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class WardenUserDetailsService implements UserDetailsService {

	private final UserService userService;
	private final CredentialService credentialService;
	private final GroupService groupService;
	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final @Nullable PasskeyService passkeyService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final Clock clock;

	@Autowired
	public WardenUserDetailsService(
			UserService userService,
			CredentialService credentialService,
			GroupService groupService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			@Nullable PasskeyService passkeyService,
			AttackProtectionPolicyService attackProtectionPolicyService
	) {
		this(
				userService,
				credentialService,
				groupService,
				totpMfaService,
				emailMfaService,
				passkeyService,
				attackProtectionPolicyService,
				Clock.systemUTC()
		);
	}

	WardenUserDetailsService(
			UserService userService,
			CredentialService credentialService,
			GroupService groupService,
			Clock clock
	) {
		this(userService, credentialService, groupService, null, null, null, null, clock);
	}

	WardenUserDetailsService(
			UserService userService,
			CredentialService credentialService,
			GroupService groupService,
			TotpMfaService totpMfaService,
			Clock clock
	) {
		this(userService, credentialService, groupService, totpMfaService, null, null, null, clock);
	}

	WardenUserDetailsService(
			UserService userService,
			CredentialService credentialService,
			GroupService groupService,
			TotpMfaService totpMfaService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			Clock clock
	) {
		this(userService, credentialService, groupService, totpMfaService, null, null, attackProtectionPolicyService, clock);
	}

	WardenUserDetailsService(
			UserService userService,
			CredentialService credentialService,
			GroupService groupService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			Clock clock
	) {
		this(userService, credentialService, groupService, totpMfaService, emailMfaService, null, attackProtectionPolicyService, clock);
	}

	WardenUserDetailsService(
			UserService userService,
			CredentialService credentialService,
			GroupService groupService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			@Nullable PasskeyService passkeyService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			Clock clock
	) {
		this.userService = userService;
		this.credentialService = credentialService;
		this.groupService = groupService;
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.passkeyService = passkeyService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.clock = clock;
	}

	@Override
	public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
		Realm realm = RealmContext.current();

		Optional<User> userOpt = userService.findByUsername(realm.id(), username);
		if (userOpt.isEmpty() && username != null && username.indexOf('@') >= 0) {
			userOpt = userService.findByEmail(realm.id(), username);
		}
		User user = userOpt
				.orElseThrow(() -> new UsernameNotFoundException("User not found"));

		String passwordHash = credentialService.findPasswordHash(realm.id(), user.id())
				.orElseThrow(() -> new UsernameNotFoundException("Password credential not found"));

		List<String> roles = groupService.findEffectiveRoleNamesByUser(realm.id(), user.id());
		boolean enabled = user.enabled();
		boolean accountNonLocked = this.attackProtectionPolicyService != null
				? !this.attackProtectionPolicyService.isAccountLocked(realm.id(), user)
				: (!realm.bruteForceEnabled() || !user.isLocked(Instant.now(clock)));
		boolean emailVerificationPending = realm.emailVerificationRequired() && !user.emailVerified();
		boolean totpEnabled = this.totpMfaService != null
				&& realm.totpMfaEnabled()
				&& this.totpMfaService.isMfaEnabled(realm.id(), user.id());
		boolean emailMfaUsable = this.emailMfaService != null
				&& this.emailMfaService.isEmailMfaUsable(realm, user);
		boolean webauthnMfaUsable = this.passkeyService != null
				&& realm.isWebAuthnMfaUsable()
				&& this.passkeyService.hasPasskeys(realm.id(), user.id());
		Boolean mfaEnabled = (this.totpMfaService != null || this.emailMfaService != null || this.passkeyService != null)
				? (totpEnabled || emailMfaUsable || webauthnMfaUsable)
				: null;

		return new WardenUserDetails(
				realm.id(),
				user.id(),
				user.username(),
				passwordHash,
				enabled,
				accountNonLocked,
				emailVerificationPending,
				mfaEnabled,
				user.failedLoginAttempts(),
				user.lockedUntil(),
				roles
		);
	}

}
