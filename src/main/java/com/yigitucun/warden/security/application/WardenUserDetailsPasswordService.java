package com.yigitucun.warden.security.application;

import java.util.List;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsPasswordService;
import org.springframework.stereotype.Service;

/**
 * Transparently persists upgraded native Argon2id password hashes computed by Spring Security's
 * {@code DaoAuthenticationProvider} outside any database transaction.
 */
@Service
public class WardenUserDetailsPasswordService implements UserDetailsPasswordService {

	private final CredentialService credentialService;

	public WardenUserDetailsPasswordService(CredentialService credentialService) {
		this.credentialService = credentialService;
	}

	@Override
	public UserDetails updatePassword(UserDetails user, String newPassword) {
		if (!(user instanceof WardenUserDetails wardenUser)) {
			return user;
		}
		String expectedCurrentHash = wardenUser.getPassword();
		if (expectedCurrentHash == null || newPassword == null || newPassword.isBlank()) {
			return wardenUser;
		}
		// Compare-and-swap inside a short write transaction; concurrent resets/upgrades never fail login.
		this.credentialService.upgradePasswordHashIfMatches(
				wardenUser.getRealmId(),
				wardenUser.getUserId(),
				expectedCurrentHash,
				newPassword
		);
		List<String> authorities = wardenUser.getAuthorities().stream()
				.map(GrantedAuthority::getAuthority)
				.toList();
		return new WardenUserDetails(
				wardenUser.getRealmId(),
				wardenUser.getUserId(),
				wardenUser.getUsername(),
				newPassword,
				wardenUser.isEnabled(),
				wardenUser.isAccountNonLocked(),
				wardenUser.isEmailVerificationPending(),
				wardenUser.getMfaEnabled(),
				wardenUser.getFailedLoginAttempts(),
				wardenUser.getLockedUntil(),
				authorities
		);
	}

}
