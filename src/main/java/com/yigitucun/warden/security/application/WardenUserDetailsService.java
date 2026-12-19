package com.yigitucun.warden.security.application;

import java.time.Clock;
import java.time.Instant;
import java.util.List;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class WardenUserDetailsService implements UserDetailsService {

	private final UserService userService;
	private final CredentialService credentialService;
	private final RoleService roleService;
	private final Clock clock;

	@Autowired
	public WardenUserDetailsService(
			UserService userService,
			CredentialService credentialService,
			RoleService roleService
	) {
		this(userService, credentialService, roleService, Clock.systemUTC());
	}

	WardenUserDetailsService(
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			Clock clock
	) {
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.clock = clock;
	}

	@Override
	public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
		Realm realm = RealmContext.current();

		User user = userService.findByUsername(realm.id(), username)
				.orElseThrow(() -> new UsernameNotFoundException("User not found"));

		String passwordHash = credentialService.findPasswordHash(realm.id(), user.id())
				.orElseThrow(() -> new UsernameNotFoundException("Password credential not found"));

		List<String> roles = roleService.findRoleNamesByUser(realm.id(), user.id());
		boolean enabled = user.enabled() && (!realm.emailVerificationRequired() || user.emailVerified());
		boolean accountNonLocked = !realm.bruteForceEnabled() || !user.isLocked(Instant.now(clock));

		return new WardenUserDetails(
				realm.id(),
				user.id(),
				user.username(),
				passwordHash,
				enabled,
				accountNonLocked,
				roles
		);
	}

}
