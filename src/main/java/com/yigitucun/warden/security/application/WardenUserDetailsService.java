package com.yigitucun.warden.security.application;

import java.util.List;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class WardenUserDetailsService implements UserDetailsService {

	private final UserService userService;
	private final CredentialService credentialService;
	private final RoleService roleService;

	public WardenUserDetailsService(
			UserService userService,
			CredentialService credentialService,
			RoleService roleService
	) {
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
	}

	@Override
	public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
		Realm realm = RealmContext.current();

		User user = userService.findByUsername(realm.id(), username)
				.orElseThrow(() -> new UsernameNotFoundException("User not found"));

		String passwordHash = credentialService.findPasswordHash(realm.id(), user.id())
				.orElseThrow(() -> new UsernameNotFoundException("Password credential not found"));

		List<String> roles = roleService.findRoleNamesByUser(realm.id(), user.id());

		return new WardenUserDetails(
				realm.id(),
				user.id(),
				user.username(),
				passwordHash,
				user.enabled(),
				roles
		);
	}

}
