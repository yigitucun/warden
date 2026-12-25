package com.yigitucun.warden.security.application;

import java.util.Optional;

import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.attackprotection.web.ClientIpResolver;
import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Component
public class LoginBruteForceListener {

	private final UserService userService;
	private final TotpMfaService totpMfaService;
	private final AttackProtectionPolicyService attackProtectionPolicyService;
	private final OAuth2ClientService oauth2ClientService;

	@Autowired
	public LoginBruteForceListener(
			UserService userService,
			TotpMfaService totpMfaService,
			AttackProtectionPolicyService attackProtectionPolicyService,
			OAuth2ClientService oauth2ClientService
	) {
		this.userService = userService;
		this.totpMfaService = totpMfaService;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.oauth2ClientService = oauth2ClientService;
	}

	@EventListener
	public void onBadCredentials(AuthenticationFailureBadCredentialsEvent event) {
		Authentication authentication = event.getAuthentication();
		if (!(authentication instanceof UsernamePasswordAuthenticationToken)) {
			return;
		}
		Optional<Realm> realmOptional = RealmContext.currentOptional();
		if (realmOptional.isEmpty()) {
			return;
		}
		Realm realm = realmOptional.get();
		HttpServletRequest request = currentRequest();
		String clientIp = ClientIpResolver.resolve(request);
		String userAgent = request != null ? request.getHeader("User-Agent") : null;
		this.attackProtectionPolicyService.recordLoginFailure(
				realm.id(),
				authentication.getName(),
				clientIp,
				userAgent,
				true,
				ClientKeyResolver.resolveFromRequest(request, realm.id(), this.oauth2ClientService)
		);
	}

	@EventListener
	public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
		Authentication authentication = event.getAuthentication();
		if (authentication == null || !(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return;
		}
		boolean mfaEnabled = userDetails.getMfaEnabled() != null
				? userDetails.getMfaEnabled()
				: this.totpMfaService.isMfaEnabled(userDetails.getRealmId(), userDetails.getUserId());
		if (mfaEnabled) {
			return;
		}
		if (userDetails.getMfaEnabled() != null && !userDetails.hasFailedLoginState()) {
			return;
		}
		this.userService.resetFailedLoginAttempts(userDetails.getRealmId(), userDetails.getUserId());
	}

	private static HttpServletRequest currentRequest() {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
			return attributes.getRequest();
		}
		return null;
	}

}
