package com.yigitucun.warden.oauth2.infrastructure;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import javax.security.auth.x500.X500Principal;

import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.realm.application.RealmContext;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

/**
 * Authenticates OAuth2 clients using mTLS client certificates from the standard
 * {@code jakarta.servlet.request.X509Certificate} request attribute.
 *
 * <ul>
 *     <li>{@code tls_client_auth}: validates certificate validity window and canonical
 *         {@link X500Principal} Subject DN match (works with both single leaf cert and full chain).</li>
 *     <li>{@code self_signed_tls_client_auth}: validates certificate validity window and
 *         constant-time SHA-256 thumbprint + public key match against pinned active certificates
 *         stored in {@code oauth2_client_credentials}.</li>
 * </ul>
 */
public final class WardenX509ClientCertificateAuthenticationProvider implements AuthenticationProvider {

	private static final String ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc6749#section-3.2.1";
	private static final OAuth2TokenType AUTHORIZATION_CODE_TOKEN_TYPE = new OAuth2TokenType(OAuth2ParameterNames.CODE);

	private final RegisteredClientRepository registeredClientRepository;
	private final OAuth2AuthorizationService authorizationService;
	private final OAuth2ClientCredentialService credentialService;
	private final Clock clock;

	public WardenX509ClientCertificateAuthenticationProvider(
			RegisteredClientRepository registeredClientRepository,
			OAuth2AuthorizationService authorizationService,
			OAuth2ClientCredentialService credentialService,
			Clock clock
	) {
		Assert.notNull(registeredClientRepository, "registeredClientRepository cannot be null");
		Assert.notNull(authorizationService, "authorizationService cannot be null");
		Assert.notNull(credentialService, "credentialService cannot be null");
		this.registeredClientRepository = registeredClientRepository;
		this.authorizationService = authorizationService;
		this.credentialService = credentialService;
		this.clock = clock != null ? clock : Clock.systemUTC();
	}

	@Override
	public @Nullable Authentication authenticate(Authentication authentication) throws AuthenticationException {
		OAuth2ClientAuthenticationToken clientAuthentication = (OAuth2ClientAuthenticationToken) authentication;
		ClientAuthenticationMethod presentedMethod = clientAuthentication.getClientAuthenticationMethod();
		if (!ClientAuthenticationMethod.TLS_CLIENT_AUTH.equals(presentedMethod)
				&& !ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH.equals(presentedMethod)) {
			return null;
		}

		String clientId = clientAuthentication.getPrincipal().toString();
		RegisteredClient registeredClient = this.registeredClientRepository.findByClientId(clientId);
		if (registeredClient == null) {
			throw invalidClient(OAuth2ParameterNames.CLIENT_ID);
		}

		if (!(clientAuthentication.getCredentials() instanceof X509Certificate[] chain) || chain.length == 0) {
			throw invalidClient("credentials");
		}
		Date nowDate = Date.from(Instant.now(this.clock));
		for (X509Certificate cert : chain) {
			if (cert == null) {
				throw invalidClient("credentials");
			}
			try {
				cert.checkValidity(nowDate);
			}
			catch (CertificateExpiredException | CertificateNotYetValidException ex) {
				throw invalidClient("x509_certificate_validity", ex);
			}
		}
		X509Certificate leafCert = chain[0];

		boolean supportsTls = registeredClient.getClientAuthenticationMethods()
				.contains(ClientAuthenticationMethod.TLS_CLIENT_AUTH);
		boolean supportsSelfSigned = registeredClient.getClientAuthenticationMethods()
				.contains(ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH);

		ClientAuthenticationMethod effectiveMethod;
		if (supportsTls && (chain.length > 1 || !supportsSelfSigned)) {
			verifySubjectDn(leafCert, registeredClient);
			effectiveMethod = ClientAuthenticationMethod.TLS_CLIENT_AUTH;
		}
		else if (supportsSelfSigned) {
			verifyPinnedCertificate(leafCert, registeredClient, nowDate);
			effectiveMethod = ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH;
		}
		else {
			throw invalidClient("authentication_method");
		}

		verifyCodeVerifierIfPresent(clientAuthentication, registeredClient);
		return new OAuth2ClientAuthenticationToken(registeredClient, effectiveMethod, chain);
	}

	@Override
	public boolean supports(Class<?> authentication) {
		return OAuth2ClientAuthenticationToken.class.isAssignableFrom(authentication);
	}

	private static void verifySubjectDn(X509Certificate leafCert, RegisteredClient registeredClient) {
		String expectedSubjectDn = registeredClient.getClientSettings().getX509CertificateSubjectDN();
		if (!StringUtils.hasText(expectedSubjectDn)) {
			throw invalidClient("x509_certificate_subject_dn");
		}
		try {
			X500Principal expected = new X500Principal(expectedSubjectDn);
			if (!expected.equals(leafCert.getSubjectX500Principal())) {
				throw invalidClient("x509_certificate_subject_dn");
			}
		}
		catch (IllegalArgumentException ex) {
			throw invalidClient("x509_certificate_subject_dn", ex);
		}
	}

	private void verifyPinnedCertificate(
			X509Certificate leafCert,
			RegisteredClient registeredClient,
			Date nowDate
	) {
		UUID realmId = RealmContext.current().id();
		UUID clientUuid;
		try {
			clientUuid = UUID.fromString(registeredClient.getId());
		}
		catch (IllegalArgumentException ex) {
			throw invalidClient("client_id", ex);
		}
		List<OAuth2ClientCredential> pinnedCerts =
				this.credentialService.findActiveX509Certificates(realmId, clientUuid);
		if (pinnedCerts.isEmpty()) {
			throw invalidClient("x509_certificate");
		}
		String actualThumbprint = OAuth2ClientCredentialService.computeSha256Thumbprint(leafCert);
		byte[] actualThumbprintBytes = actualThumbprint.getBytes(StandardCharsets.UTF_8);
		byte[] actualPublicKey = leafCert.getPublicKey() != null ? leafCert.getPublicKey().getEncoded() : null;
		if (actualPublicKey == null) {
			throw invalidClient("x509_certificate");
		}

		for (OAuth2ClientCredential pinned : pinnedCerts) {
			byte[] expectedThumbprintBytes = pinned.certThumbprintSha256().getBytes(StandardCharsets.UTF_8);
			if (!MessageDigest.isEqual(actualThumbprintBytes, expectedThumbprintBytes)) {
				continue;
			}
			try {
				X509Certificate pinnedCert = OAuth2ClientCredentialService.parseCertificate(pinned.certPem());
				pinnedCert.checkValidity(nowDate);
				byte[] pinnedPublicKey = pinnedCert.getPublicKey() != null ? pinnedCert.getPublicKey().getEncoded() : null;
				if (pinnedPublicKey != null && MessageDigest.isEqual(actualPublicKey, pinnedPublicKey)) {
					return;
				}
			}
			catch (CertificateExpiredException | CertificateNotYetValidException | IllegalArgumentException ignored) {
				// Ignore expired or corrupted pinned cert row
			}
		}
		throw invalidClient("x509_certificate");
	}

	private void verifyCodeVerifierIfPresent(
			OAuth2ClientAuthenticationToken clientAuthentication,
			RegisteredClient registeredClient
	) {
		Map<String, Object> parameters = clientAuthentication.getAdditionalParameters();
		Object codeObj = parameters.get(OAuth2ParameterNames.CODE);
		if (!(codeObj instanceof String code) || !StringUtils.hasText(code)) {
			return;
		}
		OAuth2Authorization authorization = this.authorizationService.findByToken(code, AUTHORIZATION_CODE_TOKEN_TYPE);
		if (authorization == null) {
			return;
		}
		OAuth2AuthorizationRequest authRequest = authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
		if (authRequest == null) {
			return;
		}
		String codeChallenge = (String) authRequest.getAdditionalParameters().get(PkceParameterNames.CODE_CHALLENGE);
		if (!StringUtils.hasText(codeChallenge)) {
			if (registeredClient.getClientSettings().isRequireProofKey()) {
				throw invalidGrant(PkceParameterNames.CODE_VERIFIER);
			}
			return;
		}
		String codeVerifier = (String) parameters.get(PkceParameterNames.CODE_VERIFIER);
		if (!StringUtils.hasText(codeVerifier)) {
			throw invalidGrant(PkceParameterNames.CODE_VERIFIER);
		}
		String challengeMethod = (String) authRequest.getAdditionalParameters()
				.get(PkceParameterNames.CODE_CHALLENGE_METHOD);
		if ("S256".equals(challengeMethod)) {
			String computed = computeS256(codeVerifier);
			if (!MessageDigest.isEqual(
					computed.getBytes(StandardCharsets.UTF_8),
					codeChallenge.getBytes(StandardCharsets.UTF_8))) {
				throw invalidGrant(PkceParameterNames.CODE_VERIFIER);
			}
		}
		else {
			throw invalidGrant(PkceParameterNames.CODE_CHALLENGE_METHOD);
		}
	}

	private static String computeS256(String codeVerifier) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			byte[] digest = md.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
			return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm is not available", ex);
		}
	}

	private static OAuth2AuthenticationException invalidClient(String parameterName) {
		return invalidClient(parameterName, null);
	}

	private static OAuth2AuthenticationException invalidClient(String parameterName, @Nullable Throwable cause) {
		OAuth2Error error = new OAuth2Error(
				OAuth2ErrorCodes.INVALID_CLIENT,
				"Client authentication failed: " + parameterName,
				ERROR_URI
		);
		return new OAuth2AuthenticationException(error, error.toString(), cause);
	}

	private static OAuth2AuthenticationException invalidGrant(String parameterName) {
		OAuth2Error error = new OAuth2Error(
				OAuth2ErrorCodes.INVALID_GRANT,
				"Invalid PKCE parameter: " + parameterName,
				"https://datatracker.ietf.org/doc/html/rfc7636#section-4.6"
		);
		return new OAuth2AuthenticationException(error);
	}

}
