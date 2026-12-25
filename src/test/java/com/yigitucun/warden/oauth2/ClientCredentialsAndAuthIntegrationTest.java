package com.yigitucun.warden.oauth2;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService.CreatedClientSecret;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.oauth2.TestX509CertGenerator.GeneratedCert;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class ClientCredentialsAndAuthIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "correct-horse-battery-staple";
	private static final String CLIENT_ASSERTION_TYPE_JWT_BEARER =
			"urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};
	private static final Pattern INLINE_SCRIPT_PATTERN =
			Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN =
			Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private RoleRepository roleRepository;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private OAuth2ClientCredentialService clientCredentialService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(
						this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jwkKeyRepository.deleteAll();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.clientService.findAllByRealm(realm.id())
						.forEach(c -> this.clientService.delete(realm.id(), c.id()));
				this.userService.findAllByRealm(realm.id()).forEach(u -> {
					this.credentialService.deleteAllForUser(realm.id(), u.id());
					this.userService.delete(realm.id(), u.id());
				});
				this.realmService.delete(realm.id());
			}
		}
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(u -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), u.id());
			this.userService.delete(this.masterRealm.id(), u.id());
		});
		this.roleRepository.deleteAll();
	}

	@Test
	void zeroDowntimeSecretRotationSupportsOverlappingSecretsRevocationAndExpiry() throws Exception {
		OAuth2ClientWithSecret created = this.clientService.create(
				this.acmeRealm.id(),
				"m2m-rot",
				new OAuth2ClientSettings(
						"Rotation M2M",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC, OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_POST),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.M2M,
						true,
						"Zero-downtime secret rotation test",
						List.of(),
						null,
						null,
						null,
						null,
						null
				)
		);
		UUID clientUuid = created.client().id();
		String secret1 = created.rawClientSecret();
		OAuth2ClientCredential secret1Row = this.clientCredentialService
				.findActiveSecrets(this.acmeRealm.id(), clientUuid).getFirst();

		// Rotate with keepExisting=true -> both secret1 and secret2 work
		CreatedClientSecret secret2Created = this.clientCredentialService.createSecret(
				this.acmeRealm.id(), clientUuid, "Rotation Q2", "30d", true, "admin");
		String secret2 = secret2Created.rawSecret();

		// Confirm plaintext secrets are never stored in DB
		Long plaintextHits = this.jdbcClient.sql("""
				SELECT COUNT(*) FROM oauth2_client_credentials
				WHERE secret_hash LIKE :s1 OR secret_hash LIKE :s2
				""")
				.param("s1", "%" + secret1 + "%")
				.param("s2", "%" + secret2 + "%")
				.query(Long.class)
				.single();
		assertThat(plaintextHits).isZero();

		// Basic auth with secret1 succeeds
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("m2m-rot", secret1))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("access_token")));

		// POST auth with secret2 succeeds
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "m2m-rot")
						.param("client_secret", secret2)
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("access_token")));

		// Revoke secret1 -> secret1 returns 401 invalid_client and verifySecret returns false, secret2 still works
		this.clientCredentialService.revokeCredential(this.acmeRealm.id(), clientUuid, secret1Row.id());
		assertThat(this.clientService.verifySecret(this.acmeRealm.id(), clientUuid, secret1)).isFalse();
		assertThat(this.clientService.verifySecret(this.acmeRealm.id(), clientUuid, secret2)).isTrue();

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("m2m-rot", secret1))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("m2m-rot", secret2))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read"))
				.andExpect(status().isOk());

		// Expire secret2 directly in DB -> returns 401 invalid_client and verifySecret cannot fall back to legacy hash
		this.jdbcClient.sql("UPDATE oauth2_client_credentials SET expires_at = now() - interval '1 minute' WHERE id = :id")
				.param("id", secret2Created.credential().id())
				.update();
		assertThat(this.clientService.verifySecret(this.acmeRealm.id(), clientUuid, secret2)).isFalse();

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("m2m-rot", secret2))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		// Re-issue active secret and switch client to public ('none') -> active credentials are revoked and verifySecret returns false
		CreatedClientSecret secret3Created = this.clientCredentialService.createSecret(
				this.acmeRealm.id(), clientUuid, "Before Public", "30d", false, "admin");
		assertThat(this.clientService.verifySecret(this.acmeRealm.id(), clientUuid, secret3Created.rawSecret())).isTrue();
		this.clientService.update(
				this.acmeRealm.id(),
				clientUuid,
				new OAuth2ClientSettings(
						"Rotation M2M Public",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://app.acme.test/callback"),
						List.of(),
						List.of("openid"),
						true,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.SPA,
						true,
						"Switched to public",
						List.of(),
						null,
						null,
						null,
						null,
						null
				)
		);
		assertThat(this.clientService.verifySecret(this.acmeRealm.id(), clientUuid, secret3Created.rawSecret())).isFalse();
		assertThat(this.clientCredentialService.findActiveSecrets(this.acmeRealm.id(), clientUuid)).isEmpty();
	}

	@Test
	void privateKeyJwtSupportsRsaAndEcRejectsPrivateJwkReplayWrongAlgAndSsrf() throws Exception {
		// Generate RSA 2048 key pair
		KeyPairGenerator rsaKpg = KeyPairGenerator.getInstance("RSA");
		rsaKpg.initialize(2048);
		KeyPair rsaPair = rsaKpg.generateKeyPair();
		RSAKey rsaJwk = new RSAKey.Builder((RSAPublicKey) rsaPair.getPublic())
				.privateKey((RSAPrivateKey) rsaPair.getPrivate())
				.keyID("rsa-key-1")
				.build();

		OAuth2Client rsaClient = this.clientService.create(
				this.acmeRealm.id(),
				"jwt-rsa",
				new OAuth2ClientSettings(
						"RSA JWT Client",
						List.of(OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.M2M,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						"RS256",
						null
				)
		).client();

		// Private JWK must be rejected
		assertThatThrownBy(() -> this.clientCredentialService.addPublicJwk(
				this.acmeRealm.id(), rsaClient.id(), "Bad key", rsaJwk.toJSONString(), "never", "admin"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("Private JWK");

		// Upload public RSA JWK
		this.clientCredentialService.addPublicJwk(
				this.acmeRealm.id(), rsaClient.id(), "RSA Key 1", rsaJwk.toPublicJWK().toJSONString(), "never", "admin");

		String audience = "http://localhost/realms/acme";
		String jti = UUID.randomUUID().toString();
		String validAssertion = signRsaAssertion(rsaJwk, "jwt-rsa", audience, jti, Instant.now().plusSeconds(120), JWSAlgorithm.RS256);

		// First use succeeds
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "jwt-rsa")
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", validAssertion)
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("access_token")));

		// Replayed jti fails with 401 invalid_client
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "jwt-rsa")
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", validAssertion)
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		// Wrong algorithm (RS384 when RS256 configured) fails
		String wrongAlgAssertion = signRsaAssertion(rsaJwk, "jwt-rsa", audience, UUID.randomUUID().toString(), Instant.now().plusSeconds(120), JWSAlgorithm.RS384);
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "jwt-rsa")
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", wrongAlgAssertion)
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized());

		// HS256 confusion attack fails
		SignedJWT hsJwt = new SignedJWT(
				new JWSHeader(JWSAlgorithm.HS256),
				new JWTClaimsSet.Builder()
						.issuer("jwt-rsa")
						.subject("jwt-rsa")
						.audience(audience)
						.jwtID(UUID.randomUUID().toString())
						.expirationTime(Date.from(Instant.now().plusSeconds(120)))
						.build()
		);
		hsJwt.sign(new MACSigner("01234567890123456789012345678901"));
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "jwt-rsa")
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", hsJwt.serialize())
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized());

		// Expired assertion fails
		String expiredAssertion = signRsaAssertion(rsaJwk, "jwt-rsa", audience, UUID.randomUUID().toString(), Instant.now().minusSeconds(120), JWSAlgorithm.RS256);
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "jwt-rsa")
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", expiredAssertion)
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized());

		// EC ES256 client succeeds
		KeyPairGenerator ecKpg = KeyPairGenerator.getInstance("EC");
		ecKpg.initialize(new ECGenParameterSpec("secp256r1"));
		KeyPair ecPair = ecKpg.generateKeyPair();
		ECKey ecJwk = new ECKey.Builder(Curve.P_256, (ECPublicKey) ecPair.getPublic())
				.privateKey((ECPrivateKey) ecPair.getPrivate())
				.keyID("ec-key-1")
				.build();

		OAuth2Client ecClient = this.clientService.create(
				this.acmeRealm.id(),
				"jwt-ec",
				new OAuth2ClientSettings(
						"EC JWT Client",
						List.of(OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.M2M,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						"ES256",
						null
				)
		).client();
		this.clientCredentialService.addPublicJwk(
				this.acmeRealm.id(), ecClient.id(), "EC Key 1", ecJwk.toPublicJWK().toJSONString(), "never", "admin");

		SignedJWT ecJwt = new SignedJWT(
				new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("ec-key-1").build(),
				new JWTClaimsSet.Builder()
						.issuer("jwt-ec")
						.subject("jwt-ec")
						.audience(audience)
						.jwtID(UUID.randomUUID().toString())
						.issueTime(new Date())
						.expirationTime(Date.from(Instant.now().plusSeconds(120)))
						.build()
		);
		ecJwt.sign(new ECDSASigner(ecJwk));

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "jwt-ec")
						.param("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER)
						.param("client_assertion", ecJwt.serialize())
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("access_token")));

		// SSRF jwk_set_url rejected via admin endpoint with 422
		Cookie adminSession = loginAsAdmin();
		for (String badUrl : List.of(
				"http://keys.example.com/jwks.json",
				"https://127.0.0.1/jwks.json",
				"https://169.254.169.254/latest/meta-data"
		)) {
			this.mockMvc.perform(post("/admin/realms/acme/clients/" + rsaClient.id() + "/credentials/auth-method")
							.cookie(adminSession)
							.with(csrf())
							.param("authenticationMethod", "private_key_jwt")
							.param("jwkSetUrl", badUrl)
							.param("tokenEndpointAuthSigningAlg", "RS256"))
					.andExpect(status().isUnprocessableContent());
		}
	}

	@Test
	void mtlsSupportsCaSignedSubjectDnAndSelfSignedPinnedCertWithCnfClaim() throws Exception {
		Instant now = Instant.now();
		GeneratedCert ca = TestX509CertGenerator.generateEcSelfSigned(
				"CN=Acme Test CA,O=Acme Corp,C=US", now.minusSeconds(3600), now.plusSeconds(86400));
		GeneratedCert leaf = TestX509CertGenerator.generateEcIssuedBy(
				"CN=billing-svc,O=Acme Corp,C=US", ca, now.minusSeconds(3600), now.plusSeconds(86400));
		GeneratedCert wrongLeaf = TestX509CertGenerator.generateEcIssuedBy(
				"CN=attacker-svc,O=Evil Corp,C=US", ca, now.minusSeconds(3600), now.plusSeconds(86400));

		this.clientService.create(
				this.acmeRealm.id(),
				"mtls-ca",
				new OAuth2ClientSettings(
						"mTLS CA Client",
						List.of(OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.M2M,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						"CN=billing-svc,O=Acme Corp,C=US"
				)
		);

		// Matching Subject DN succeeds and emits cnf.x5t#S256
		MvcResult caOk = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[] { leaf.certificate(), ca.certificate() })
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "mtls-ca")
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> caTokenBody = JSON_MAPPER.readValue(caOk.getResponse().getContentAsString(), MAP_TYPE);
		Map<String, Object> caClaims = decodeJwtPayload(String.valueOf(caTokenBody.get("access_token")));
		assertThat(caClaims).containsKey("cnf");
		@SuppressWarnings("unchecked")
		Map<String, Object> caCnf = (Map<String, Object>) caClaims.get("cnf");
		assertThat(caCnf.get("x5t#S256")).isEqualTo(OAuth2ClientCredentialService.computeSha256Thumbprint(leaf.certificate()));

		// Mismatched Subject DN fails with 401
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[] { wrongLeaf.certificate(), ca.certificate() })
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "mtls-ca")
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		// Self-signed pinned certificate
		GeneratedCert selfSigned = TestX509CertGenerator.generateEcSelfSigned(
				"CN=partner-self-signed,O=Partner,C=US", now.minusSeconds(3600), now.plusSeconds(86400));
		GeneratedCert unpinned = TestX509CertGenerator.generateEcSelfSigned(
				"CN=partner-self-signed,O=Partner,C=US", now.minusSeconds(3600), now.plusSeconds(86400));

		OAuth2Client ssClient = this.clientService.create(
				this.acmeRealm.id(),
				"mtls-self",
				new OAuth2ClientSettings(
						"mTLS Self-Signed Client",
						List.of(OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.M2M,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						null
				)
		).client();
		this.clientCredentialService.addX509Certificate(
				this.acmeRealm.id(), ssClient.id(), "Partner Cert 1", selfSigned.pem(), "admin");

		// Matching pinned cert succeeds
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[] { selfSigned.certificate() })
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "mtls-self")
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("access_token")));

		// Unpinned cert fails even with identical Subject DN
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[] { unpinned.certificate() })
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "mtls-self")
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));
	}

	@Test
	void mtlsRejectsExpiredAndNotYetValidLeafOrChainCertificatesAndMatchesCanonicalDn() throws Exception {
		Instant now = Instant.now();
		GeneratedCert validCa = TestX509CertGenerator.generateEcSelfSigned(
				"CN=Acme Valid CA,O=Acme Corp,C=US", now.minusSeconds(3600), now.plusSeconds(86400));
		GeneratedCert expiredCa = TestX509CertGenerator.generateEcSelfSigned(
				"CN=Acme Expired CA,O=Acme Corp,C=US", now.minusSeconds(7200), now.minusSeconds(60));
		GeneratedCert validLeaf = TestX509CertGenerator.generateEcIssuedBy(
				"CN=billing-svc,O=Acme Corp,C=US", validCa, now.minusSeconds(3600), now.plusSeconds(86400));
		GeneratedCert expiredLeaf = TestX509CertGenerator.generateEcIssuedBy(
				"CN=billing-svc,O=Acme Corp,C=US", validCa, now.minusSeconds(7200), now.minusSeconds(60));
		GeneratedCert futureLeaf = TestX509CertGenerator.generateEcIssuedBy(
				"CN=billing-svc,O=Acme Corp,C=US", validCa, now.plusSeconds(3600), now.plusSeconds(86400));

		// Configure Subject DN with extra whitespace to verify canonical X500Principal matching
		this.clientService.create(
				this.acmeRealm.id(),
				"mtls-validity",
				new OAuth2ClientSettings(
						"mTLS Validity Client",
						List.of(OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.M2M,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						"CN=billing-svc, O=Acme Corp, C=US"
				)
		);

		// Canonical Subject DN matches and valid chain succeeds
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[] { validLeaf.certificate(), validCa.certificate() })
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "mtls-validity")
						.param("scope", "api.read"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("access_token")));

		// Expired leaf cert rejected
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[] { expiredLeaf.certificate(), validCa.certificate() })
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "mtls-validity")
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		// Not-yet-valid leaf cert rejected
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[] { futureLeaf.certificate(), validCa.certificate() })
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "mtls-validity")
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		// Valid leaf paired with expired CA in chain[1] rejected
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[] { validLeaf.certificate(), expiredCa.certificate() })
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "mtls-validity")
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));

		// Expired pinned self-signed cert rejected
		GeneratedCert shortLivedSelfSigned = TestX509CertGenerator.generateEcSelfSigned(
				"CN=short-lived,O=Partner,C=US", now.minusSeconds(3600), now.plusSeconds(86400));
		OAuth2Client ssClient = this.clientService.create(
				this.acmeRealm.id(),
				"mtls-self-expired",
				new OAuth2ClientSettings(
						"mTLS Self-Signed Expired Client",
						List.of(OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.M2M,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						null
				)
		).client();
		OAuth2ClientCredential pinned = this.clientCredentialService.addX509Certificate(
				this.acmeRealm.id(), ssClient.id(), "Short Lived", shortLivedSelfSigned.pem(), "admin");
		this.jdbcClient.sql("UPDATE oauth2_client_credentials SET expires_at = now() - interval '1 minute' WHERE id = :id")
				.param("id", pinned.id())
				.update();

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[] { shortLivedSelfSigned.certificate() })
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("client_id", "mtls-self-expired")
						.param("scope", "api.read"))
				.andExpect(status().isUnauthorized())
				.andExpect(content().string(containsString("invalid_client")));
	}

	@Test
	void enforcesMaxFourActiveKeyOrCertCredentialsAndTabbedAdminUiInvariants() throws Exception {
		OAuth2Client client = this.clientService.create(
				this.acmeRealm.id(),
				"cred-cap-client",
				new OAuth2ClientSettings(
						"Cap Test Client",
						List.of(OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("api.read"),
						false,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.M2M,
						true,
						"Client for credential cap test",
						List.of(),
						null,
						null,
						null,
						"ES256",
						null
				)
		).client();

		Cookie adminSession = loginAsAdmin();
		for (int i = 1; i <= 4; i++) {
			String pubJwk = generateEcPublicJwk("cap-key-" + i);
			this.mockMvc.perform(post("/admin/realms/acme/clients/" + client.id() + "/credentials/keys")
							.cookie(adminSession)
							.with(csrf())
							.param("credentialType", "PUBLIC_KEY_JWK")
							.param("label", "Key " + i)
							.param("publicJwkJson", pubJwk)
							.param("ttlPreset", "never"))
					.andExpect(status().is3xxRedirection());
		}

		// 5th active credential returns 422 and re-opens modal
		String fifthJwk = generateEcPublicJwk("cap-key-5");
		this.mockMvc.perform(post("/admin/realms/acme/clients/" + client.id() + "/credentials/keys")
						.cookie(adminSession)
						.with(csrf())
						.param("credentialType", "PUBLIC_KEY_JWK")
						.param("label", "Key 5")
						.param("publicJwkJson", fifthJwk)
						.param("ttlPreset", "never"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Maximum of 4 active")))
				.andExpect(content().string(containsString("data-auto-open-dialog=\"true\"")));

		// Check all 5 tabs: zero dead tabs, hx-boost preserved, strict CSP (no inline script/on*=)
		for (String tab : List.of("settings", "urls", "credentials", "api-access", "connections")) {
			MvcResult result = this.mockMvc.perform(get("/admin/realms/acme/clients/" + client.id())
							.cookie(adminSession)
							.param("tab", tab))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("data-variant=\"line\"")))
					.andExpect(content().string(containsString("hx-boost=\"true\"")))
					.andExpect(content().string(containsString("?tab=api-access")))
					.andExpect(content().string(containsString("?tab=connections")))
					.andReturn();
			String html = result.getResponse().getContentAsString();
			assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).isFalse();
			assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).isFalse();
		}
	}

	private Cookie loginAsAdmin() throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie session = result.getResponse().getCookie("SESSION");
		assertThat(session).isNotNull();
		return session;
	}

	private static String signRsaAssertion(
			RSAKey rsaKey,
			String clientId,
			String audience,
			String jti,
			Instant expiresAt,
			JWSAlgorithm alg
	) throws Exception {
		SignedJWT jwt = new SignedJWT(
				new JWSHeader.Builder(alg).keyID(rsaKey.getKeyID()).build(),
				new JWTClaimsSet.Builder()
						.issuer(clientId)
						.subject(clientId)
						.audience(audience)
						.jwtID(jti)
						.issueTime(new Date())
						.expirationTime(Date.from(expiresAt))
						.build()
		);
		jwt.sign(new RSASSASigner(rsaKey));
		return jwt.serialize();
	}

	private static String generateEcPublicJwk(String kid) throws Exception {
		KeyPairGenerator ecKpg = KeyPairGenerator.getInstance("EC");
		ecKpg.initialize(new ECGenParameterSpec("secp256r1"));
		KeyPair kp = ecKpg.generateKeyPair();
		return new ECKey.Builder(Curve.P_256, (ECPublicKey) kp.getPublic())
				.keyID(kid)
				.build()
				.toPublicJWK()
				.toJSONString();
	}

	private static Map<String, Object> decodeJwtPayload(String jwt) {
		String[] parts = jwt.split("\\.");
		assertThat(parts).hasSize(3);
		byte[] decoded = Base64.getUrlDecoder().decode(parts[1]);
		return JSON_MAPPER.readValue(decoded, MAP_TYPE);
	}

}
