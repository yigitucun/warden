package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyType;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiJwtDecoder;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.application.Ed25519JcaSupport;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class SigningAlgorithmMigrationIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://app.alg.test/callback";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm realm;
	private OAuth2ClientWithSecret webClient;
	private OAuth2ClientWithSecret m2mClient;
	private AdminApiJwtDecoder adminApiJwtDecoder;

	@BeforeEach
	void setUp() {
		realm = realmService.create("alg", "Signing Algorithms Realm");
		User alice = userService.create(realm.id(), "alice", "alice@alg.test", "Alice", "Smith");
		credentialService.setPassword(realm.id(), alice.id(), USER_PASSWORD);

		webClient = clientService.create(
				realm.id(),
				"alg-web",
				new OAuth2ClientSettings(
						"Alg Web",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of(REDIRECT_URI),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						300,
						3600
				)
		);
		m2mClient = clientService.create(
				realm.id(),
				"alg-m2m",
				new OAuth2ClientSettings(
						"Alg M2M",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ),
						false,
						false,
						300,
						3600
				)
		);
		adminApiJwtDecoder = new AdminApiJwtDecoder(realmService, jwkKeyService, clientService);
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM oauth2_refresh_token_history").update();
		jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		jwkKeyRepository.deleteAll();
		for (Realm r : realmService.findAll()) {
			if (!r.isMaster()) {
				clientService.findAllByRealm(r.id()).forEach(c -> clientService.delete(r.id(), c.id()));
				userService.findAllByRealm(r.id()).forEach(u -> {
					credentialService.deleteAllForUser(r.id(), u.id());
					userService.delete(r.id(), u.id());
				});
				realmService.delete(r.id());
			}
		}
	}

	@Test
	void issuesAndVerifiesTokensAcrossRs256Es256AndEdDsaWithMixedJwks() throws Exception {
		// Discovery advertises RS256, ES256, and EdDSA
		mockMvc.perform(get("/realms/alg/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id_token_signing_alg_values_supported[0]").value("RS256"))
				.andExpect(jsonPath("$.id_token_signing_alg_values_supported[1]").value("ES256"))
				.andExpect(jsonPath("$.id_token_signing_alg_values_supported[2]").value("EdDSA"));

		// 1. Default RS256
		String rsM2m = issueClientCredentialsToken();
		Map<String, Object> rsTokens = issueAuthCodeTokens();
		assertThat(SignedJWT.parse(rsM2m).getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
		assertThat(SignedJWT.parse((String) rsTokens.get("id_token")).getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);

		// 2. Rotate to ES256
		JwkKey es256Key = jwkKeyService.rotateKey(realm.id(), JwkKey.ALGORITHM_ES256);
		String esM2m = issueClientCredentialsToken();
		Map<String, Object> esTokens = issueAuthCodeTokens();
		SignedJWT esIdJwt = SignedJWT.parse((String) esTokens.get("id_token"));
		assertThat(esIdJwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
		assertThat(esIdJwt.getHeader().getKeyID()).isEqualTo(es256Key.kid());

		// /userinfo accepts ES256 access token
		mockMvc.perform(get("/realms/alg/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + esTokens.get("access_token")))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.preferred_username").value("alice"));

		// 3. Rotate to EdDSA
		JwkKey edDsaKey = jwkKeyService.rotateKey(realm.id(), JwkKey.ALGORITHM_EDDSA);
		String edM2m = issueClientCredentialsToken();
		Map<String, Object> edTokens = issueAuthCodeTokens();
		SignedJWT edIdJwt = SignedJWT.parse((String) edTokens.get("id_token"));
		assertThat(edIdJwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.EdDSA);
		assertThat(edIdJwt.getHeader().getKeyID()).isEqualTo(edDsaKey.kid());

		// /userinfo accepts EdDSA access token
		mockMvc.perform(get("/realms/alg/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + edTokens.get("access_token")))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.preferred_username").value("alice"));

		// JWKS publishes all 3 public keys simultaneously with correct kty/crv/alg/use/kid
		MvcResult jwksResult = mockMvc.perform(get("/realms/alg/oauth2/jwks"))
				.andExpect(status().isOk())
				.andReturn();
		JWKSet jwkSet = JWKSet.parse(jwksResult.getResponse().getContentAsString());
		assertThat(jwkSet.getKeys()).hasSize(3);
		assertThat(jwkSet.getKeys()).allSatisfy(k -> assertThat(k.isPrivate()).isFalse());

		JWK rsPub = jwkSet.getKeyByKeyId(SignedJWT.parse(rsM2m).getHeader().getKeyID());
		assertThat(rsPub.getKeyType()).isEqualTo(KeyType.RSA);
		assertThat(SignedJWT.parse(rsM2m).verify(new RSASSAVerifier((RSAKey) rsPub))).isTrue();

		JWK esPub = jwkSet.getKeyByKeyId(es256Key.kid());
		assertThat(esPub.getKeyType()).isEqualTo(KeyType.EC);
		assertThat(((ECKey) esPub).getCurve()).isEqualTo(Curve.P_256);
		assertThat(esIdJwt.verify(new ECDSAVerifier((ECKey) esPub))).isTrue();

		JWK edPub = jwkSet.getKeyByKeyId(edDsaKey.kid());
		assertThat(edPub.getKeyType()).isEqualTo(KeyType.OKP);
		assertThat(((OctetKeyPair) edPub).getCurve()).isEqualTo(Curve.Ed25519);
		assertThat(Ed25519JcaSupport.verify(
				(OctetKeyPair) edPub, edIdJwt.getSigningInput(), edIdJwt.getSignature().decode())).isTrue();

		// AdminApiJwtDecoder verifies ALL three tokens (including grace-period RS256 and ES256!)
		Jwt decodedRs = adminApiJwtDecoder.decode(rsM2m);
		Jwt decodedEs = adminApiJwtDecoder.decode(esM2m);
		Jwt decodedEd = adminApiJwtDecoder.decode(edM2m);
		assertThat(decodedRs.getSubject()).isEqualTo("alg-m2m");
		assertThat(decodedEs.getSubject()).isEqualTo("alg-m2m");
		assertThat(decodedEd.getSubject()).isEqualTo("alg-m2m");
	}

	private String issueClientCredentialsToken() throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/alg/oauth2/token")
						.with(httpBasic("alg-m2m", m2mClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> body = JSON_MAPPER.readValue(result.getResponse().getContentAsString(), MAP_TYPE);
		return (String) body.get("access_token");
	}

	private Map<String, Object> issueAuthCodeTokens() throws Exception {
		String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-warden-alg-verifier";
		String challenge = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));

		MvcResult unauth = mockMvc.perform(get("/realms/alg/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "alg-web")
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile")
						.queryParam("state", "state-alg")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie preLogin = unauth.getResponse().getCookie("SESSION");

		MvcResult login = mockMvc.perform(post("/realms/alg/login")
						.cookie(preLogin)
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie authedSession = login.getResponse().getCookie("SESSION");

		MvcResult authorize = mockMvc.perform(get(URI.create(login.getResponse().getRedirectedUrl()))
						.cookie(authedSession)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		UriComponents cb = UriComponentsBuilder.fromUriString(authorize.getResponse().getRedirectedUrl()).build();
		String code = cb.getQueryParams().getFirst("code");

		MvcResult tokenResult = mockMvc.perform(post("/realms/alg/oauth2/token")
						.with(httpBasic("alg-web", webClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readValue(tokenResult.getResponse().getContentAsString(), MAP_TYPE);
	}

}
