package com.yigitucun.warden.client.application;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClientQuickstartServiceTest {

	private static final String ISSUER = "https://auth.example.com/realms/acme";
	private static final String SECRET_HASH = "$argon2id$v=19$m=65536,t=3,p=1$SUPER_SECRET_HASH_VALUE";
	private static final Instant NOW = Instant.parse("2026-12-25T10:00:00Z");

	private final ClientQuickstartService service = new ClientQuickstartService();

	@Test
	void rejectsNullOrBlankIssuerAndNullClient() {
		OAuth2Client client = client(
				"web-app",
				SECRET_HASH,
				List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of("authorization_code"),
				List.of("https://app.example.com/callback"),
				List.of("openid"),
				OAuth2ApplicationType.REGULAR_WEB,
				null
		);

		assertThatThrownBy(() -> service.generate(null, client))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.generate("   ", client))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.generate("///", client))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.generate(ISSUER, null))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void normalizesTrailingSlashesOnIssuerUri() {
		OAuth2Client client = client(
				"web-app",
				SECRET_HASH,
				List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of("authorization_code"),
				List.of("https://app.example.com/callback"),
				List.of("openid"),
				OAuth2ApplicationType.REGULAR_WEB,
				null
		);

		ClientQuickstartSnippets snippets = service.generate("  " + ISSUER + "///  ", client);

		assertThat(snippets.issuerUri()).isEqualTo(ISSUER);
		assertThat(snippets.springBootYaml()).contains("issuer-uri: \"" + ISSUER + "\"");
		assertThat(snippets.spaFetchJs()).contains("const ISSUER_URI = '" + ISSUER + "';");
		assertThat(snippets.curlCommand()).contains("'" + ISSUER + "/oauth2/token'");
		assertThat(snippets.nativeCliSnippet()).contains("ISSUER_URI='" + ISSUER + "'");
	}

	@Test
	void selectsDefaultTabForAllApplicationTypesAndGenericVariants() {
		OAuth2Client regularWeb = client(
				"web", SECRET_HASH, List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of("authorization_code"), List.of(), List.of(), OAuth2ApplicationType.REGULAR_WEB, null);
		OAuth2Client spa = client(
				"spa", null, List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"), List.of(), List.of(), OAuth2ApplicationType.SPA, null);
		OAuth2Client m2m = client(
				"m2m", SECRET_HASH, List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of("client_credentials"), List.of(), List.of(), OAuth2ApplicationType.M2M, null);
		OAuth2Client nativeApp = client(
				"native", null, List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"), List.of(), List.of(), OAuth2ApplicationType.NATIVE, null);
		OAuth2Client genericClientCredsOnly = client(
				"generic-m2m", SECRET_HASH, List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of("client_credentials"), List.of(), List.of(), OAuth2ApplicationType.GENERIC, null);
		OAuth2Client genericPublicAuthCode = client(
				"generic-spa", null, List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"), List.of(), List.of(), OAuth2ApplicationType.GENERIC, null);
		OAuth2Client genericConfidentialAuthCode = client(
				"generic-web", SECRET_HASH, List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of("authorization_code", "client_credentials"), List.of(), List.of(), OAuth2ApplicationType.GENERIC, null);

		assertThat(service.generate(ISSUER, regularWeb).defaultTab()).isEqualTo("spring-boot");
		assertThat(service.generate(ISSUER, spa).defaultTab()).isEqualTo("spa");
		assertThat(service.generate(ISSUER, m2m).defaultTab()).isEqualTo("curl");
		assertThat(service.generate(ISSUER, nativeApp).defaultTab()).isEqualTo("native");
		assertThat(service.generate(ISSUER, genericClientCredsOnly).defaultTab()).isEqualTo("curl");
		assertThat(service.generate(ISSUER, genericPublicAuthCode).defaultTab()).isEqualTo("spa");
		assertThat(service.generate(ISSUER, genericConfidentialAuthCode).defaultTab()).isEqualTo("spring-boot");
	}

	@Test
	void snippetForTabReturnsMatchingSnippetOrFallsBackToDefault() {
		OAuth2Client spa = client(
				"spa", null, List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"), List.of(), List.of(), OAuth2ApplicationType.SPA, null);
		ClientQuickstartSnippets snippets = service.generate(ISSUER, spa);

		assertThat(snippets.snippetForTab("spring-boot")).isEqualTo(snippets.springBootYaml());
		assertThat(snippets.snippetForTab("spa")).isEqualTo(snippets.spaFetchJs());
		assertThat(snippets.snippetForTab("curl")).isEqualTo(snippets.curlCommand());
		assertThat(snippets.snippetForTab("native")).isEqualTo(snippets.nativeCliSnippet());
		assertThat(snippets.snippetForTab("unknown")).isEqualTo(snippets.spaFetchJs());
		assertThat(snippets.snippetForTab(null)).isEqualTo(snippets.spaFetchJs());
	}

	@Test
	void neverLeaksClientSecretHashAndUsesPlaceholderOnlyForSecretBackedClients() {
		OAuth2Client confidential = client(
				"confidential-app",
				SECRET_HASH,
				List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of("authorization_code"),
				List.of("https://app.example.com/callback"),
				List.of("openid", "profile"),
				OAuth2ApplicationType.REGULAR_WEB,
				null
		);
		ClientQuickstartSnippets confidentialSnippets = service.generate(ISSUER, confidential);

		assertThat(confidentialSnippets.springBootYaml())
				.doesNotContain(SECRET_HASH)
				.contains("client-secret: \"<YOUR_CLIENT_SECRET>\"");
		assertThat(confidentialSnippets.spaFetchJs())
				.doesNotContain(SECRET_HASH)
				.contains("<YOUR_CLIENT_SECRET>");
		assertThat(confidentialSnippets.curlCommand())
				.doesNotContain(SECRET_HASH)
				.contains("-u 'confidential-app:<YOUR_CLIENT_SECRET>'")
				.contains("-d 'grant_type=client_credentials'");
		assertThat(confidentialSnippets.nativeCliSnippet())
				.doesNotContain(SECRET_HASH)
				.contains("<YOUR_CLIENT_SECRET>");

		OAuth2Client publicClient = client(
				"public-app",
				SECRET_HASH,
				List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"),
				List.of("myapp://callback"),
				List.of("openid"),
				OAuth2ApplicationType.NATIVE,
				null
		);
		ClientQuickstartSnippets publicSnippets = service.generate(ISSUER, publicClient);

		for (String tab : List.of("spring-boot", "spa", "curl", "native")) {
			assertThat(publicSnippets.snippetForTab(tab))
					.doesNotContain(SECRET_HASH)
					.doesNotContain("<YOUR_CLIENT_SECRET>");
		}
		assertThat(publicSnippets.curlCommand())
				.contains("Authorization Code + PKCE")
				.contains("/oauth2/token")
				.contains("code_verifier")
				.contains("redirect_uri=myapp://callback");
	}

	@Test
	void usesSafeFallbacksWhenRedirectUrisAndScopesAreEmpty() {
		OAuth2Client web = client(
				"empty-web",
				SECRET_HASH,
				List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of("authorization_code"),
				List.of(),
				List.of(),
				OAuth2ApplicationType.REGULAR_WEB,
				null
		);
		ClientQuickstartSnippets webSnippets = service.generate(ISSUER, web);

		assertThat(webSnippets.springBootYaml())
				.contains("redirect-uri: \"http://localhost:8080/login/oauth2/code/warden\"")
				.contains("- \"openid\"")
				.contains("- \"profile\"")
				.contains("- \"email\"");
		assertThat(webSnippets.spaFetchJs())
				.contains("const REDIRECT_URI = 'http://localhost:3000/callback';")
				.contains("const SCOPE = 'openid profile email';");
		assertThat(webSnippets.nativeCliSnippet())
				.contains("REDIRECT_URI='http://127.0.0.1:8080/callback'")
				.contains("SCOPE='openid profile email'");

		OAuth2Client m2m = client(
				"empty-m2m",
				SECRET_HASH,
				List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of("client_credentials"),
				List.of(),
				List.of(),
				OAuth2ApplicationType.M2M,
				null
		);
		ClientQuickstartSnippets m2mSnippets = service.generate(ISSUER, m2m);

		assertThat(m2mSnippets.curlCommand())
				.contains("scope=api.read")
				.doesNotContain("  -d 'scope=");
		assertThat(m2mSnippets.springBootYaml())
				.contains("authorization-grant-type: \"client_credentials\"")
				.doesNotContain("redirect-uri:")
				.contains("# scope:");
	}

	@Test
	void generatesPrivateKeyJwtSnippetsWithCustomAndDefaultAlgorithms() {
		OAuth2Client es256Client = client(
				"jwt-es256",
				null,
				List.of(OAuth2Client.AUTH_METHOD_PRIVATE_KEY_JWT),
				List.of("client_credentials"),
				List.of(),
				List.of("api.read", "api.write"),
				OAuth2ApplicationType.M2M,
				"ES256"
		);
		ClientQuickstartSnippets es256Snippets = service.generate(ISSUER, es256Client);

		assertThat(es256Snippets.curlCommand())
				.contains("private_key_jwt")
				.contains("ES256")
				.contains("client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
				.contains("client_assertion=<SIGNED_CLIENT_ASSERTION_JWT>")
				.contains("-d 'scope=api.read api.write'")
				.doesNotContain("<YOUR_CLIENT_SECRET>");
		assertThat(es256Snippets.springBootYaml())
				.contains("client-authentication-method: \"private_key_jwt\"")
				.contains("ES256")
				.doesNotContain("client-secret:");

		OAuth2Client defaultAlgClient = client(
				"jwt-default",
				null,
				List.of(OAuth2Client.AUTH_METHOD_PRIVATE_KEY_JWT),
				List.of("client_credentials"),
				List.of(),
				List.of(),
				OAuth2ApplicationType.M2M,
				null
		);
		ClientQuickstartSnippets defaultAlgSnippets = service.generate(ISSUER, defaultAlgClient);

		assertThat(defaultAlgSnippets.curlCommand())
				.contains("private_key_jwt")
				.contains("RS256");
		assertThat(defaultAlgSnippets.springBootYaml())
				.contains("RS256");
	}

	@Test
	void generatesMtlsAndClientSecretPostCurlSnippets() {
		OAuth2Client tlsClient = client(
				"mtls-ca",
				null,
				List.of(OAuth2Client.AUTH_METHOD_TLS_CLIENT_AUTH),
				List.of("client_credentials"),
				List.of(),
				List.of("billing.read"),
				OAuth2ApplicationType.M2M,
				null
		);
		ClientQuickstartSnippets tlsSnippets = service.generate(ISSUER, tlsClient);
		assertThat(tlsSnippets.curlCommand())
				.contains("tls_client_auth")
				.contains("--cert client.pem --key client.key")
				.contains("-d 'client_id=mtls-ca'")
				.contains("-d 'scope=billing.read'")
				.doesNotContain("<YOUR_CLIENT_SECRET>");
		assertThat(tlsSnippets.springBootYaml())
				.contains("client-authentication-method: \"tls_client_auth\"");

		OAuth2Client selfSignedClient = client(
				"mtls-self",
				null,
				List.of(OAuth2Client.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH),
				List.of("client_credentials"),
				List.of(),
				List.of(),
				OAuth2ApplicationType.M2M,
				null
		);
		ClientQuickstartSnippets selfSignedSnippets = service.generate(ISSUER, selfSignedClient);
		assertThat(selfSignedSnippets.curlCommand())
				.contains("self_signed_tls_client_auth")
				.contains("--cert client.pem --key client.key")
				.contains("-d 'client_id=mtls-self'");
		assertThat(selfSignedSnippets.springBootYaml())
				.contains("client-authentication-method: \"self_signed_tls_client_auth\"");

		OAuth2Client postClient = client(
				"post-client",
				SECRET_HASH,
				List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_POST),
				List.of("client_credentials"),
				List.of(),
				List.of("orders.write"),
				OAuth2ApplicationType.M2M,
				null
		);
		ClientQuickstartSnippets postSnippets = service.generate(ISSUER, postClient);
		assertThat(postSnippets.curlCommand())
				.contains("-d 'client_id=post-client'")
				.contains("-d 'client_secret=<YOUR_CLIENT_SECRET>'")
				.contains("-d 'grant_type=client_credentials'")
				.doesNotContain(" -u ");
		assertThat(postSnippets.springBootYaml())
				.contains("client-authentication-method: \"client_secret_post\"");
	}

	@Test
	void escapesSpecialCharactersAcrossYamlJsAndShellSnippets() {
		String weirdClientId = "app'\"\\\n\t\r$id";
		String weirdRedirect = "https://app.example.com/cb?a='1'&b=\"2\"\\c";
		OAuth2Client client = client(
				weirdClientId,
				SECRET_HASH,
				List.of(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_POST),
				List.of("authorization_code"),
				List.of(weirdRedirect),
				List.of("open'\"id"),
				OAuth2ApplicationType.REGULAR_WEB,
				null
		);

		ClientQuickstartSnippets snippets = service.generate(ISSUER, client);

		assertThat(snippets.springBootYaml())
				.contains("client-id: \"app'\\\"\\\\\\n\\t\\r$id\"")
				.contains("redirect-uri: \"https://app.example.com/cb?a='1'&b=\\\"2\\\"\\\\c\"")
				.contains("- \"open'\\\"id\"");

		assertThat(snippets.spaFetchJs())
				.contains("const CLIENT_ID = 'app\\'\"\\\\\\n\t\\r$id';")
				.contains("const REDIRECT_URI = 'https://app.example.com/cb?a=\\'1\\'&b=\"2\"\\\\c';")
				.contains("const SCOPE = 'open\\'\"id';");

		assertThat(snippets.curlCommand())
				.contains("-d 'client_id=app'\\''\"\\\n\t\r$id'");

		assertThat(snippets.nativeCliSnippet())
				.contains("CLIENT_ID='app'\\''\"\\\n\t\r$id'")
				.contains("REDIRECT_URI='https://app.example.com/cb?a='\\''1'\\''&b=\"2\"\\c'")
				.contains("SCOPE='open'\\''\"id'");
	}

	@Test
	void spaSnippetUsesNativeFetchAndWebCryptoWithoutAxios() {
		OAuth2Client spa = client(
				"nuxt-spa",
				null,
				List.of(OAuth2Client.AUTH_METHOD_NONE),
				List.of("authorization_code"),
				List.of("http://localhost:3000/auth/callback"),
				List.of("openid", "profile", "email"),
				OAuth2ApplicationType.SPA,
				null
		);

		String js = service.generate(ISSUER, spa).spaFetchJs();

		assertThat(js)
				.contains("fetch(")
				.contains("crypto.subtle.digest('SHA-256'")
				.contains("/oauth2/authorize")
				.contains("/oauth2/token")
				.contains("code_challenge_method: 'S256'");
		assertThat(js.toLowerCase()).doesNotContain("axios");
	}

	private static OAuth2Client client(
			String clientId,
			String secretHash,
			List<String> authMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> scopes,
			OAuth2ApplicationType applicationType,
			String signingAlg
	) {
		return OAuth2Client.create(
				UUID.randomUUID(),
				clientId,
				secretHash,
				clientId,
				authMethods,
				grantTypes,
				redirectUris,
				List.of(),
				scopes,
				true,
				false,
				false,
				900,
				2_592_000,
				applicationType,
				true,
				null,
				List.of(),
				null,
				null,
				null,
				signingAlg,
				null,
				NOW
		);
	}

}
