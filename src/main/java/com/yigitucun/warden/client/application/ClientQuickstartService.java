package com.yigitucun.warden.client.application;

import java.util.List;

import com.yigitucun.warden.client.domain.OAuth2Client;
import org.springframework.stereotype.Service;

@Service
public class ClientQuickstartService {

	private static final String CLIENT_SECRET_PLACEHOLDER = "<YOUR_CLIENT_SECRET>";
	private static final String CLIENT_ASSERTION_PLACEHOLDER = "<SIGNED_CLIENT_ASSERTION_JWT>";
	private static final String DEFAULT_SIGNING_ALG = "RS256";
	private static final String JWT_BEARER_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

	private static final String GRANT_AUTHORIZATION_CODE = "authorization_code";
	private static final String GRANT_CLIENT_CREDENTIALS = "client_credentials";

	private static final String SPRING_BOOT_DEFAULT_REDIRECT_URI = "http://localhost:8080/login/oauth2/code/warden";
	private static final String SPA_DEFAULT_REDIRECT_URI = "http://localhost:3000/callback";
	private static final String NATIVE_DEFAULT_REDIRECT_URI = "http://127.0.0.1:8080/callback";

	private static final List<String> DEFAULT_INTERACTIVE_SCOPES = List.of("openid", "profile", "email");

	public ClientQuickstartSnippets generate(String issuerUri, OAuth2Client client) {
		String normalizedIssuer = normalizeIssuerUri(issuerUri);
		if (client == null) {
			throw new IllegalArgumentException("client must not be null");
		}
		String defaultTab = resolveDefaultTab(client);
		return new ClientQuickstartSnippets(
				normalizedIssuer,
				defaultTab,
				buildSpringBootYaml(normalizedIssuer, client),
				buildSpaFetchJs(normalizedIssuer, client),
				buildCurlCommand(normalizedIssuer, client),
				buildNativeCliSnippet(normalizedIssuer, client)
		);
	}

	private String normalizeIssuerUri(String issuerUri) {
		if (issuerUri == null || issuerUri.isBlank()) {
			throw new IllegalArgumentException("issuerUri must not be blank");
		}
		String normalized = issuerUri.trim();
		int end = normalized.length();
		while (end > 0 && normalized.charAt(end - 1) == '/') {
			end--;
		}
		normalized = normalized.substring(0, end);
		if (normalized.isEmpty()) {
			throw new IllegalArgumentException("issuerUri must not be blank");
		}
		return normalized;
	}

	private String resolveDefaultTab(OAuth2Client client) {
		return switch (client.applicationType()) {
			case REGULAR_WEB -> ClientQuickstartSnippets.TAB_SPRING_BOOT;
			case SPA -> ClientQuickstartSnippets.TAB_SPA;
			case M2M -> ClientQuickstartSnippets.TAB_CURL;
			case NATIVE -> ClientQuickstartSnippets.TAB_NATIVE;
			case GENERIC -> {
				List<String> grants = client.grantTypes();
				if (isClientCredentialsOnly(grants)) {
					yield ClientQuickstartSnippets.TAB_CURL;
				}
				if (client.isPublic()) {
					yield ClientQuickstartSnippets.TAB_SPA;
				}
				yield ClientQuickstartSnippets.TAB_SPRING_BOOT;
			}
		};
	}

	private String buildSpringBootYaml(String issuerUri, OAuth2Client client) {
		boolean clientCredentialsFlow = isClientCredentialsOnly(client.grantTypes());
		String grantType = clientCredentialsFlow ? GRANT_CLIENT_CREDENTIALS : GRANT_AUTHORIZATION_CODE;
		StringBuilder sb = new StringBuilder();
		sb.append("spring:\n");
		sb.append("  security:\n");
		sb.append("    oauth2:\n");
		sb.append("      client:\n");
		sb.append("        registration:\n");
		sb.append("          warden:\n");
		sb.append("            client-id: \"").append(escapeYaml(client.clientId())).append("\"\n");

		if (client.usesPrivateKeyJwt()) {
			String alg = sanitizeComment(effectiveSigningAlg(client));
			sb.append("            client-authentication-method: \"").append(OAuth2Client.AUTH_METHOD_PRIVATE_KEY_JWT).append("\"\n");
			sb.append("            # Configure signed JWT client assertions (alg: ").append(alg).append(") via a custom token response client\n");
		}
		else if (client.usesMtls()) {
			String mtlsMethod = client.usesTlsClientAuth()
					? OAuth2Client.AUTH_METHOD_TLS_CLIENT_AUTH
					: OAuth2Client.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH;
			sb.append("            client-authentication-method: \"").append(mtlsMethod).append("\"\n");
			sb.append("            # Configure an mTLS client certificate (SSL bundle / HTTP client) for ").append(mtlsLabel(client)).append("\n");
		}
		else if (client.isPublic() || !client.usesClientSecret()) {
			sb.append("            client-authentication-method: \"").append(OAuth2Client.AUTH_METHOD_NONE).append("\"\n");
			sb.append("            # Public client: no client secret; enable PKCE (S256) in your authorization request resolver\n");
		}
		else {
			String authMethod = usesClientSecretPostOnly(client)
					? OAuth2Client.AUTH_METHOD_CLIENT_SECRET_POST
					: OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC;
			sb.append("            client-secret: \"").append(CLIENT_SECRET_PLACEHOLDER).append("\"\n");
			sb.append("            client-authentication-method: \"").append(authMethod).append("\"\n");
		}

		sb.append("            authorization-grant-type: \"").append(grantType).append("\"\n");
		if (!clientCredentialsFlow) {
			String redirectUri = firstRedirectUri(client, SPRING_BOOT_DEFAULT_REDIRECT_URI);
			sb.append("            redirect-uri: \"").append(escapeYaml(redirectUri)).append("\"\n");
		}

		List<String> scopes = clientCredentialsFlow ? client.scopes() : interactiveScopes(client);
		if (scopes.isEmpty()) {
			sb.append("            # scope:\n");
			sb.append("            #   - \"api.read\" # Optional: add scopes granted to this client\n");
		}
		else {
			sb.append("            scope:\n");
			for (String scope : scopes) {
				sb.append("              - \"").append(escapeYaml(scope)).append("\"\n");
			}
		}

		sb.append("        provider:\n");
		sb.append("          warden:\n");
		sb.append("            issuer-uri: \"").append(escapeYaml(issuerUri)).append("\"\n");
		return sb.toString();
	}

	private String buildSpaFetchJs(String issuerUri, OAuth2Client client) {
		String redirectUri = firstRedirectUri(client, SPA_DEFAULT_REDIRECT_URI);
		String scope = String.join(" ", interactiveScopes(client));
		StringBuilder sb = new StringBuilder();
		sb.append("// Browser / SPA / Nuxt quickstart using native fetch and Web Crypto PKCE (S256)\n");
		sb.append("const ISSUER_URI = '").append(escapeJs(issuerUri)).append("';\n");
		sb.append("const CLIENT_ID = '").append(escapeJs(client.clientId())).append("';\n");
		sb.append("const REDIRECT_URI = '").append(escapeJs(redirectUri)).append("';\n");
		sb.append("const SCOPE = '").append(escapeJs(scope)).append("';\n");
		if (client.usesClientSecret()) {
			sb.append("// Confidential client: never ship client secrets to the browser.\n");
			sb.append("// Perform the /oauth2/token exchange on your backend/BFF using client_secret: '")
					.append(CLIENT_SECRET_PLACEHOLDER).append("'.\n");
		}
		else if (client.usesPrivateKeyJwt()) {
			sb.append("// Confidential client (private_key_jwt, alg: ")
					.append(sanitizeComment(effectiveSigningAlg(client)))
					.append("): perform the /oauth2/token exchange on your backend/BFF.\n");
		}
		else if (client.usesMtls()) {
			sb.append("// Confidential client (")
					.append(mtlsLabel(client))
					.append("): perform the /oauth2/token exchange on your backend/BFF with your client certificate.\n");
		}
		sb.append("\n");
		sb.append("function base64UrlEncode(bytes) {\n");
		sb.append("  return btoa(String.fromCharCode(...new Uint8Array(bytes)))\n");
		sb.append("    .replace(/\\+/g, '-')\n");
		sb.append("    .replace(/\\//g, '_')\n");
		sb.append("    .replace(/=+$/, '');\n");
		sb.append("}\n\n");
		sb.append("async function createPkceChallenge(verifier) {\n");
		sb.append("  const data = new TextEncoder().encode(verifier);\n");
		sb.append("  const digest = await crypto.subtle.digest('SHA-256', data);\n");
		sb.append("  return base64UrlEncode(digest);\n");
		sb.append("}\n\n");
		sb.append("export async function startLogin() {\n");
		sb.append("  const verifier = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));\n");
		sb.append("  const state = base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));\n");
		sb.append("  const challenge = await createPkceChallenge(verifier);\n");
		sb.append("  sessionStorage.setItem('warden_pkce_verifier', verifier);\n");
		sb.append("  sessionStorage.setItem('warden_oauth_state', state);\n\n");
		sb.append("  const params = new URLSearchParams({\n");
		sb.append("    response_type: 'code',\n");
		sb.append("    client_id: CLIENT_ID,\n");
		sb.append("    redirect_uri: REDIRECT_URI,\n");
		sb.append("    scope: SCOPE,\n");
		sb.append("    state,\n");
		sb.append("    code_challenge: challenge,\n");
		sb.append("    code_challenge_method: 'S256'\n");
		sb.append("  });\n");
		sb.append("  window.location.assign(`${ISSUER_URI}/oauth2/authorize?${params.toString()}`);\n");
		sb.append("}\n\n");
		sb.append("export async function handleCallback() {\n");
		sb.append("  const query = new URLSearchParams(window.location.search);\n");
		sb.append("  const code = query.get('code');\n");
		sb.append("  const state = query.get('state');\n");
		sb.append("  const expectedState = sessionStorage.getItem('warden_oauth_state');\n");
		sb.append("  const verifier = sessionStorage.getItem('warden_pkce_verifier');\n");
		sb.append("  if (!code || !verifier || state !== expectedState) {\n");
		sb.append("    throw new Error('Invalid OAuth2 callback state');\n");
		sb.append("  }\n\n");
		sb.append("  const body = new URLSearchParams({\n");
		sb.append("    grant_type: 'authorization_code',\n");
		sb.append("    client_id: CLIENT_ID,\n");
		sb.append("    redirect_uri: REDIRECT_URI,\n");
		sb.append("    code,\n");
		sb.append("    code_verifier: verifier\n");
		sb.append("  });\n\n");
		sb.append("  const response = await fetch(`${ISSUER_URI}/oauth2/token`, {\n");
		sb.append("    method: 'POST',\n");
		sb.append("    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },\n");
		sb.append("    body\n");
		sb.append("  });\n");
		sb.append("  if (!response.ok) {\n");
		sb.append("    throw new Error(`Token exchange failed: ${response.status}`);\n");
		sb.append("  }\n");
		sb.append("  return response.json();\n");
		sb.append("}\n");
		return sb.toString();
	}

	private String buildCurlCommand(String issuerUri, OAuth2Client client) {
		String tokenEndpoint = issuerUri + "/oauth2/token";
		StringBuilder sb = new StringBuilder();

		if (client.usesPrivateKeyJwt()) {
			String alg = sanitizeComment(effectiveSigningAlg(client));
			sb.append("# Authenticate using private_key_jwt (signing alg: ").append(alg).append(")\n");
			if (client.scopes().isEmpty()) {
				sb.append("# Optional: add -d 'scope=api.read' to request specific scopes\n");
			}
			sb.append("curl -sS -X POST '").append(escapeShell(tokenEndpoint)).append("' \\\n");
			sb.append("  -H 'Content-Type: application/x-www-form-urlencoded' \\\n");
			sb.append("  -d 'grant_type=client_credentials' \\\n");
			sb.append("  -d 'client_assertion_type=").append(JWT_BEARER_ASSERTION_TYPE).append("' \\\n");
			sb.append("  -d 'client_assertion=").append(CLIENT_ASSERTION_PLACEHOLDER).append("'");
			appendCurlScope(sb, client.scopes());
			sb.append("\n");
			return sb.toString();
		}

		if (client.usesMtls()) {
			sb.append("# Authenticate using mTLS (").append(mtlsLabel(client)).append(")\n");
			if (client.scopes().isEmpty()) {
				sb.append("# Optional: add -d 'scope=api.read' to request specific scopes\n");
			}
			sb.append("curl -sS -X POST '").append(escapeShell(tokenEndpoint)).append("' \\\n");
			sb.append("  --cert client.pem --key client.key \\\n");
			sb.append("  -H 'Content-Type: application/x-www-form-urlencoded' \\\n");
			sb.append("  -d 'client_id=").append(escapeShell(client.clientId())).append("' \\\n");
			sb.append("  -d 'grant_type=client_credentials'");
			appendCurlScope(sb, client.scopes());
			sb.append("\n");
			return sb.toString();
		}

		if (client.isPublic() || !client.usesClientSecret()) {
			String redirectUri = firstRedirectUri(client, SPA_DEFAULT_REDIRECT_URI);
			sb.append("# Public clients must use Authorization Code + PKCE instead of client_credentials.\n");
			sb.append("curl -sS -X POST '").append(escapeShell(tokenEndpoint)).append("' \\\n");
			sb.append("  -H 'Content-Type: application/x-www-form-urlencoded' \\\n");
			sb.append("  -d 'grant_type=authorization_code' \\\n");
			sb.append("  -d 'client_id=").append(escapeShell(client.clientId())).append("' \\\n");
			sb.append("  -d 'redirect_uri=").append(escapeShell(redirectUri)).append("' \\\n");
			sb.append("  -d 'code=<AUTHORIZATION_CODE>' \\\n");
			sb.append("  -d 'code_verifier=<PKCE_CODE_VERIFIER>'\n");
			return sb.toString();
		}

		if (client.scopes().isEmpty()) {
			sb.append("# Optional: add -d 'scope=api.read' to request specific scopes\n");
		}
		sb.append("curl -sS -X POST '").append(escapeShell(tokenEndpoint)).append("' \\\n");
		sb.append("  -H 'Content-Type: application/x-www-form-urlencoded' \\\n");
		if (usesClientSecretPostOnly(client)) {
			sb.append("  -d 'client_id=").append(escapeShell(client.clientId())).append("' \\\n");
			sb.append("  -d 'client_secret=").append(CLIENT_SECRET_PLACEHOLDER).append("' \\\n");
		}
		else {
			sb.append("  -u '").append(escapeShell(client.clientId())).append(":").append(CLIENT_SECRET_PLACEHOLDER).append("' \\\n");
		}
		sb.append("  -d 'grant_type=client_credentials'");
		appendCurlScope(sb, client.scopes());
		sb.append("\n");
		return sb.toString();
	}

	private String buildNativeCliSnippet(String issuerUri, OAuth2Client client) {
		String redirectUri = firstRedirectUri(client, NATIVE_DEFAULT_REDIRECT_URI);
		String scope = String.join(" ", interactiveScopes(client));
		StringBuilder sb = new StringBuilder();
		sb.append("# Native / CLI Authorization Code + PKCE (S256) quickstart\n");
		sb.append("ISSUER_URI='").append(escapeShell(issuerUri)).append("'\n");
		sb.append("CLIENT_ID='").append(escapeShell(client.clientId())).append("'\n");
		sb.append("REDIRECT_URI='").append(escapeShell(redirectUri)).append("'\n");
		sb.append("SCOPE='").append(escapeShell(scope)).append("'\n\n");
		sb.append("CODE_VERIFIER=\"$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')\"\n");
		sb.append("CODE_CHALLENGE=\"$(printf '%s' \"$CODE_VERIFIER\" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')\"\n");
		sb.append("STATE=\"$(openssl rand -hex 16)\"\n\n");
		sb.append("# 1. Open this URL in the system browser and capture the 'code' from your loopback/custom-scheme callback:\n");
		sb.append("printf '%s/oauth2/authorize?response_type=code&client_id=%s&redirect_uri=%s&scope=%s&state=%s&code_challenge=%s&code_challenge_method=S256\\n' \\\n");
		sb.append("  \"$ISSUER_URI\" \"$CLIENT_ID\" \"$REDIRECT_URI\" \"$SCOPE\" \"$STATE\" \"$CODE_CHALLENGE\"\n\n");
		sb.append("# 2. Exchange the authorization code for tokens:\n");
		sb.append("AUTH_CODE='<AUTHORIZATION_CODE>'\n");
		if (client.usesPrivateKeyJwt()) {
			sb.append("# Authenticate using private_key_jwt (signing alg: ")
					.append(sanitizeComment(effectiveSigningAlg(client))).append(")\n");
			sb.append("curl -sS -X POST \"${ISSUER_URI}/oauth2/token\" \\\n");
			sb.append("  -H 'Content-Type: application/x-www-form-urlencoded' \\\n");
			sb.append("  --data-urlencode 'grant_type=authorization_code' \\\n");
			sb.append("  --data-urlencode \"client_id=${CLIENT_ID}\" \\\n");
			sb.append("  --data-urlencode \"redirect_uri=${REDIRECT_URI}\" \\\n");
			sb.append("  --data-urlencode \"code=${AUTH_CODE}\" \\\n");
			sb.append("  --data-urlencode \"code_verifier=${CODE_VERIFIER}\" \\\n");
			sb.append("  --data-urlencode 'client_assertion_type=").append(JWT_BEARER_ASSERTION_TYPE).append("' \\\n");
			sb.append("  --data-urlencode 'client_assertion=").append(CLIENT_ASSERTION_PLACEHOLDER).append("'\n");
		}
		else if (client.usesMtls()) {
			sb.append("# Authenticate using mTLS (").append(mtlsLabel(client)).append(")\n");
			sb.append("curl -sS -X POST \"${ISSUER_URI}/oauth2/token\" \\\n");
			sb.append("  --cert client.pem --key client.key \\\n");
			sb.append("  -H 'Content-Type: application/x-www-form-urlencoded' \\\n");
			sb.append("  --data-urlencode 'grant_type=authorization_code' \\\n");
			sb.append("  --data-urlencode \"client_id=${CLIENT_ID}\" \\\n");
			sb.append("  --data-urlencode \"redirect_uri=${REDIRECT_URI}\" \\\n");
			sb.append("  --data-urlencode \"code=${AUTH_CODE}\" \\\n");
			sb.append("  --data-urlencode \"code_verifier=${CODE_VERIFIER}\"\n");
		}
		else if (client.isPublic() || !client.usesClientSecret()) {
			sb.append("curl -sS -X POST \"${ISSUER_URI}/oauth2/token\" \\\n");
			sb.append("  -H 'Content-Type: application/x-www-form-urlencoded' \\\n");
			sb.append("  --data-urlencode 'grant_type=authorization_code' \\\n");
			sb.append("  --data-urlencode \"client_id=${CLIENT_ID}\" \\\n");
			sb.append("  --data-urlencode \"redirect_uri=${REDIRECT_URI}\" \\\n");
			sb.append("  --data-urlencode \"code=${AUTH_CODE}\" \\\n");
			sb.append("  --data-urlencode \"code_verifier=${CODE_VERIFIER}\"\n");
		}
		else {
			sb.append("CLIENT_SECRET='").append(CLIENT_SECRET_PLACEHOLDER).append("'\n");
			sb.append("curl -sS -X POST \"${ISSUER_URI}/oauth2/token\" \\\n");
			sb.append("  -H 'Content-Type: application/x-www-form-urlencoded' \\\n");
			if (usesClientSecretPostOnly(client)) {
				sb.append("  --data-urlencode \"client_id=${CLIENT_ID}\" \\\n");
				sb.append("  --data-urlencode \"client_secret=${CLIENT_SECRET}\" \\\n");
			}
			else {
				sb.append("  -u \"${CLIENT_ID}:${CLIENT_SECRET}\" \\\n");
			}
			sb.append("  --data-urlencode 'grant_type=authorization_code' \\\n");
			sb.append("  --data-urlencode \"redirect_uri=${REDIRECT_URI}\" \\\n");
			sb.append("  --data-urlencode \"code=${AUTH_CODE}\" \\\n");
			sb.append("  --data-urlencode \"code_verifier=${CODE_VERIFIER}\"\n");
		}
		return sb.toString();
	}

	private void appendCurlScope(StringBuilder sb, List<String> scopes) {
		if (!scopes.isEmpty()) {
			sb.append(" \\\n  -d 'scope=").append(escapeShell(String.join(" ", scopes))).append("'");
		}
	}

	private boolean isClientCredentialsOnly(List<String> grantTypes) {
		return grantTypes.contains(GRANT_CLIENT_CREDENTIALS) && !grantTypes.contains(GRANT_AUTHORIZATION_CODE);
	}

	private boolean usesClientSecretPostOnly(OAuth2Client client) {
		List<String> methods = client.authenticationMethods();
		return methods.contains(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_POST)
				&& !methods.contains(OAuth2Client.AUTH_METHOD_CLIENT_SECRET_BASIC);
	}

	private String mtlsLabel(OAuth2Client client) {
		if (client.usesTlsClientAuth() && client.usesSelfSignedTlsClientAuth()) {
			return OAuth2Client.AUTH_METHOD_TLS_CLIENT_AUTH + ", " + OAuth2Client.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH;
		}
		return client.usesTlsClientAuth()
				? OAuth2Client.AUTH_METHOD_TLS_CLIENT_AUTH
				: OAuth2Client.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH;
	}

	private String effectiveSigningAlg(OAuth2Client client) {
		String alg = client.tokenEndpointAuthSigningAlg();
		return (alg == null || alg.isBlank()) ? DEFAULT_SIGNING_ALG : alg.trim();
	}

	private String firstRedirectUri(OAuth2Client client, String fallback) {
		return client.redirectUris().isEmpty() ? fallback : client.redirectUris().getFirst();
	}

	private List<String> interactiveScopes(OAuth2Client client) {
		return client.scopes().isEmpty() ? DEFAULT_INTERACTIVE_SCOPES : client.scopes();
	}

	private String escapeYaml(String value) {
		StringBuilder sb = new StringBuilder(value.length());
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			switch (c) {
				case '\\' -> sb.append("\\\\");
				case '"' -> sb.append("\\\"");
				case '\n' -> sb.append("\\n");
				case '\r' -> sb.append("\\r");
				case '\t' -> sb.append("\\t");
				default -> sb.append(c);
			}
		}
		return sb.toString();
	}

	private String escapeJs(String value) {
		StringBuilder sb = new StringBuilder(value.length());
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			switch (c) {
				case '\\' -> sb.append("\\\\");
				case '\'' -> sb.append("\\'");
				case '\n' -> sb.append("\\n");
				case '\r' -> sb.append("\\r");
				default -> sb.append(c);
			}
		}
		return sb.toString();
	}

	private String escapeShell(String value) {
		return value.replace("'", "'\\''");
	}

	private String sanitizeComment(String value) {
		return value.replace("\r", " ").replace("\n", " ");
	}

}
