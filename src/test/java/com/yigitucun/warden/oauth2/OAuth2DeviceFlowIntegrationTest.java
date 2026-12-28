package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.oauth2.infrastructure.WardenOAuth2AuthorizationService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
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
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OAuth2DeviceFlowIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String DEVICE_GRANT_TYPE = OAuth2ClientService.GRANT_TYPE_DEVICE_CODE;
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_TAG_PATTERN = Pattern.compile("<style\\b", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RealmBrandingService realmBrandingService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private OAuth2ClientWithSecret confidentialDeviceClient;
	private OAuth2ClientWithSecret publicDeviceClient;
	private OAuth2ClientWithSecret noDeviceGrantConfidentialClient;
	private OAuth2ClientWithSecret noDeviceGrantPublicClient;
	private OAuth2ClientWithSecret globexDeviceClient;

	@BeforeEach
	void setUp() {
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");

		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Identity",
				"https://cdn.acme.test/logo.svg",
				null,
				"https://cdn.acme.test/favicon.ico",
				"#2563eb",
				null,
				null,
				null,
				null,
				null,
				"lg",
				"mailto:support@acme.test",
				"https://acme.test/privacy",
				null,
				"Acme Device Footer"
		));

		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);

		Role operatorRole = this.roleService.create(this.acmeRealm.id(), "device-operator", "Device operator role");
		this.roleService.assignRoleToUser(this.acmeRealm.id(), this.alice.id(), operatorRole.id());

		Group opsGroup = this.groupService.create(this.acmeRealm.id(), "homelab-ops", "Homelab operations");
		this.groupService.addMember(this.acmeRealm.id(), opsGroup.id(), this.alice.id());

		this.confidentialDeviceClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-tv",
				new OAuth2ClientSettings(
						"Acme Smart TV",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(DEVICE_GRANT_TYPE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of(),
						List.of(),
						List.of("openid", "profile", "email", "groups"),
						false,
						true,
						900,
						2_592_000
				)
		);

		this.publicDeviceClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-cli",
				new OAuth2ClientSettings(
						"Acme CLI",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(DEVICE_GRANT_TYPE),
						List.of(),
						List.of(),
						List.of("openid", "profile", "groups"),
						true,
						true,
						900,
						2_592_000
				)
		);

		this.noDeviceGrantConfidentialClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-web-only",
				new OAuth2ClientSettings(
						"Acme Web Only",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://app.acme.test/callback"),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						900,
						2_592_000
				)
		);

		this.noDeviceGrantPublicClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-spa-only",
				new OAuth2ClientSettings(
						"Acme SPA Only",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://spa.acme.test/callback"),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						900,
						2_592_000
				)
		);

		this.globexDeviceClient = this.clientService.create(
				this.globexRealm.id(),
				"globex-cli",
				new OAuth2ClientSettings(
						"Globex CLI",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(DEVICE_GRANT_TYPE),
						List.of(),
						List.of(),
						List.of("openid", "profile"),
						true,
						true,
						900,
						2_592_000
				)
		);

		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jwkKeyRepository.deleteAll();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.clientService.findAllByRealm(realm.id())
						.forEach(client -> this.clientService.delete(realm.id(), client.id()));
				this.groupService.findAllByRealm(realm.id())
						.forEach(group -> this.groupService.delete(realm.id(), group.id()));
				this.userService.findAllByRealm(realm.id()).forEach(user -> {
					this.credentialService.deleteAllForUser(realm.id(), user.id());
					this.userService.delete(realm.id(), user.id());
				});
				this.roleService.findAllByRealm(realm.id())
						.forEach(role -> this.roleService.delete(realm.id(), role.id()));
				this.realmService.delete(realm.id());
			}
		}
	}

	@Test
	void discoveryEndpointsAdvertiseRealmScopedDeviceAuthorizationEndpoint() throws Exception {
		this.mockMvc.perform(get("/realms/acme/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.issuer").value("http://localhost/realms/acme"))
				.andExpect(jsonPath("$.device_authorization_endpoint")
						.value("http://localhost/realms/acme/oauth2/device_authorization"));

		this.mockMvc.perform(get("/.well-known/oauth-authorization-server/realms/acme"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.issuer").value("http://localhost/realms/acme"))
				.andExpect(jsonPath("$.device_authorization_endpoint")
						.value("http://localhost/realms/acme/oauth2/device_authorization"));
	}

	@Test
	void confidentialClientDeviceFlowApprovalCompletesPollingWithRolesAndGroupsClaims() throws Exception {
		// 1. Device authorization request (confidential client with HTTP Basic)
		MvcResult deviceAuthResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("scope", "profile groups"))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> deviceAuthBody = JSON_MAPPER.readValue(
				deviceAuthResult.getResponse().getContentAsString(), MAP_TYPE);
		String deviceCode = (String) deviceAuthBody.get("device_code");
		String userCode = (String) deviceAuthBody.get("user_code");
		String verificationUri = (String) deviceAuthBody.get("verification_uri");
		String verificationUriComplete = (String) deviceAuthBody.get("verification_uri_complete");

		assertThat(deviceCode).isNotBlank();
		assertThat(userCode).isNotBlank();
		assertThat(verificationUri).isEqualTo("http://localhost/realms/acme/oauth2/device_verification");
		assertThat(verificationUriComplete)
				.isEqualTo("http://localhost/realms/acme/oauth2/device_verification?user_code=" + userCode);

		// 2. Polling before user approval returns authorization_pending
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("device_code", deviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("authorization_pending"));

		// 3. Authenticated user visits branded device_verification page
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);
		MvcResult verificationPage = this.mockMvc.perform(get("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Identity")))
				.andExpect(content().string(containsString("Acme Device Footer")))
				.andExpect(content().string(containsString("action=\"/realms/acme/oauth2/device_verification\"")))
				.andExpect(content().string(containsString("name=\"user_code\"")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andReturn();

		String verificationHtml = verificationPage.getResponse().getContentAsString();
		assertThat(verificationHtml.indexOf("href=\"/realms/acme/branding.css\""))
				.isGreaterThan(verificationHtml.indexOf("href=\"/css/main.css?v="));
		assertNoInlineScriptsOrStyles(verificationHtml);

		// 4. Submit user_code -> redirects to custom realm consent page
		MvcResult verifyPost = this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("user_code", userCode))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		URI consentUri = URI.create(verifyPost.getResponse().getHeader(HttpHeaders.LOCATION));
		assertThat(consentUri.getPath()).isEqualTo("/realms/acme/oauth2/consent");
		UriComponents consentParams = UriComponentsBuilder.fromUri(consentUri).build();
		String serverState = URLDecoder.decode(consentParams.getQueryParams().getFirst("state"), StandardCharsets.UTF_8);
		assertThat(consentParams.getQueryParams().getFirst("user_code")).isEqualTo(userCode);

		// 5. Custom consent page posts back to /realms/acme/oauth2/device_verification with hidden user_code
		MvcResult consentPage = this.mockMvc.perform(get(consentUri)
						.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Smart TV")))
				.andExpect(content().string(containsString("action=\"/realms/acme/oauth2/device_verification\"")))
				.andExpect(content().string(containsString("name=\"user_code\" value=\"" + userCode + "\"")))
				.andExpect(content().string(containsString("name=\"client_id\" value=\"acme-tv\"")))
				.andExpect(content().string(containsString("name=\"state\" value=\"" + serverState + "\"")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andReturn();
		assertNoInlineScriptsOrStyles(consentPage.getResponse().getContentAsString());

		// 6. Approve consent -> redirects to branded activated confirmation view & records audit event
		MvcResult approveResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("client_id", "acme-tv")
						.param("state", serverState)
						.param("user_code", userCode)
						.param("scope", "profile")
						.param("scope", "groups"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String activatedLocation = approveResult.getResponse().getHeader(HttpHeaders.LOCATION);
		assertThat(activatedLocation).isEqualTo("/realms/acme/oauth2/device_verification?activated=true");

		MvcResult activatedPage = this.mockMvc.perform(get(activatedLocation)
						.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Device connected")))
				.andExpect(content().string(containsString("Acme Identity")))
				.andReturn();
		assertNoInlineScriptsOrStyles(activatedPage.getResponse().getContentAsString());

		List<AuditLog> approvedLogs = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.OAUTH2_DEVICE_AUTHORIZED.name(), 0, 10).items();
		assertThat(approvedLogs).hasSize(1);
		assertThat(approvedLogs.getFirst().actorUsername()).isEqualTo("alice");
		assertThat(approvedLogs.getFirst().targetId()).isEqualTo("acme-tv");

		// 7. Polling now succeeds and returns access_token with roles/groups claims and refresh_token
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("device_code", deviceCode))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> tokenBody = JSON_MAPPER.readValue(
				tokenResult.getResponse().getContentAsString(), MAP_TYPE);
		String accessToken = (String) tokenBody.get("access_token");
		assertThat(accessToken).isNotBlank();
		assertThat((String) tokenBody.get("refresh_token")).isNotBlank();
		assertThat(String.valueOf(tokenBody.get("scope"))).contains("profile").contains("groups");

		Map<String, Object> jwtClaims = decodeJwtPayload(accessToken);
		assertThat(jwtClaims.get("iss")).isEqualTo("http://localhost/realms/acme");
		assertThat(jwtClaims.get("sub")).isEqualTo(this.alice.id().toString());
		assertThat(jwtClaims.get("roles")).asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST)
				.contains("device-operator");
		assertThat(jwtClaims.get("groups")).asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST)
				.contains("homelab-ops");
	}

	@Test
	void publicClientDeviceFlowSupportsApprovalAndDenial() throws Exception {
		// 1. Public client (ClientAuthenticationMethod.NONE) requests device authorization
		MvcResult deviceAuthResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "acme-cli")
						.param("scope", "profile groups"))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> deviceAuthBody = JSON_MAPPER.readValue(
				deviceAuthResult.getResponse().getContentAsString(), MAP_TYPE);
		String deviceCode = (String) deviceAuthBody.get("device_code");
		String userCode = (String) deviceAuthBody.get("user_code");
		String verificationUriComplete = (String) deviceAuthBody.get("verification_uri_complete");
		assertThat(verificationUriComplete)
				.isEqualTo("http://localhost/realms/acme/oauth2/device_verification?user_code=" + userCode);

		// 2. Public client polls before approval -> authorization_pending
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("client_id", "acme-cli")
						.param("device_code", deviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("authorization_pending"));

		// 3. User opens verification_uri_complete -> redirects directly to realm consent page
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);
		MvcResult completeRedirect = this.mockMvc.perform(get(URI.create(verificationUriComplete))
						.cookie(aliceSession))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		URI consentUri = URI.create(completeRedirect.getResponse().getHeader(HttpHeaders.LOCATION));
		assertThat(consentUri.getPath()).isEqualTo("/realms/acme/oauth2/consent");
		String serverState = URLDecoder.decode(
				UriComponentsBuilder.fromUri(consentUri).build().getQueryParams().getFirst("state"),
				StandardCharsets.UTF_8);

		// 4. Approve -> public client polling receives access_token with roles & groups
		this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("client_id", "acme-cli")
						.param("state", serverState)
						.param("user_code", userCode)
						.param("scope", "profile")
						.param("scope", "groups"))
				.andExpect(status().is3xxRedirection());

		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("client_id", "acme-cli")
						.param("device_code", deviceCode))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> tokenBody = JSON_MAPPER.readValue(
				tokenResult.getResponse().getContentAsString(), MAP_TYPE);
		Map<String, Object> jwtClaims = decodeJwtPayload((String) tokenBody.get("access_token"));
		assertThat(jwtClaims.get("roles")).asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST)
				.contains("device-operator");
		assertThat(jwtClaims.get("groups")).asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST)
				.contains("homelab-ops");

		// 5. Deny flow: start a new device request, deny consent -> token polling returns access_denied
		// Use confidential client so fresh consent is always prompted (or request unapproved scope 'email')
		MvcResult denyAuthResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("scope", "email"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> denyBody = JSON_MAPPER.readValue(
				denyAuthResult.getResponse().getContentAsString(), MAP_TYPE);
		String denyDeviceCode = (String) denyBody.get("device_code");
		String denyUserCode = (String) denyBody.get("user_code");

		MvcResult denyVerify = this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("user_code", denyUserCode))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String denyState = URLDecoder.decode(
				UriComponentsBuilder.fromUriString(denyVerify.getResponse().getHeader(HttpHeaders.LOCATION))
						.build().getQueryParams().getFirst("state"),
				StandardCharsets.UTF_8);

		// Submit deny (no scopes)
		MvcResult denySubmit = this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("client_id", "acme-tv")
						.param("state", denyState)
						.param("user_code", denyUserCode))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String deniedLocation = denySubmit.getResponse().getHeader(HttpHeaders.LOCATION);
		assertThat(deniedLocation).isEqualTo("/realms/acme/oauth2/device_verification?denied=true");

		this.mockMvc.perform(get(deniedLocation).cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Authorization denied")));

		List<AuditLog> deniedLogs = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.OAUTH2_DEVICE_DENIED.name(), 0, 10).items();
		assertThat(deniedLogs).hasSize(1);

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("device_code", denyDeviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("access_denied"));
	}

	@Test
	void invalidExpiredCrossRealmAndUnauthorizedClientsAreRejected() throws Exception {
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);

		// 1. Invalid user_code redirects to branded error state
		MvcResult invalidCodeResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("user_code", "XXXX-YYYY"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(invalidCodeResult.getResponse().getHeader(HttpHeaders.LOCATION))
				.isEqualTo("/realms/acme/oauth2/device_verification?error=invalid_code");

		this.mockMvc.perform(get("/realms/acme/oauth2/device_verification?error=invalid_code")
						.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("The verification code is invalid or has expired.")));

		// 2. Expired user_code is rejected cleanly
		MvcResult expiredAuth = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "acme-cli")
						.param("scope", "profile"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> expiredBody = JSON_MAPPER.readValue(
				expiredAuth.getResponse().getContentAsString(), MAP_TYPE);
		String expiredUserCode = (String) expiredBody.get("user_code");

		this.jdbcClient.sql(
						"UPDATE oauth2_authorizations SET user_code_issued_at = ?, user_code_expires_at = ? WHERE user_code_hash = ?")
				.param(Timestamp.from(Instant.now().minusSeconds(600)))
				.param(Timestamp.from(Instant.now().minusSeconds(60)))
				.param(WardenOAuth2AuthorizationService.sha256Hex(expiredUserCode))
				.update();

		MvcResult expiredSubmit = this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("user_code", expiredUserCode))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(expiredSubmit.getResponse().getHeader(HttpHeaders.LOCATION))
				.isEqualTo("/realms/acme/oauth2/device_verification?error=invalid_code");

		// 3. Cross-realm client rejected on /realms/acme/oauth2/device_authorization
		this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "globex-cli")
						.param("scope", "profile"))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error").value("invalid_client"));

		// 4. Cross-realm user treated as unauthenticated and redirected to target realm login
		this.mockMvc.perform(get("/realms/globex/oauth2/device_verification")
						.cookie(aliceSession))
				.andExpect(status().is3xxRedirection())
				.andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl("/realms/globex/login"));

		// 5. Confidential client without device_code grant rejected
		this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.with(httpBasic("acme-web-only", this.noDeviceGrantConfidentialClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("scope", "profile"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("unauthorized_client"));

		// 6. Public client without device_code grant rejected
		this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "acme-spa-only")
						.param("scope", "profile"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("unauthorized_client"));
	}

	private Cookie login(String realmSlug, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static Map<String, Object> decodeJwtPayload(String jwt) throws Exception {
		String[] parts = jwt.split("\\.");
		assertThat(parts).hasSize(3);
		byte[] decoded = Base64.getUrlDecoder().decode(parts[1]);
		return JSON_MAPPER.readValue(new String(decoded, StandardCharsets.UTF_8), MAP_TYPE);
	}

	private static void assertNoInlineScriptsOrStyles(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_STYLE_TAG_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).isFalse();
	}

}
