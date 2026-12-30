package com.yigitucun.warden.email;

import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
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
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class RealmSmtpIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String SMTP_SECRET = "super-secret-smtp-password-xyz";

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
	private RealmSmtpService realmSmtpService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User adminUser;
	private boolean createdMasterRealm;
	private boolean createdAdminUser;

	@BeforeEach
	void setUp() {
		reset(emailSender);
		createdMasterRealm = realmService.findByName(Realm.MASTER_NAME).isEmpty();
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		createdAdminUser = userService.findByUsername(masterRealm.id(), "admin").isEmpty();
		adminUser = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		userService.unlock(masterRealm.id(), adminUser.id());
		credentialService.setPassword(masterRealm.id(), adminUser.id(), ADMIN_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), adminUser.id(), adminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM realm_smtp_settings").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				realmService.delete(realm.id());
			}
		}
		userService.findAllByRealm(masterRealm.id()).forEach(user -> {
			credentialService.deleteAllForUser(masterRealm.id(), user.id());
			userService.delete(masterRealm.id(), user.id());
		});
	}

	@Test
	void savesEncryptsAndPreservesSmtpPasswordWithoutLeakingIt() throws Exception {
		Cookie adminSession = loginAsMasterAdmin();

		// Page renders with defaults
		mockMvc.perform(get("/admin/realms/acme/email").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Email & SMTP")))
				.andExpect(content().string(containsString("Email delivery")))
				.andExpect(content().string(containsString("Enable email delivery")))
				.andExpect(content().string(not(containsString("Use custom email provider"))))
				.andExpect(content().string(not(containsString("data-master-toggle=\"email-provider-status\""))))
				.andExpect(content().string(containsString("Send test email")));

		// Save SMTP settings via htmx
		mockMvc.perform(post("/admin/realms/acme/email")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("host", "smtp.acme.test")
						.param("port", "587")
						.param("username", "mailer@acme.test")
						.param("password", SMTP_SECRET)
						.param("fromAddress", "noreply@acme.test")
						.param("fromName", "Acme Identity")
						.param("starttlsEnabled", "true")
						.param("sslEnabled", "false"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("SMTP settings saved.")))
				.andExpect(content().string(containsString("A password is currently stored.")))
				.andExpect(content().string(not(containsString(SMTP_SECRET))));

		// DB stores encrypted password (not plaintext)
		String storedEncrypted = jdbcClient.sql(
						"SELECT encrypted_password FROM realm_smtp_settings WHERE realm_id = :realmId")
				.param("realmId", acmeRealm.id())
				.query(String.class)
				.single();
		assertThat(storedEncrypted).startsWith("v2:k1:").doesNotContain(SMTP_SECRET);

		RealmSmtpSettings loaded = realmSmtpService.getOrDefaults(acmeRealm.id());
		assertThat(loaded.enabled()).isTrue();
		assertThat(loaded.host()).isEqualTo("smtp.acme.test");
		assertThat(loaded.port()).isEqualTo(587);
		assertThat(loaded.hasPassword()).isTrue();
		assertThat(loaded.toString()).doesNotContain(SMTP_SECRET).doesNotContain(storedEncrypted).contains("[REDACTED]");
		assertThat(realmSmtpService.decryptPassword(loaded)).contains(SMTP_SECRET);

		// Globex remains unaffected (realm isolation)
		assertThat(realmSmtpService.findByRealmId(globexRealm.id())).isEmpty();

		// Audit log recorded without leaking password
		List<AuditLog> auditLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.SMTP_SETTINGS_UPDATED.name(), 0, 10)
				.items();
		assertThat(auditLogs).hasSize(1);
		assertThat(auditLogs.getFirst().details()).doesNotContain(SMTP_SECRET).contains("smtp.acme.test");

		// Update with blank password preserves existing encrypted password
		mockMvc.perform(post("/admin/realms/acme/email")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("host", "mail.acme.test")
						.param("port", "465")
						.param("username", "mailer@acme.test")
						.param("password", "")
						.param("fromAddress", "noreply@acme.test")
						.param("fromName", "Acme Mail")
						.param("starttlsEnabled", "false")
						.param("sslEnabled", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("SMTP settings saved.")))
				.andExpect(content().string(not(containsString(SMTP_SECRET))));

		RealmSmtpSettings updated = realmSmtpService.getOrDefaults(acmeRealm.id());
		assertThat(updated.host()).isEqualTo("mail.acme.test");
		assertThat(updated.port()).isEqualTo(465);
		assertThat(updated.sslEnabled()).isTrue();
		assertThat(updated.starttlsEnabled()).isFalse();
		assertThat(updated.encryptedPassword()).isEqualTo(storedEncrypted);
		assertThat(realmSmtpService.decryptPassword(updated)).contains(SMTP_SECRET);

		// GET page never echoes password
		mockMvc.perform(get("/admin/realms/acme/email").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString(SMTP_SECRET))))
				.andExpect(content().string(not(containsString(storedEncrypted))));
	}

	@Test
	void rejectsInvalidSmtpSettingsWithUnprocessableContent() throws Exception {
		Cookie adminSession = loginAsMasterAdmin();

		mockMvc.perform(post("/admin/realms/acme/email")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("host", "")
						.param("port", "587")
						.param("fromAddress", "invalid-email"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Invalid email provider settings. Check required fields, region/domain, port (1-65535), and from address.")));

		assertThat(realmSmtpService.findByRealmId(acmeRealm.id())).isEmpty();
	}

	@Test
	void savesPlainUnauthenticatedSmtpWithSingleLabelHost() throws Exception {
		Cookie adminSession = loginAsMasterAdmin();

		mockMvc.perform(post("/admin/realms/acme/email")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("providerType", "SMTP")
						.param("host", "mailpit")
						.param("port", "1025")
						.param("username", "")
						.param("password", "")
						.param("fromAddress", "noreply@warden.local")
						.param("fromName", "Warden Local"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("SMTP settings saved.")));

		RealmSmtpSettings loaded = realmSmtpService.getOrDefaults(acmeRealm.id());
		assertThat(loaded.enabled()).isTrue();
		assertThat(loaded.host()).isEqualTo("mailpit");
		assertThat(loaded.port()).isEqualTo(1025);
		assertThat(loaded.username()).isNull();
		assertThat(loaded.hasPassword()).isFalse();
		assertThat(loaded.starttlsEnabled()).isFalse();
		assertThat(loaded.sslEnabled()).isFalse();
	}

	@Test
	void sendsTestEmailAndRecordsAuditLog() throws Exception {
		Cookie adminSession = loginAsMasterAdmin();
		doNothing().when(emailSender).send(eq(acmeRealm.id()), eq("ops@acme.test"), anyString(), anyString(), anyString());

		mockMvc.perform(post("/admin/realms/acme/email/test")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("recipient", "ops@acme.test"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Test email sent to ops@acme.test.")));

		verify(emailSender).send(eq(acmeRealm.id()), eq("ops@acme.test"), contains("acme"), anyString(), anyString());

		List<AuditLog> testLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.SMTP_TEST_EMAIL_SENT.name(), 0, 10)
				.items();
		assertThat(testLogs).hasSize(1);
		assertThat(testLogs.getFirst().details()).isEqualTo("ops@acme.test");

		// Invalid recipient returns 422
		mockMvc.perform(post("/admin/realms/acme/email/test")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("recipient", "not-an-email"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("valid recipient email")));

		// Delivery failure returns 422 with alert
		doThrow(new EmailDeliveryException("SMTP failed"))
				.when(emailSender).send(eq(acmeRealm.id()), eq("fail@acme.test"), anyString(), anyString(), anyString());

		mockMvc.perform(post("/admin/realms/acme/email/test")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("recipient", "fail@acme.test"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Failed to send test email.")));
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
