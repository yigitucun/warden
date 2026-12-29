package com.yigitucun.warden.credential;

import java.time.Duration;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordReuseException;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.recovery.application.PasswordRecoveryService;
import com.yigitucun.warden.token.application.ActionTokenService;
import com.yigitucun.warden.token.application.IssuedActionToken;
import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class PasswordHistoryIntegrationTest extends AbstractIntegrationTest {

	private static final String P1 = "Password-One-111!";
	private static final String P2 = "Password-Two-222!";
	private static final String P3 = "Password-Three-333!";
	private static final String P4 = "Password-Four-444!";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private ActionTokenService actionTokenService;

	@Autowired
	private PasswordRecoveryService passwordRecoveryService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm realm;
	private Realm otherRealm;
	private User alice;
	private User otherAlice;

	@BeforeEach
	void setUp() {
		realm = realmService.create("pw-hist", "Password History");
		otherRealm = realmService.create("pw-hist-other", "Other Realm");

		alice = userService.create(realm.id(), "alice", "alice@pwhist.test", "Alice", "Hist");
		otherAlice = userService.create(otherRealm.id(), "alice", "alice@other.test", "Alice", "Other");
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_password_history").update();
		jdbcClient.sql("DELETE FROM user_action_tokens").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		for (Realm r : realmService.findAll()) {
			if (!r.isMaster()) {
				userService.findAllByRealm(r.id())
						.forEach(user -> userService.delete(r.id(), user.id()));
				realmService.delete(r.id());
			}
		}
	}

	@Test
	void zeroHistoryCountLeavesBehaviorUnchanged() {
		credentialService.setPassword(realm.id(), alice.id(), P1);
		credentialService.setPassword(realm.id(), alice.id(), P2);

		assertThatCode(() -> credentialService.assertPasswordNotReused(realm.id(), alice.id(), P1))
				.doesNotThrowAnyException();
		Integer rows = jdbcClient.sql("SELECT COUNT(*) FROM user_password_history WHERE realm_id = :r AND user_id = :u")
				.param("r", realm.id())
				.param("u", alice.id())
				.query(Integer.class)
				.single();
		assertThat(rows).isZero();
	}

	@Test
	void enforcesCurrentAndLastNPasswordsAndAllowsReusingAfterWindowRollover() throws Exception {
		realm = realmService.updatePasswordHistoryCount(realm.id(), 2);

		// Create P1 -> change to P2 (history=[P1]) -> change to P3 (history=[P2, P1])
		credentialService.setPassword(realm.id(), alice.id(), P1);
		credentialService.setPassword(realm.id(), alice.id(), P2);
		credentialService.setPassword(realm.id(), alice.id(), P3);

		// Reject current (P3) and last 2 (P2, P1)
		assertThatThrownBy(() -> credentialService.assertPasswordNotReused(realm.id(), alice.id(), P3))
				.isInstanceOf(PasswordReuseException.class);
		assertThatThrownBy(() -> credentialService.assertPasswordNotReused(realm.id(), alice.id(), P2))
				.isInstanceOf(PasswordReuseException.class);
		assertThatThrownBy(() -> credentialService.assertPasswordNotReused(realm.id(), alice.id(), P1))
				.isInstanceOf(PasswordReuseException.class);

		// Self-service password change HTTP flow rejects reuse with 422
		MvcResult login = mockMvc.perform(post("/realms/pw-hist/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", P3))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie session = login.getResponse().getCookie("SESSION");
		assertThat(session).isNotNull();

		mockMvc.perform(post("/realms/pw-hist/account/password")
						.cookie(session)
						.with(csrf())
						.param("currentPassword", P3)
						.param("newPassword", P1)
						.param("confirmPassword", P1))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("cannot reuse your current password or any of your last 2 passwords")));

		// Forgot-password reset rejects reuse too
		IssuedActionToken resetToken = actionTokenService.issueToken(
				realm.id(), alice.id(), ActionTokenType.PASSWORD_RESET, Duration.ofMinutes(15));
		assertThatThrownBy(() -> passwordRecoveryService.completePasswordReset(
				realm, resetToken.rawToken(), P2, "127.0.0.1", "Test"))
				.isInstanceOf(PasswordReuseException.class);

		// Advance to P4 -> history becomes [P3, P2], pushing P1 out of the N=2 window
		credentialService.setPassword(realm.id(), alice.id(), P4);

		Integer storedCount = jdbcClient.sql(
				"SELECT COUNT(*) FROM user_password_history WHERE realm_id = :r AND user_id = :u")
				.param("r", realm.id())
				.param("u", alice.id())
				.query(Integer.class)
				.single();
		assertThat(storedCount).isEqualTo(2);

		assertThatThrownBy(() -> credentialService.assertPasswordNotReused(realm.id(), alice.id(), P4))
				.isInstanceOf(PasswordReuseException.class);
		assertThatThrownBy(() -> credentialService.assertPasswordNotReused(realm.id(), alice.id(), P3))
				.isInstanceOf(PasswordReuseException.class);
		assertThatThrownBy(() -> credentialService.assertPasswordNotReused(realm.id(), alice.id(), P2))
				.isInstanceOf(PasswordReuseException.class);
		assertThatCode(() -> credentialService.assertPasswordNotReused(realm.id(), alice.id(), P1))
				.doesNotThrowAnyException();

		// Other realm user with same username is completely isolated
		otherRealm = realmService.updatePasswordHistoryCount(otherRealm.id(), 2);
		credentialService.setPassword(otherRealm.id(), otherAlice.id(), P1);
		assertThatCode(() -> credentialService.assertPasswordNotReused(otherRealm.id(), otherAlice.id(), P3))
				.doesNotThrowAnyException();
		assertThatCode(() -> credentialService.assertPasswordNotReused(otherRealm.id(), otherAlice.id(), P2))
				.doesNotThrowAnyException();
	}

	@Test
	void passwordHistoryCountIsCappedAtSafeMax() {
		assertThatThrownBy(() -> realmService.updatePasswordHistoryCount(realm.id(), -1))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> realmService.updatePasswordHistoryCount(realm.id(), Realm.MAX_PASSWORD_HISTORY_COUNT + 1))
				.isInstanceOf(IllegalArgumentException.class);
	}

}
