package com.yigitucun.warden.passkey.application;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.mfa.application.TotpSetupData;
import com.yigitucun.warden.passkey.TestSoftwareAuthenticator;
import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;
import com.yigitucun.warden.passkey.domain.UserPasskey;
import com.yigitucun.warden.passkey.infrastructure.UserPasskeyHandleRepository;
import com.yigitucun.warden.passkey.infrastructure.UserPasskeyRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PasskeyServiceTest extends AbstractIntegrationTest {

	private static final String DEFAULT_RP_ID = "localhost";
	private static final String DEFAULT_ORIGIN = "http://localhost:8080";

	@Autowired
	private PasskeyService passkeyService;

	@Autowired
	private UserPasskeyRepository passkeyRepository;

	@Autowired
	private UserPasskeyHandleRepository handleRepository;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private TotpMfaService totpMfaService;

	@Autowired
	private TotpService totpService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private User bob;

	@BeforeEach
	void setUp() {
		cleanupPasskeyTables();
		this.acmeRealm = this.realmService.create("pk-acme-" + shortId(), "Acme Passkeys");
		this.globexRealm = this.realmService.create("pk-globex-" + shortId(), "Globex Passkeys");
		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.bob = this.userService.create(this.globexRealm.id(), "bob", "bob@globex.test", "Bob", "Jones");
	}

	@AfterEach
	void tearDown() {
		cleanupPasskeyTables();
		if (this.acmeRealm != null) {
			this.jdbcClient.sql("DELETE FROM user_roles WHERE realm_id = :r").param("r", this.acmeRealm.id()).update();
			this.jdbcClient.sql("DELETE FROM roles WHERE realm_id = :r").param("r", this.acmeRealm.id()).update();
			this.userService.findAllByRealm(this.acmeRealm.id())
					.forEach(u -> this.userService.delete(this.acmeRealm.id(), u.id()));
		}
		if (this.globexRealm != null && this.bob != null) {
			this.userService.findById(this.globexRealm.id(), this.bob.id())
					.ifPresent(u -> this.userService.delete(this.globexRealm.id(), u.id()));
		}
		if (this.acmeRealm != null) {
			this.realmService.findById(this.acmeRealm.id()).ifPresent(r -> this.realmService.delete(r.id()));
		}
		if (this.globexRealm != null) {
			this.realmService.findById(this.globexRealm.id()).ifPresent(r -> this.realmService.delete(r.id()));
		}
	}

	@Test
	void happyPathRegistrationAndAuthenticationWithZeroAndIncrementingSignCounts() {
		TestSoftwareAuthenticator syncedAuthenticator = new TestSoftwareAuthenticator(
				UUID.fromString("11111111-2222-3333-4444-555555555555"),
				List.of("internal", "hybrid"),
				true,
				true,
				0L
		);

		PasskeyRegistrationStart regStart = this.passkeyService.beginRegistration(this.acmeRealm, this.alice);
		assertThat(regStart.rpId()).isEqualTo(DEFAULT_RP_ID);
		assertThat(regStart.attestation()).isEqualTo("none");
		assertThat(regStart.userVerification()).isEqualTo("preferred");
		assertThat(regStart.excludeCredentialIds()).isEmpty();
		assertThat(regStart.pendingChallenge().userVerificationRequired()).isFalse();

		String regJson = syncedAuthenticator.createRegistrationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, regStart.challengeBase64Url(), true);
		UserPasskey saved = this.passkeyService.completeRegistration(
				this.acmeRealm, this.alice, regStart.pendingChallenge(), regJson, "MacBook Touch ID");

		assertThat(saved.id()).isNotNull();
		assertThat(saved.realmId()).isEqualTo(this.acmeRealm.id());
		assertThat(saved.userId()).isEqualTo(this.alice.id());
		assertThat(saved.label()).isEqualTo("MacBook Touch ID");
		assertThat(saved.signCount()).isEqualTo(0L);
		assertThat(saved.backupEligible()).isTrue();
		assertThat(saved.backupState()).isTrue();
		assertThat(saved.uvInitialized()).isTrue();
		assertThat(saved.transports()).containsExactlyInAnyOrder("internal", "hybrid");

		// Second registration should include the first credential in excludeCredentials
		PasskeyRegistrationStart regStart2 = this.passkeyService.beginRegistration(this.acmeRealm, this.alice);
		assertThat(regStart2.excludeCredentialIds()).containsExactly(syncedAuthenticator.credentialIdBase64Url());

		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();

		// Synced passkey: 0 -> 0 sign_count is allowed
		PasskeyAuthenticationStart authStart1 = this.passkeyService.beginAuthentication(this.acmeRealm, null);
		String authJson1 = syncedAuthenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, authStart1.challengeBase64Url(), storedHandle, true, 0L);
		PasskeyAuthenticationResult result1 = this.passkeyService.completeAuthentication(
				this.acmeRealm, authStart1.pendingChallenge(), authJson1);

		assertThat(result1.user().id()).isEqualTo(this.alice.id());
		assertThat(result1.uvVerified()).isTrue();
		assertThat(result1.passkey().signCount()).isEqualTo(0L);
		assertThat(result1.passkey().lastUsedAt()).isNotNull();

		// Incrementing sign_count: 0 -> 1 -> 5
		PasskeyAuthenticationStart authStart2 = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		String authJson2 = syncedAuthenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, authStart2.challengeBase64Url(), storedHandle, true, 1L);
		PasskeyAuthenticationResult result2 = this.passkeyService.completeAuthentication(
				this.acmeRealm, authStart2.pendingChallenge(), authJson2);
		assertThat(result2.passkey().signCount()).isEqualTo(1L);

		PasskeyAuthenticationStart authStart3 = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		String authJson3 = syncedAuthenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, authStart3.challengeBase64Url(), storedHandle, true, 5L);
		PasskeyAuthenticationResult result3 = this.passkeyService.completeAuthentication(
				this.acmeRealm, authStart3.pendingChallenge(), authJson3);
		assertThat(result3.passkey().signCount()).isEqualTo(5L);

		UserPasskey reloaded = this.passkeyRepository.findByRealmIdAndId(this.acmeRealm.id(), saved.id()).orElseThrow();
		assertThat(reloaded.signCount()).isEqualTo(5L);
		assertThat(reloaded.lastUsedAt()).isNotNull();
	}

	@Test
	void rejectsExpiredWrongAndReplayedChallenges() {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		registerPasskey(this.acmeRealm, this.alice, authenticator, true, "Key 1");

		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();

		// 1. Expired challenge
		byte[] rawChallenge = new byte[32];
		new SecureRandom().nextBytes(rawChallenge);
		PendingPasskeyChallenge expiredChallenge = PendingPasskeyChallenge.forAuthentication(
				rawChallenge,
				this.acmeRealm.id(),
				this.alice.id(),
				Instant.now().minusSeconds(600),
				false
		);
		String expiredAuthJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, expiredChallenge.challengeBase64Url(), storedHandle, true, 1L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, expiredChallenge, expiredAuthJson))
				.isInstanceOf(PasskeyVerificationException.class)
				.hasMessageContaining("expired");

		// 2. Wrong challenge signed by authenticator
		PasskeyAuthenticationStart wrongStart = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		byte[] otherBytes = new byte[32];
		new SecureRandom().nextBytes(otherBytes);
		String wrongChallengeB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(otherBytes);
		String wrongChallengeJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, wrongChallengeB64, storedHandle, true, 1L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, wrongStart.pendingChallenge(), wrongChallengeJson))
				.isInstanceOf(PasskeyVerificationException.class);

		// 3. Replay of the same PendingPasskeyChallenge
		PasskeyAuthenticationStart replayStart = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		String validJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, replayStart.challengeBase64Url(), storedHandle, true, 1L);
		this.passkeyService.completeAuthentication(this.acmeRealm, replayStart.pendingChallenge(), validJson);

		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, replayStart.pendingChallenge(), validJson))
				.isInstanceOf(PasskeyVerificationException.class)
				.hasMessageContaining("already been used");
	}

	@Test
	void rejectsWrongOriginAndWrongRpIdHash() {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();

		// Wrong origin on registration
		PasskeyRegistrationStart regStart = this.passkeyService.beginRegistration(this.acmeRealm, this.alice);
		String wrongOriginReg = authenticator.createRegistrationResponseJson(
				DEFAULT_RP_ID, "https://evil.example.com", regStart.challengeBase64Url(), true);
		assertThatThrownBy(() -> this.passkeyService.completeRegistration(
				this.acmeRealm, this.alice, regStart.pendingChallenge(), wrongOriginReg, "Evil"))
				.isInstanceOf(PasskeyVerificationException.class);

		// Valid registration, then wrong origin & wrong rpIdHash on authentication
		registerPasskey(this.acmeRealm, this.alice, authenticator, true, "Legit");
		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();

		PasskeyAuthenticationStart authWrongOrigin = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		String wrongOriginAuthJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, "http://localhost:9999", authWrongOrigin.challengeBase64Url(), storedHandle, true, 1L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, authWrongOrigin.pendingChallenge(), wrongOriginAuthJson))
				.isInstanceOf(PasskeyVerificationException.class);

		PasskeyAuthenticationStart authWrongRpId = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		String wrongRpIdAuthJson = authenticator.createAuthenticationResponseJson(
				"evil.example.com", DEFAULT_ORIGIN, authWrongRpId.challengeBase64Url(), storedHandle, true, 1L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, authWrongRpId.pendingChallenge(), wrongRpIdAuthJson))
				.isInstanceOf(PasskeyVerificationException.class);
	}

	@Test
	void rejectsUserHandleMismatch() {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		registerPasskey(this.acmeRealm, this.alice, authenticator, true, "Key");

		byte[] forgedHandle = new byte[32];
		new SecureRandom().nextBytes(forgedHandle);

		PasskeyAuthenticationStart authStart = this.passkeyService.beginAuthentication(this.acmeRealm, null);
		String authJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, authStart.challengeBase64Url(), forgedHandle, true, 1L);

		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, authStart.pendingChallenge(), authJson))
				.isInstanceOf(PasskeyVerificationException.class)
				.hasMessageContaining("user handle");
	}

	@Test
	void rejectsClonedAuthenticatorWhenSignCountDoesNotIncrease() {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator(
				UUID.randomUUID(), List.of("usb"), false, false, 10L);
		registerPasskey(this.acmeRealm, this.alice, authenticator, true, "Hardware Key");

		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();

		// Equal sign count (10 -> 10) must be rejected
		PasskeyAuthenticationStart authSame = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		String sameCountJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, authSame.challengeBase64Url(), storedHandle, true, 10L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, authSame.pendingChallenge(), sameCountJson))
				.isInstanceOf(PasskeyVerificationException.class);

		// Lower sign count (10 -> 7) must be rejected
		PasskeyAuthenticationStart authLower = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		String lowerCountJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, authLower.challengeBase64Url(), storedHandle, true, 7L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, authLower.pendingChallenge(), lowerCountJson))
				.isInstanceOf(PasskeyVerificationException.class);

		// Higher sign count (10 -> 11) succeeds
		PasskeyAuthenticationStart authHigher = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		String higherCountJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, authHigher.challengeBase64Url(), storedHandle, true, 11L);
		PasskeyAuthenticationResult ok = this.passkeyService.completeAuthentication(
				this.acmeRealm, authHigher.pendingChallenge(), higherCountJson);
		assertThat(ok.passkey().signCount()).isEqualTo(11L);
	}

	@Test
	void rejectsDisabledAndLockedUsers() {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		registerPasskey(this.acmeRealm, this.alice, authenticator, true, "Key");

		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();

		// Disabled user
		this.userService.setEnabled(this.acmeRealm.id(), this.alice.id(), false);
		PasskeyAuthenticationStart authDisabled = this.passkeyService.beginAuthentication(this.acmeRealm, null);
		String disabledJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, authDisabled.challengeBase64Url(), storedHandle, true, 1L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, authDisabled.pendingChallenge(), disabledJson))
				.isInstanceOf(PasskeyVerificationException.class)
				.hasMessageContaining("disabled");

		// Re-enable, then lock user
		this.userService.setEnabled(this.acmeRealm.id(), this.alice.id(), true);
		this.userService.recordFailedLogin(this.acmeRealm.id(), this.alice.id(), 1, 900);
		PasskeyAuthenticationStart authLocked = this.passkeyService.beginAuthentication(this.acmeRealm, null);
		String lockedJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, authLocked.challengeBase64Url(), storedHandle, true, 1L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.acmeRealm, authLocked.pendingChallenge(), lockedJson))
				.isInstanceOf(PasskeyVerificationException.class)
				.hasMessageContaining("locked");
	}

	@Test
	void enforcesCrossRealmIsolation() {
		TestSoftwareAuthenticator aliceAuth = new TestSoftwareAuthenticator();
		UserPasskey aliceKey = registerPasskey(this.acmeRealm, this.alice, aliceAuth, true, "Alice Key");

		byte[] aliceHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();

		// Globex authentication cannot resolve Acme credential
		PasskeyAuthenticationStart globexAuthStart = this.passkeyService.beginAuthentication(this.globexRealm, null);
		String aliceAssertion = aliceAuth.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, globexAuthStart.challengeBase64Url(), aliceHandle, true, 1L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.globexRealm, globexAuthStart.pendingChallenge(), aliceAssertion))
				.isInstanceOf(PasskeyVerificationException.class);

		// Acme challenge cannot be completed in Globex realm
		PasskeyAuthenticationStart acmeAuthStart = this.passkeyService.beginAuthentication(this.acmeRealm, null);
		String crossRealmAssertion = aliceAuth.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, acmeAuthStart.challengeBase64Url(), aliceHandle, true, 1L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				this.globexRealm, acmeAuthStart.pendingChallenge(), crossRealmAssertion))
				.isInstanceOf(PasskeyVerificationException.class)
				.hasMessageContaining("realm");

		// Globex cannot delete Acme passkey
		assertThatThrownBy(() -> this.passkeyService.removePasskey(this.globexRealm, this.alice.id(), aliceKey.id()))
				.isInstanceOf(PasskeyNotFoundException.class);
	}

	@Test
	void enforcesLastMfaProtectionWhenRealmRequiresMfa() {
		Realm mfaRealm = this.realmService.updateSecurityPolicy(
				this.acmeRealm.id(),
				this.acmeRealm.passwordMinLength(),
				this.acmeRealm.passwordRequireUppercase(),
				this.acmeRealm.passwordRequireLowercase(),
				this.acmeRealm.passwordRequireDigit(),
				this.acmeRealm.passwordRequireSpecial(),
				this.acmeRealm.bruteForceEnabled(),
				this.acmeRealm.maxLoginFailures(),
				this.acmeRealm.lockoutDurationSeconds(),
				true
		);

		TestSoftwareAuthenticator auth1 = new TestSoftwareAuthenticator();
		UserPasskey key1 = registerPasskey(mfaRealm, this.alice, auth1, true, "Primary Key");

		// Removing the last passkey while mfaRequired=true and TOTP is not enabled must fail
		assertThatThrownBy(() -> this.passkeyService.removePasskey(mfaRealm, this.alice.id(), key1.id()))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("last passkey");

		// Adding a second passkey allows removing the first, but not the remaining last one
		TestSoftwareAuthenticator auth2 = new TestSoftwareAuthenticator();
		UserPasskey key2 = registerPasskey(mfaRealm, this.alice, auth2, true, "Backup Key");
		this.passkeyService.removePasskey(mfaRealm, this.alice.id(), key1.id());
		assertThat(this.passkeyService.listPasskeys(mfaRealm.id(), this.alice.id())).hasSize(1);

		assertThatThrownBy(() -> this.passkeyService.removePasskey(mfaRealm, this.alice.id(), key2.id()))
				.isInstanceOf(IllegalStateException.class);

		// Once TOTP is enabled, removing the last passkey is allowed
		TotpSetupData setup = this.totpMfaService.beginEnrollment(mfaRealm, this.alice);
		String code = this.totpService.generateCurrentCode(setup.base32Secret(), Instant.now());
		this.totpMfaService.confirmEnrollment(mfaRealm.id(), this.alice.id(), code);

		this.passkeyService.removePasskey(mfaRealm, this.alice.id(), key2.id());
		assertThat(this.passkeyService.listPasskeys(mfaRealm.id(), this.alice.id())).isEmpty();
	}

	@Test
	void allowsRemovingLastPasskeyUnderRequiredPolicyWhenEmailMfaIsEnrolled() {
		Realm emailMfaRealm = this.realmService.updateEmailMfaConfig(
				this.acmeRealm.id(), true, Realm.DEFAULT_EMAIL_MFA_CODE_LENGTH, Realm.DEFAULT_EMAIL_MFA_CODE_LIFETIME_MINUTES);
		emailMfaRealm = this.realmService.updateMfaPolicy(emailMfaRealm.id(), MfaPolicy.ALWAYS);

		TestSoftwareAuthenticator auth = new TestSoftwareAuthenticator();
		UserPasskey onlyKey = registerPasskey(emailMfaRealm, this.alice, auth, true, "Only Passkey");

		// Without TOTP and without Email MFA, deleting the last passkey must fail
		Realm enforcedRealm = emailMfaRealm;
		assertThatThrownBy(() -> this.passkeyService.removePasskey(enforcedRealm, this.alice.id(), onlyKey.id()))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("last passkey");

		// Enroll usable Email MFA (verified email + user emailMfaEnabled=true)
		this.userService.setEmailVerified(emailMfaRealm.id(), this.alice.id(), true);
		this.userService.setEmailMfaEnabled(emailMfaRealm.id(), this.alice.id(), true);

		// Now removing the last passkey succeeds because Email MFA remains active
		this.passkeyService.removePasskey(emailMfaRealm, this.alice.id(), onlyKey.id());
		assertThat(this.passkeyService.listPasskeys(emailMfaRealm.id(), this.alice.id())).isEmpty();
	}

	@Test
	void enforcesAdminsOnlyMfaPolicyOnPasskeyRemoval() {
		Realm adminsOnlyRealm = this.realmService.updateEmailMfaConfig(
				this.acmeRealm.id(), true, Realm.DEFAULT_EMAIL_MFA_CODE_LENGTH, Realm.DEFAULT_EMAIL_MFA_CODE_LIFETIME_MINUTES);
		adminsOnlyRealm = this.realmService.updateMfaPolicy(adminsOnlyRealm.id(), MfaPolicy.ADMINS_ONLY);

		// Non-admin user (alice) CAN delete her last passkey even with no other MFA factor
		TestSoftwareAuthenticator aliceAuth = new TestSoftwareAuthenticator();
		UserPasskey aliceKey = registerPasskey(adminsOnlyRealm, this.alice, aliceAuth, true, "Alice Key");
		this.passkeyService.removePasskey(adminsOnlyRealm, this.alice.id(), aliceKey.id());
		assertThat(this.passkeyService.listPasskeys(adminsOnlyRealm.id(), this.alice.id())).isEmpty();

		// Admin user with NO other MFA factor CANNOT delete their last passkey
		Role adminRole = this.roleService.getOrCreate(adminsOnlyRealm.id(), Role.ADMIN_ROLE_NAME, "Realm Admin");
		User realmAdmin = this.userService.create(adminsOnlyRealm.id(), "radmin", "radmin@acme.test", "Realm", "Admin");
		this.roleService.assignRoleToUser(adminsOnlyRealm.id(), realmAdmin.id(), adminRole.id());

		TestSoftwareAuthenticator adminAuth = new TestSoftwareAuthenticator();
		UserPasskey adminKey = registerPasskey(adminsOnlyRealm, realmAdmin, adminAuth, true, "Admin Key");
		Realm enforcedAdminsOnly = adminsOnlyRealm;
		assertThatThrownBy(() -> this.passkeyService.removePasskey(enforcedAdminsOnly, realmAdmin.id(), adminKey.id()))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("last passkey");

		// Admin user WITH Email MFA enrolled CAN delete their last passkey
		this.userService.setEmailVerified(adminsOnlyRealm.id(), realmAdmin.id(), true);
		this.userService.setEmailMfaEnabled(adminsOnlyRealm.id(), realmAdmin.id(), true);
		this.passkeyService.removePasskey(adminsOnlyRealm, realmAdmin.id(), adminKey.id());
		assertThat(this.passkeyService.listPasskeys(adminsOnlyRealm.id(), realmAdmin.id())).isEmpty();
	}

	@Test
	void distinguishesUvTrueAndUvFalseAndEnforcesUvWhenMfaRequired() {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		registerPasskey(this.acmeRealm, this.alice, authenticator, false, "Security Key");

		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow()
				.userHandle();

		// When mfaRequired=false, UV=false succeeds and reports uvVerified=false
		PasskeyAuthenticationStart startNoUv = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		assertThat(startNoUv.userVerification()).isEqualTo("preferred");
		String noUvJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, startNoUv.challengeBase64Url(), storedHandle, false, 1L);
		PasskeyAuthenticationResult noUvResult = this.passkeyService.completeAuthentication(
				this.acmeRealm, startNoUv.pendingChallenge(), noUvJson);
		assertThat(noUvResult.uvVerified()).isFalse();

		// UV=true succeeds and reports uvVerified=true
		PasskeyAuthenticationStart startUv = this.passkeyService.beginAuthentication(this.acmeRealm, this.alice);
		String uvJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, startUv.challengeBase64Url(), storedHandle, true, 2L);
		PasskeyAuthenticationResult uvResult = this.passkeyService.completeAuthentication(
				this.acmeRealm, startUv.pendingChallenge(), uvJson);
		assertThat(uvResult.uvVerified()).isTrue();

		// When mfaRequired=true, UV=false is rejected and UV=true succeeds
		Realm mfaRealm = this.realmService.updateSecurityPolicy(
				this.acmeRealm.id(),
				this.acmeRealm.passwordMinLength(),
				this.acmeRealm.passwordRequireUppercase(),
				this.acmeRealm.passwordRequireLowercase(),
				this.acmeRealm.passwordRequireDigit(),
				this.acmeRealm.passwordRequireSpecial(),
				this.acmeRealm.bruteForceEnabled(),
				this.acmeRealm.maxLoginFailures(),
				this.acmeRealm.lockoutDurationSeconds(),
				true
		);

		PasskeyAuthenticationStart mfaStartReject = this.passkeyService.beginAuthentication(mfaRealm, this.alice);
		assertThat(mfaStartReject.userVerification()).isEqualTo("required");
		assertThat(mfaStartReject.pendingChallenge().userVerificationRequired()).isTrue();
		String mfaNoUvJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, mfaStartReject.challengeBase64Url(), storedHandle, false, 3L);
		assertThatThrownBy(() -> this.passkeyService.completeAuthentication(
				mfaRealm, mfaStartReject.pendingChallenge(), mfaNoUvJson))
				.isInstanceOf(PasskeyVerificationException.class);

		PasskeyAuthenticationStart mfaStartAccept = this.passkeyService.beginAuthentication(mfaRealm, this.alice);
		String mfaUvJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, mfaStartAccept.challengeBase64Url(), storedHandle, true, 3L);
		PasskeyAuthenticationResult mfaUvResult = this.passkeyService.completeAuthentication(
				mfaRealm, mfaStartAccept.pendingChallenge(), mfaUvJson);
		assertThat(mfaUvResult.uvVerified()).isTrue();
	}

	@Test
	void pendingPasskeyChallengeRoundTripsThroughJavaSerialization() throws Exception {
		PasskeyRegistrationStart start = this.passkeyService.beginRegistration(this.acmeRealm, this.alice);
		PendingPasskeyChallenge original = start.pendingChallenge();

		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
			oos.writeObject(original);
		}
		PendingPasskeyChallenge restored;
		try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(baos.toByteArray()))) {
			restored = (PendingPasskeyChallenge) ois.readObject();
		}

		assertThat(restored.challenge()).isEqualTo(original.challenge());
		assertThat(restored.realmId()).isEqualTo(original.realmId());
		assertThat(restored.userId()).isEqualTo(original.userId());
		assertThat(restored.expiresAt()).isEqualTo(original.expiresAt());
		assertThat(restored.userVerificationRequired()).isEqualTo(original.userVerificationRequired());
		assertThat(restored.isRegistration()).isTrue();
	}

	private UserPasskey registerPasskey(
			Realm realm,
			User user,
			TestSoftwareAuthenticator authenticator,
			boolean userVerified,
			String label
	) {
		PasskeyRegistrationStart start = this.passkeyService.beginRegistration(realm, user);
		String responseJson = authenticator.createRegistrationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, start.challengeBase64Url(), userVerified);
		return this.passkeyService.completeRegistration(
				realm, user, start.pendingChallenge(), responseJson, label);
	}

	private void cleanupPasskeyTables() {
		this.jdbcClient.sql("DELETE FROM user_passkeys").update();
		this.jdbcClient.sql("DELETE FROM user_passkey_handles").update();
		this.jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		this.jdbcClient.sql("DELETE FROM user_totp_credentials").update();
	}

	private static String shortId() {
		return UUID.randomUUID().toString().substring(0, 8);
	}

}
