package com.yigitucun.warden.userlifecycle.application;

import java.util.UUID;
import java.util.function.Consumer;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Unified user lifecycle orchestration service ensuring consistent, transactional
 * session/OAuth2/Back-Channel-Logout/trusted-device/credential cleanup across Admin UI,
 * Admin REST API, SCIM 2.0, and Bulk User Import without introducing cross-module cycles.
 */
@Service
public class UserLifecycleService {

	private final UserService userService;
	private final UserSessionService userSessionService;
	private final TrustedDeviceService trustedDeviceService;
	private final CredentialService credentialService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	public UserLifecycleService(
			UserService userService,
			UserSessionService userSessionService,
			TrustedDeviceService trustedDeviceService,
			CredentialService credentialService,
			@Nullable PlatformTransactionManager transactionManager
	) {
		this.userService = userService;
		this.userSessionService = userSessionService;
		this.trustedDeviceService = trustedDeviceService;
		this.credentialService = credentialService;
		if (transactionManager != null) {
			TransactionTemplate read = new TransactionTemplate(transactionManager);
			read.setReadOnly(true);
			this.readTx = read;
			this.writeTx = new TransactionTemplate(transactionManager);
		}
		else {
			this.readTx = TransactionOperations.withoutTransaction();
			this.writeTx = TransactionOperations.withoutTransaction();
		}
	}

	public record UserStatusChangeResult(User user, int revokedSessions) {
	}

	/**
	 * Atomically creates a user with an optional initial password and post-creation hook
	 * (such as audit logging). Password policy validation and Argon2id hashing run strictly
	 * outside any database transaction so hashing failures never leave an orphaned user and
	 * never hold a JDBC connection during CPU-intensive hashing.
	 */
	public User createUserWithOptionalPassword(
			UUID realmId,
			String username,
			@Nullable String email,
			@Nullable String firstName,
			@Nullable String lastName,
			@Nullable String rawPassword,
			@Nullable Consumer<User> postCreateAction
	) {
		String encodedPassword = (rawPassword != null && !rawPassword.isEmpty())
				? this.credentialService.encodeValidatedPassword(realmId, rawPassword)
				: null;

		User created = this.writeTx.execute(status -> {
			User saved = this.userService.create(realmId, username, email, firstName, lastName);
			if (encodedPassword != null) {
				this.credentialService.setEncodedPassword(realmId, saved.id(), encodedPassword);
			}
			if (postCreateAction != null) {
				postCreateAction.accept(saved);
			}
			return saved;
		});
		if (created == null) {
			throw new IllegalStateException("User creation transaction returned null");
		}
		return created;
	}

	/**
	 * Enables or disables a user within a transaction. Disabling immediately revokes all
	 * active HTTP sessions, OAuth2 authorizations, refresh token history, Back-Channel Logout
	 * deliveries, and trusted devices.
	 */
	@Transactional
	public UserStatusChangeResult setUserEnabled(UUID realmId, UUID userId, boolean enabled) {
		User updated = this.userService.setEnabled(realmId, userId, enabled);
		int revokedSessions = 0;
		if (!enabled) {
			revokedSessions = this.userSessionService.revokeAllUserSessions(realmId, updated.id());
			this.trustedDeviceService.revokeAllDevices(realmId, updated.id());
		}
		return new UserStatusChangeResult(updated, revokedSessions);
	}

	/**
	 * Permanently deletes a user using the canonical cleanup sequence inside a single transaction:
	 * <ol>
	 *   <li>Revoke all active user sessions, Spring Sessions, OAuth2 authorizations, refresh token
	 *       history, and enqueue Back-Channel Logout deliveries.</li>
	 *   <li>Revoke all trusted devices.</li>
	 *   <li>Delete all user credentials and password history.</li>
	 *   <li>Delete the user record.</li>
	 * </ol>
	 *
	 * @return number of active HTTP sessions revoked before deletion
	 */
	@Transactional
	public int deleteUser(UUID realmId, UUID userId) {
		int revokedSessions = this.userSessionService.revokeAllUserSessions(realmId, userId);
		this.trustedDeviceService.revokeAllDevices(realmId, userId);
		this.credentialService.deleteAllForUser(realmId, userId);
		this.userService.delete(realmId, userId);
		return revokedSessions;
	}

	/**
	 * Performs an administrative password reset: validates user existence and password policy
	 * and hashes the new password outside any DB transaction, then atomically persists the
	 * password credential and revokes all active sessions, OAuth2 tokens, and trusted devices.
	 */
	public void resetPasswordByAdmin(UUID realmId, UUID userId, String rawPassword) {
		resetPasswordByAdmin(realmId, userId, rawPassword, null);
	}

	public void resetPasswordByAdmin(
			UUID realmId,
			UUID userId,
			String rawPassword,
			@Nullable Runnable postResetAction
	) {
		this.readTx.executeWithoutResult(status -> this.userService.getById(realmId, userId));
		String encodedPassword = this.credentialService.encodeValidatedPassword(realmId, rawPassword);
		this.writeTx.executeWithoutResult(status -> {
			this.credentialService.setEncodedPassword(realmId, userId, encodedPassword);
			this.userSessionService.revokeAllUserSessions(realmId, userId);
			this.trustedDeviceService.revokeAllDevices(realmId, userId);
			if (postResetAction != null) {
				postResetAction.run();
			}
		});
	}

}
