package com.yigitucun.warden.invitation.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.invitation.domain.UserInvitation;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.invitation.infrastructure.UserInvitationRepository;
import com.yigitucun.warden.invitation.infrastructure.UserInvitationRepository.InvitationRoleRef;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserIdentifierNormalizer;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Component
class InvitationSupport {

	static final int DEFAULT_TTL_SECONDS = 604_800;
	static final int RAW_TOKEN_BYTES = 32;
	static final int MAX_INVITER_NAME_LENGTH = 255;
	static final int MAX_USERNAME_LENGTH = 64;
	static final String TARGET_TYPE = "USER_INVITATION";

	private final UserInvitationRepository repository;

	InvitationSupport(UserInvitationRepository repository) {
		this.repository = repository;
	}

	List<UserInvitationView> toViews(UUID realmId, List<UserInvitation> rows, Instant now) {
		if (rows.isEmpty()) {
			return List.of();
		}
		List<UUID> realmInvitationIds = new ArrayList<>();
		List<UUID> orgInvitationIds = new ArrayList<>();
		for (UserInvitation row : rows) {
			if (row.isOrganizationInvitation()) {
				orgInvitationIds.add(row.id());
			}
			else {
				realmInvitationIds.add(row.id());
			}
		}

		Map<UUID, List<InvitationRoleRef>> realmRolesByInv = realmInvitationIds.isEmpty()
				? Map.of()
				: this.repository.findRolesByInvitationIds(realmId, realmInvitationIds);
		Map<UUID, List<InvitationRoleRef>> orgRolesByInv = orgInvitationIds.isEmpty()
				? Map.of()
				: this.repository.findOrgRolesByInvitationIds(realmId, orgInvitationIds);

		List<UserInvitationView> views = new ArrayList<>(rows.size());
		for (UserInvitation row : rows) {
			List<InvitationRoleRef> refs = row.isOrganizationInvitation()
					? orgRolesByInv.getOrDefault(row.id(), List.of())
					: realmRolesByInv.getOrDefault(row.id(), List.of());
			List<UUID> roleIds = refs.stream().map(InvitationRoleRef::roleId).toList();
			List<String> roleNames = refs.stream().map(InvitationRoleRef::roleName).toList();
			views.add(UserInvitationView.from(row, roleIds, roleNames, now));
		}
		return List.copyOf(views);
	}

	static TransactionOperations createReadTx(@Nullable PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate readTemplate = new TransactionTemplate(transactionManager);
		readTemplate.setReadOnly(true);
		return readTemplate;
	}

	static TransactionOperations createWriteTx(@Nullable PlatformTransactionManager transactionManager) {
		return transactionManager != null
				? new TransactionTemplate(transactionManager)
				: TransactionOperations.withoutTransaction();
	}

	static String sha256Hex(String rawToken) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(hash);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm not available", ex);
		}
	}

	static String suggestUsername(String email) {
		String trimmed = UserIdentifierNormalizer.normalizeEmail(email);
		if (trimmed == null) {
			return "";
		}
		int atIndex = trimmed.indexOf('@');
		String localPart = atIndex > 0 ? trimmed.substring(0, atIndex) : trimmed;
		int plusIndex = localPart.indexOf('+');
		if (plusIndex > 0) {
			localPart = localPart.substring(0, plusIndex);
		}
		String sanitized = localPart
				.replaceAll("[^a-z0-9._-]", ".")
				.replaceAll("[._-]{2,}", ".")
				.replaceAll("^[._-]+", "")
				.replaceAll("[._-]+$", "");
		if (sanitized.length() > MAX_USERNAME_LENGTH) {
			sanitized = sanitized.substring(0, MAX_USERNAME_LENGTH).replaceAll("[._-]+$", "");
		}
		return sanitized.isEmpty() ? "user" : sanitized;
	}

	static void validateUsableInvitation(UserInvitation invitation, Instant now) {
		if (invitation.isAccepted()) {
			throw new InvalidInvitationTokenException("Invitation has already been accepted");
		}
		if (invitation.isRevoked()) {
			throw new InvalidInvitationTokenException("Invitation has been revoked");
		}
		if (invitation.isExpired(now)) {
			throw new InvalidInvitationTokenException("Invitation has expired");
		}
	}

	static String hashRawTokenOrThrow(String rawToken) {
		if (rawToken == null || rawToken.isBlank()) {
			throw new InvalidInvitationTokenException("Invitation token is missing");
		}
		return sha256Hex(rawToken.trim());
	}

	static String normalizeAndValidateEmail(String email) {
		String normalized = UserIdentifierNormalizer.normalizeEmail(email);
		if (normalized == null) {
			throw new IllegalArgumentException("Email address is required");
		}
		if (!RealmSmtpService.isValidEmail(normalized)) {
			throw new IllegalArgumentException("Email must be a valid email address");
		}
		return normalized;
	}

	static String generateRawToken(SecureRandom secureRandom) {
		byte[] bytes = new byte[RAW_TOKEN_BYTES];
		secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	static Instant now(Clock clock) {
		return Instant.now(clock).truncatedTo(ChronoUnit.MICROS);
	}

	static void requireRealm(Realm realm) {
		if (realm == null || realm.id() == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
	}

	static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	static void requireOrgId(UUID orgId) {
		if (orgId == null) {
			throw new IllegalArgumentException("Organization ID must not be null");
		}
	}

	static OrganizationLookup requireOrganizationLookup(@Nullable OrganizationLookup organizationLookup) {
		if (organizationLookup == null) {
			throw new IllegalStateException("OrganizationLookup is not configured");
		}
		return organizationLookup;
	}

	static String trimToNull(String value, int maxLength) {
		if (value == null || value.isBlank()) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.length() > maxLength ? trimmed.substring(0, maxLength) : trimmed;
	}

	static String nonBlankOr(String preferred, String fallback) {
		if (preferred != null && !preferred.isBlank()) {
			return preferred.trim();
		}
		return fallback != null ? fallback.trim() : "";
	}

}
