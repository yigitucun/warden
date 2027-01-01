package com.yigitucun.warden.userimport.application;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.ImportedPasswordHashValidator;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserIdentifierNormalizer;
import com.yigitucun.warden.user.application.UserMetadataValidationException;
import com.yigitucun.warden.user.application.UserMetadataValidator;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.userlifecycle.application.UserLifecycleService;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.aot.hint.annotation.RegisterReflectionForBinding;

/**
 * Synchronous, realm-isolated bulk user import engine supporting JSON and CSV payloads,
 * hash-preserving credential import (Argon2id, BCrypt, PBKDF2-SHA256/512), dry-run previews,
 * and {@code SKIP} / {@code FAIL} / {@code UPSERT} conflict resolution modes.
 *
 * <p>No Argon2 hashing runs during import (plaintext passwords are strictly rejected), and
 * sensitive values ({@code passwordHash}, {@code privateMetadata}) are never echoed in errors or logs.
 */
@RegisterReflectionForBinding({
		BulkImportFormat.class,
		BulkImportConflictMode.class,
		BulkUserImportResult.class,
		BulkUserImportError.class
})
@Service
public class BulkUserImportService {

	private static final int MAX_USERNAME_LENGTH = 64;
	private static final int MAX_EMAIL_LENGTH = 254;
	private static final int MAX_NAME_LENGTH = 128;
	private static final Pattern USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$");
	private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@.]+(?:\\.[^\\s@.]+)+$");

	private final UserService userService;
	private final UserLifecycleService userLifecycleService;
	private final CredentialService credentialService;
	private final RoleService roleService;
	private final GroupService groupService;
	private final TransactionTemplate writeTx;

	public BulkUserImportService(
			UserService userService,
			UserLifecycleService userLifecycleService,
			CredentialService credentialService,
			RoleService roleService,
			GroupService groupService,
			PlatformTransactionManager transactionManager
	) {
		this.userService = userService;
		this.userLifecycleService = userLifecycleService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.groupService = groupService;
		this.writeTx = new TransactionTemplate(transactionManager);
	}

	public BulkUserImportResult importUsers(
			UUID realmId,
			BulkImportFormat format,
			byte[] payloadBytes,
			BulkImportConflictMode conflictMode,
			boolean dryRun
	) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (format == null) {
			throw new BulkUserImportValidationException("Import format must be JSON or CSV");
		}
		BulkImportConflictMode effectiveMode = conflictMode != null ? conflictMode : BulkImportConflictMode.SKIP;
		List<BulkUserImportRow> rawRows = BulkUserImportParser.parse(format, payloadBytes);
		return processRows(realmId, format, rawRows, effectiveMode, dryRun);
	}

	public BulkUserImportResult importUsers(
			UUID realmId,
			BulkImportFormat format,
			String payload,
			BulkImportConflictMode conflictMode,
			boolean dryRun
	) {
		if (payload == null) {
			throw new BulkUserImportValidationException("Import payload must not be empty");
		}
		return importUsers(realmId, format, payload.getBytes(java.nio.charset.StandardCharsets.UTF_8), conflictMode, dryRun);
	}

	private BulkUserImportResult processRows(
			UUID realmId,
			BulkImportFormat format,
			List<BulkUserImportRow> rawRows,
			BulkImportConflictMode conflictMode,
			boolean dryRun
	) {
		if (rawRows.isEmpty()) {
			return new BulkUserImportResult(dryRun, format, conflictMode, 0, 0, 0, 0, 0, List.of());
		}

		// Load target realm roles and groups once (strictly scoped to realmId).
		Map<String, Role> rolesByName = new HashMap<>();
		for (Role role : this.roleService.findAllByRealm(realmId)) {
			rolesByName.put(role.name(), role);
		}
		Map<String, Group> groupsByName = new HashMap<>();
		for (Group group : this.groupService.findAllByRealm(realmId)) {
			groupsByName.put(group.name(), group);
		}

		// Batch-load existing users in this realm matching any candidate username or email.
		Set<String> candidateUsernames = new HashSet<>();
		Set<String> candidateEmails = new HashSet<>();
		for (BulkUserImportRow row : rawRows) {
			String normalizedUsername = UserIdentifierNormalizer.normalizeUsername(row.username());
			if (normalizedUsername != null) {
				candidateUsernames.add(normalizedUsername);
			}
			String normalizedEmail = UserIdentifierNormalizer.normalizeEmail(row.email());
			if (normalizedEmail != null) {
				candidateEmails.add(normalizedEmail);
			}
		}
		Map<String, User> existingByUsername = new HashMap<>();
		Map<String, User> existingByEmail = new HashMap<>();
		for (User existing : this.userService.findByUsernamesOrEmails(realmId, candidateUsernames, candidateEmails)) {
			existingByUsername.put(existing.username(), existing);
			String existingEmail = UserIdentifierNormalizer.normalizeEmail(existing.email());
			if (existingEmail != null) {
				existingByEmail.put(existingEmail, existing);
			}
		}

		Set<String> seenUsernames = new HashSet<>();
		Set<String> seenEmails = new HashSet<>();
		List<PlannedAction> planned = new ArrayList<>(rawRows.size());
		List<BulkUserImportError> errors = new ArrayList<>();
		int skipped = 0;
		int failed = 0;

		for (BulkUserImportRow row : rawRows) {
			String identifier = safeIdentifier(row);
			if (row.parseErrorMessage() != null) {
				errors.add(new BulkUserImportError(
						row.rowNumber(), identifier,
						row.parseErrorField() != null ? row.parseErrorField() : "row",
						row.parseErrorMessage()));
				failed++;
				continue;
			}

			ValidatedRow validated = validateRow(row, rolesByName, groupsByName, errors);
			if (validated == null) {
				failed++;
				continue;
			}

			// Intra-batch duplicate checks
			boolean duplicateUsernameInBatch = seenUsernames.contains(validated.username());
			boolean duplicateEmailInBatch = validated.email() != null && seenEmails.contains(validated.email());
			if (duplicateUsernameInBatch || duplicateEmailInBatch) {
				String dupField = duplicateUsernameInBatch ? "username" : "email";
				String dupMessage = duplicateUsernameInBatch
						? "Duplicate username within import batch"
						: "Duplicate email within import batch";
				errors.add(new BulkUserImportError(row.rowNumber(), validated.username(), dupField, dupMessage));
				if (conflictMode == BulkImportConflictMode.SKIP) {
					skipped++;
				}
				else {
					failed++;
				}
				continue;
			}

			seenUsernames.add(validated.username());
			if (validated.email() != null) {
				seenEmails.add(validated.email());
			}

			// Existing DB conflict checks (strictly within target realmId)
			User existingByName = existingByUsername.get(validated.username());
			User existingByMail = validated.email() != null ? existingByEmail.get(validated.email()) : null;

			if (existingByName != null || existingByMail != null) {
				switch (conflictMode) {
					case SKIP -> {
						String field = existingByName != null ? "username" : "email";
						String msg = existingByName != null
								? "Skipped: username already exists in realm"
								: "Skipped: email already exists in realm";
						errors.add(new BulkUserImportError(row.rowNumber(), validated.username(), field, msg));
						skipped++;
					}
					case FAIL -> {
						String field = existingByName != null ? "username" : "email";
						String msg = existingByName != null
								? "Conflict: username already exists in realm"
								: "Conflict: email already exists in realm";
						errors.add(new BulkUserImportError(row.rowNumber(), validated.username(), field, msg));
						failed++;
					}
					case UPSERT -> {
						if (existingByName == null && existingByMail != null) {
							errors.add(new BulkUserImportError(
									row.rowNumber(), validated.username(), "email",
									"Conflict: email is already assigned to another user in this realm"));
							failed++;
						}
						else if (existingByMail != null && !existingByMail.id().equals(existingByName.id())) {
							errors.add(new BulkUserImportError(
									row.rowNumber(), validated.username(), "email",
									"Conflict: email is already assigned to another user in this realm"));
							failed++;
						}
						else {
							planned.add(new PlannedAction(ActionType.UPDATE, existingByName, validated));
						}
					}
				}
			}
			else {
				planned.add(new PlannedAction(ActionType.CREATE, null, validated));
			}
		}

		int plannedCreates = (int) planned.stream().filter(a -> a.type() == ActionType.CREATE).count();
		int plannedUpdates = planned.size() - plannedCreates;

		if (dryRun) {
			return new BulkUserImportResult(
					true, format, conflictMode, rawRows.size(),
					plannedCreates, plannedUpdates, skipped, failed, errors);
		}

		if (conflictMode == BulkImportConflictMode.FAIL && (failed > 0 || !errors.isEmpty())) {
			return new BulkUserImportResult(
					false, format, conflictMode, rawRows.size(),
					0, 0, 0, failed, errors);
		}

		if (planned.isEmpty()) {
			return new BulkUserImportResult(
					false, format, conflictMode, rawRows.size(),
					0, 0, skipped, failed, errors);
		}

		int[] counts = this.writeTx.execute(status -> applyPlannedActions(realmId, planned));
		int createdCount = counts != null ? counts[0] : 0;
		int updatedCount = counts != null ? counts[1] : 0;
		return new BulkUserImportResult(
				false, format, conflictMode, rawRows.size(),
				createdCount, updatedCount, skipped, failed, errors);
	}

	private int[] applyPlannedActions(UUID realmId, List<PlannedAction> planned) {
		int created = 0;
		int updated = 0;
		for (PlannedAction action : planned) {
			ValidatedRow row = action.row();
			if (action.type() == ActionType.CREATE) {
				User user = this.userService.create(
						realmId, row.username(), row.email(), row.firstName(), row.lastName());
				if (Boolean.FALSE.equals(row.enabled())) {
					user = this.userService.setEnabled(realmId, user.id(), false);
				}
				if (Boolean.TRUE.equals(row.emailVerified())) {
					user = this.userService.setEmailVerified(realmId, user.id(), true);
				}
				if (row.publicMetadata() != null || row.privateMetadata() != null) {
					user = this.userService.updateMetadata(
							realmId, user.id(), row.publicMetadata(), row.privateMetadata()).user();
				}
				if (row.passwordHash() != null) {
					this.credentialService.setImportedPasswordHash(realmId, user.id(), row.passwordHash());
				}
				assignRolesInChunks(realmId, user.id(), row.roleIds());
				assignGroupsInChunks(realmId, user.id(), row.groupIds());
				created++;
			}
			else {
				User existing = action.existingUser();
				String nextEmail = row.email() != null ? row.email() : existing.email();
				String nextFirstName = row.firstName() != null ? row.firstName() : existing.firstName();
				String nextLastName = row.lastName() != null ? row.lastName() : existing.lastName();
				if (row.email() != null || row.firstName() != null || row.lastName() != null) {
					existing = this.userService.updateProfile(
							realmId, existing.id(), nextEmail, nextFirstName, nextLastName);
				}
				if (row.emailVerified() != null) {
					existing = this.userService.setEmailVerified(realmId, existing.id(), row.emailVerified());
				}
				if (row.enabled() != null) {
					existing = this.userLifecycleService.setUserEnabled(realmId, existing.id(), row.enabled()).user();
				}
				if (row.publicMetadata() != null || row.privateMetadata() != null) {
					existing = this.userService.updateMetadata(
							realmId, existing.id(), row.publicMetadata(), row.privateMetadata()).user();
				}
				if (row.passwordHash() != null) {
					this.credentialService.setImportedPasswordHash(realmId, existing.id(), row.passwordHash());
				}
				if (row.roleIds() != null && !row.roleIds().isEmpty()) {
					assignRolesInChunks(realmId, existing.id(), row.roleIds());
				}
				if (row.groupIds() != null && !row.groupIds().isEmpty()) {
					assignGroupsInChunks(realmId, existing.id(), row.groupIds());
				}
				updated++;
			}
		}
		return new int[] { created, updated };
	}

	private void assignRolesInChunks(UUID realmId, UUID userId, @Nullable List<UUID> roleIds) {
		if (roleIds == null || roleIds.isEmpty()) {
			return;
		}
		for (int i = 0; i < roleIds.size(); i += RoleService.MAX_BULK_ASSIGN_SIZE) {
			int end = Math.min(i + RoleService.MAX_BULK_ASSIGN_SIZE, roleIds.size());
			this.roleService.assignRolesToUser(realmId, userId, roleIds.subList(i, end));
		}
	}

	private void assignGroupsInChunks(UUID realmId, UUID userId, @Nullable List<UUID> groupIds) {
		if (groupIds == null || groupIds.isEmpty()) {
			return;
		}
		for (int i = 0; i < groupIds.size(); i += GroupService.MAX_BULK_ASSIGN_SIZE) {
			int end = Math.min(i + GroupService.MAX_BULK_ASSIGN_SIZE, groupIds.size());
			this.groupService.addUserToGroups(realmId, userId, groupIds.subList(i, end));
		}
	}

	private static @Nullable ValidatedRow validateRow(
			BulkUserImportRow row,
			Map<String, Role> rolesByName,
			Map<String, Group> groupsByName,
			List<BulkUserImportError> errors
	) {
		int rowNum = row.rowNumber();
		boolean valid = true;

		String username = UserIdentifierNormalizer.normalizeUsername(row.username());
		if (username == null) {
			errors.add(new BulkUserImportError(rowNum, safeIdentifier(row), "username", "Username is required"));
			return null;
		}
		if (username.length() > MAX_USERNAME_LENGTH || !USERNAME_PATTERN.matcher(username).matches()) {
			errors.add(new BulkUserImportError(
					rowNum, username, "username",
					"Username must be 1 to 64 characters and contain only letters, digits, dots, underscores, or hyphens"));
			valid = false;
		}

		String email = UserIdentifierNormalizer.normalizeEmail(row.email());
		if (email != null) {
			if (email.length() > MAX_EMAIL_LENGTH || !EMAIL_PATTERN.matcher(email).matches()) {
				errors.add(new BulkUserImportError(rowNum, username, "email", "Email must be a valid email address"));
				valid = false;
			}
		}

		String firstName = normalizeOptionalName(row.firstName(), rowNum, username, "firstName", errors);
		if (row.firstName() != null && row.firstName().trim().length() > MAX_NAME_LENGTH) {
			valid = false;
		}
		String lastName = normalizeOptionalName(row.lastName(), rowNum, username, "lastName", errors);
		if (row.lastName() != null && row.lastName().trim().length() > MAX_NAME_LENGTH) {
			valid = false;
		}

		String passwordHash = null;
		if (row.passwordHash() != null && !row.passwordHash().isBlank()) {
			try {
				ImportedPasswordHashValidator.validate(row.passwordHash());
				passwordHash = row.passwordHash();
			}
			catch (IllegalArgumentException ex) {
				// Never echo raw passwordHash in error message.
				errors.add(new BulkUserImportError(rowNum, username, "passwordHash", ex.getMessage()));
				valid = false;
			}
		}

		String publicMetadata = null;
		if (row.publicMetadataJson() != null) {
			try {
				publicMetadata = UserMetadataValidator.validateAndNormalize(row.publicMetadataJson(), "publicMetadata");
			}
			catch (UserMetadataValidationException ex) {
				errors.add(new BulkUserImportError(rowNum, username, "publicMetadata", ex.getMessage()));
				valid = false;
			}
		}

		String privateMetadata = null;
		if (row.privateMetadataJson() != null) {
			try {
				privateMetadata = UserMetadataValidator.validateAndNormalize(row.privateMetadataJson(), "privateMetadata");
			}
			catch (UserMetadataValidationException ex) {
				// Never echo raw privateMetadata in error message.
				errors.add(new BulkUserImportError(rowNum, username, "privateMetadata", ex.getMessage()));
				valid = false;
			}
		}

		List<UUID> roleIds = null;
		if (row.roles() != null) {
			LinkedHashSet<UUID> resolvedRoles = new LinkedHashSet<>();
			for (String roleName : row.roles()) {
				Role role = rolesByName.get(roleName);
				if (role == null) {
					errors.add(new BulkUserImportError(
							rowNum, username, "roles", "Unknown role in target realm: " + roleName));
					valid = false;
				}
				else {
					resolvedRoles.add(role.id());
				}
			}
			roleIds = List.copyOf(resolvedRoles);
		}

		List<UUID> groupIds = null;
		if (row.groups() != null) {
			LinkedHashSet<UUID> resolvedGroups = new LinkedHashSet<>();
			for (String groupName : row.groups()) {
				Group group = groupsByName.get(groupName);
				if (group == null) {
					errors.add(new BulkUserImportError(
							rowNum, username, "groups", "Unknown group in target realm: " + groupName));
					valid = false;
				}
				else {
					resolvedGroups.add(group.id());
				}
			}
			groupIds = List.copyOf(resolvedGroups);
		}

		if (!valid) {
			return null;
		}
		return new ValidatedRow(
				rowNum,
				username,
				email,
				row.emailVerified(),
				firstName,
				lastName,
				row.enabled(),
				passwordHash,
				roleIds,
				groupIds,
				publicMetadata,
				privateMetadata
		);
	}

	private static @Nullable String normalizeOptionalName(
			@Nullable String value,
			int rowNum,
			String username,
			String field,
			List<BulkUserImportError> errors
	) {
		if (value == null || value.isBlank()) {
			return null;
		}
		String trimmed = value.trim();
		if (trimmed.length() > MAX_NAME_LENGTH) {
			errors.add(new BulkUserImportError(
					rowNum, username, field, field + " must not exceed " + MAX_NAME_LENGTH + " characters"));
			return null;
		}
		return trimmed;
	}

	private static @Nullable String safeIdentifier(BulkUserImportRow row) {
		String username = UserIdentifierNormalizer.normalizeUsername(row.username());
		if (username != null) {
			return username;
		}
		return UserIdentifierNormalizer.normalizeEmail(row.email());
	}

	private enum ActionType {
		CREATE,
		UPDATE
	}

	private record PlannedAction(
			ActionType type,
			@Nullable User existingUser,
			ValidatedRow row
	) {
	}

	private record ValidatedRow(
			int rowNumber,
			String username,
			@Nullable String email,
			@Nullable Boolean emailVerified,
			@Nullable String firstName,
			@Nullable String lastName,
			@Nullable Boolean enabled,
			@Nullable String passwordHash,
			@Nullable List<UUID> roleIds,
			@Nullable List<UUID> groupIds,
			@Nullable String publicMetadata,
			@Nullable String privateMetadata
	) {
	}

}
