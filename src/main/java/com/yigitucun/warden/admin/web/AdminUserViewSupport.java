package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.group.application.GroupPage;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.application.InheritedUserRole;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RolePage;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserMetadataValidator;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Component;
import org.springframework.ui.Model;
import org.springframework.web.server.ResponseStatusException;

@Component
class AdminUserViewSupport {

	static final String HX_REQUEST_HEADER = "HX-Request";
	static final String HX_REDIRECT_HEADER = "HX-Redirect";
	static final int DEFAULT_HISTORY_PAGE_SIZE = 20;

	private static final Set<String> VALID_DETAIL_TABS = Set.of(
			"details", "metadata", "sessions", "history", "raw-json", "groups", "roles", "security", "connected-accounts"
	);

	private final RealmService realmService;
	private final UserService userService;
	private final CredentialService credentialService;
	private final RoleService roleService;
	private final GroupService groupService;
	private final PermissionService permissionService;
	private final UserSessionService userSessionService;
	private final TotpMfaService totpMfaService;
	private final EmailMfaService emailMfaService;
	private final TrustedDeviceService trustedDeviceService;
	private final PasskeyService passkeyService;
	private final FederatedIdentityService federatedIdentityService;
	private final IdentityProviderService identityProviderService;
	private final RealmSmtpService realmSmtpService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	AdminUserViewSupport(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			GroupService groupService,
			PermissionService permissionService,
			UserSessionService userSessionService,
			TotpMfaService totpMfaService,
			EmailMfaService emailMfaService,
			TrustedDeviceService trustedDeviceService,
			PasskeyService passkeyService,
			FederatedIdentityService federatedIdentityService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.groupService = groupService;
		this.permissionService = permissionService;
		this.userSessionService = userSessionService;
		this.totpMfaService = totpMfaService;
		this.emailMfaService = emailMfaService;
		this.trustedDeviceService = trustedDeviceService;
		this.passkeyService = passkeyService;
		this.federatedIdentityService = federatedIdentityService;
		this.identityProviderService = identityProviderService;
		this.realmSmtpService = realmSmtpService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	User getUserOrNotFound(Realm realm, UUID userId) {
		return this.userService.findById(realm.id(), userId)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + userId));
	}

	AdminLayoutModel createLayout(Realm realm, Authentication authentication, CsrfToken csrfToken) {
		return this.layoutSupport.createLayout("users", realm.name(), authentication, csrfToken);
	}

	void populateCreateModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String username,
			String email,
			String firstName,
			String lastName,
			String errorMessage
	) {
		AdminLayoutModel layout = createLayout(realm, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("username", username);
		model.addAttribute("email", email);
		model.addAttribute("firstName", firstName);
		model.addAttribute("lastName", lastName);
		model.addAttribute("errorMessage", errorMessage);
	}

	void populateDetailView(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			User user,
			String tab,
			int historyPage,
			int historySize,
			String groupQuery,
			int groupPage,
			int groupSize,
			String roleQuery,
			int rolePage,
			int roleSize
	) {
		String activeTab = normalizeTab(tab);
		boolean smtpEnabled = this.realmSmtpService.getOrDefaults(realm.id()).enabled();

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", user);
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("smtpEnabled", smtpEnabled);
		model.addAttribute("hasPassword", false);
		model.addAttribute("mfaEnabled", false);
		model.addAttribute("passkeys", List.of());
		model.addAttribute("groupPage", null);
		model.addAttribute("groupSearchQuery", "");
		model.addAttribute("rolePage", null);
		model.addAttribute("roleSearchQuery", "");
		model.addAttribute("inheritedOnlyRoles", List.of());
		model.addAttribute("inheritedSourcesByRoleId", Map.of());
		model.addAttribute("effectivePermissions", List.of());
		model.addAttribute("activeSessions", List.of());
		model.addAttribute("trustedDevices", List.of());
		model.addAttribute("connectedAccounts", List.of());
		model.addAttribute("historyPage", null);
		model.addAttribute("rawJson", "{}");
		model.addAttribute("publicMetadataJson", "{}");
		model.addAttribute("privateMetadataJson", "{}");
		model.addAttribute("email", emptyIfNull(user.email()));
		model.addAttribute("firstName", emptyIfNull(user.firstName()));
		model.addAttribute("lastName", emptyIfNull(user.lastName()));

		switch (activeTab) {
			case "metadata" -> {
				model.addAttribute("publicMetadataJson", UserMetadataValidator.formatPretty(user.publicMetadata()));
				model.addAttribute("privateMetadataJson",
						layout.readOnly() ? "{}" : UserMetadataValidator.formatPretty(user.privateMetadata()));
			}
			case "sessions" -> {
				model.addAttribute("activeSessions", this.userSessionService.findActiveByUser(realm.id(), user.id()));
				model.addAttribute("trustedDevices", this.trustedDeviceService.listActiveDevices(realm.id(), user.id()));
			}
			case "history" -> model.addAttribute("historyPage", this.auditLogService.findPageByRealmAndUser(
					realm.id(), user.id(), user.username(), historyPage,
					historySize > 0 ? historySize : DEFAULT_HISTORY_PAGE_SIZE));
			case "raw-json" -> {
				boolean hasPassword = this.credentialService.hasPassword(realm.id(), user.id());
				boolean mfaEnabled = this.emailMfaService.hasAnyEnrolledMfaFactor(realm, user);
				List<String> effectiveRoleNames = this.groupService.findEffectiveRoleNamesByUser(realm.id(), user.id());
				List<String> groupNames = this.groupService.findGroupNamesByUser(realm.id(), user.id());
				List<AdminConnectedAccountView> connectedAccounts = loadConnectedAccounts(realm, user);
				model.addAttribute("hasPassword", hasPassword);
				model.addAttribute("mfaEnabled", mfaEnabled);
				model.addAttribute("connectedAccounts", connectedAccounts);
				model.addAttribute("rawJson", buildRawUserJson(
						realm, user, hasPassword, mfaEnabled, effectiveRoleNames, groupNames, connectedAccounts, layout.readOnly()));
			}
			case "groups" -> populateGroupAttributes(model, realm, user, groupQuery, groupPage, groupSize);
			case "roles" -> populateRoleAttributes(model, realm, user, roleQuery, rolePage, roleSize);
			case "security" -> {
				model.addAttribute("hasPassword", this.credentialService.hasPassword(realm.id(), user.id()));
				model.addAttribute("mfaEnabled", this.totpMfaService.isMfaEnabled(realm.id(), user.id()) || user.emailMfaEnabled());
				model.addAttribute("passkeys", this.passkeyService.listPasskeys(realm.id(), user.id()));
			}
			case "connected-accounts" -> model.addAttribute("connectedAccounts", loadConnectedAccounts(realm, user));
			default -> {
				// "details" tab only renders user profile & status fields already loaded above.
			}
		}

		ensureDefaultFlashAttributes(model);
	}

	void populateDetailModel(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			User user,
			String activeTab,
			boolean hasPassword,
			String email,
			String firstName,
			String lastName,
			String editErrorMessage,
			String editStatusMessage,
			String passwordErrorMessage,
			String passwordStatusMessage,
			String statusUpdateMessage,
			String deleteErrorMessage
	) {
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", user);
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("smtpEnabled", this.realmSmtpService.getOrDefaults(realm.id()).enabled());
		model.addAttribute("hasPassword", hasPassword);
		if ("security".equals(activeTab)) {
			model.addAttribute("mfaEnabled", this.totpMfaService.isMfaEnabled(realm.id(), user.id()) || user.emailMfaEnabled());
			model.addAttribute("passkeys", this.passkeyService.listPasskeys(realm.id(), user.id()));
		}
		else {
			model.addAttribute("mfaEnabled", false);
			model.addAttribute("passkeys", List.of());
		}
		model.addAttribute("mfaStatusMessage", null);
		model.addAttribute("groupPage", null);
		model.addAttribute("groupSearchQuery", "");
		model.addAttribute("rolePage", null);
		model.addAttribute("roleSearchQuery", "");
		model.addAttribute("inheritedOnlyRoles", List.of());
		model.addAttribute("inheritedSourcesByRoleId", Map.of());
		model.addAttribute("effectivePermissions", List.of());
		model.addAttribute("groupsErrorMessage", null);
		model.addAttribute("groupsStatusMessage", null);
		model.addAttribute("rolesErrorMessage", null);
		model.addAttribute("rolesStatusMessage", null);
		model.addAttribute("activeSessions", List.of());
		model.addAttribute("sessionsStatusMessage", null);
		model.addAttribute("connectedAccounts", List.of());
		model.addAttribute("connectedAccountsStatusMessage", null);
		model.addAttribute("historyPage", null);
		model.addAttribute("rawJson", "{}");
		model.addAttribute("publicMetadataJson", "{}");
		model.addAttribute("privateMetadataJson", "{}");
		model.addAttribute("metadataErrorMessage", null);
		model.addAttribute("metadataStatusMessage", null);
		model.addAttribute("email", email);
		model.addAttribute("firstName", firstName);
		model.addAttribute("lastName", lastName);
		model.addAttribute("editErrorMessage", editErrorMessage);
		model.addAttribute("editStatusMessage", editStatusMessage);
		model.addAttribute("passwordErrorMessage", passwordErrorMessage);
		model.addAttribute("passwordStatusMessage", passwordStatusMessage);
		model.addAttribute("statusUpdateMessage", statusUpdateMessage);
		model.addAttribute("verificationStatusMessage", null);
		model.addAttribute("deleteErrorMessage", deleteErrorMessage);
	}

	void populateRoleAttributes(
			Model model,
			Realm realm,
			User user,
			String roleQuery,
			int page,
			int size
	) {
		String trimmedQuery = roleQuery != null ? roleQuery.trim() : "";
		RolePage rolePage = this.roleService.findRolesPageByUser(realm.id(), user.id(), trimmedQuery, page, size);
		List<InheritedUserRole> inheritedRoles = this.groupService.findInheritedRolesByUser(realm.id(), user.id());
		Set<UUID> inheritedRoleIds = inheritedRoles.stream()
				.map(item -> item.role().id())
				.collect(Collectors.toSet());
		Set<UUID> directlyAssignedInheritedIds = this.roleService.findAssignedRoleIds(realm.id(), user.id(), inheritedRoleIds);
		Map<UUID, List<String>> inheritedSourcesByRoleId = inheritedRoles.stream()
				.collect(Collectors.toMap(item -> item.role().id(), InheritedUserRole::sourceGroupNames));
		List<InheritedUserRole> inheritedOnlyRoles = inheritedRoles.stream()
				.filter(item -> !directlyAssignedInheritedIds.contains(item.role().id()))
				.filter(item -> matchesRoleQuery(item.role(), trimmedQuery))
				.toList();
		model.addAttribute("rolePage", rolePage);
		model.addAttribute("roleSearchQuery", trimmedQuery);
		model.addAttribute("inheritedOnlyRoles", inheritedOnlyRoles);
		model.addAttribute("inheritedSourcesByRoleId", inheritedSourcesByRoleId);
		model.addAttribute("effectivePermissions",
				this.permissionService.findEffectivePermissionNamesByUser(realm.id(), user.id()));
	}

	void populateGroupAttributes(
			Model model,
			Realm realm,
			User user,
			String groupQuery,
			int page,
			int size
	) {
		String trimmedQuery = groupQuery != null ? groupQuery.trim() : "";
		GroupPage groupPage = this.groupService.findGroupsPageByUser(realm.id(), user.id(), trimmedQuery, page, size);
		model.addAttribute("groupPage", groupPage);
		model.addAttribute("groupSearchQuery", trimmedQuery);
	}

	String validatePasswordInput(Realm realm, String password, String confirmPassword) {
		if (password == null || password.isBlank()) {
			return this.localizer.text("admin.users.error.passwordRequired");
		}
		if (password.length() > CredentialService.MAX_PASSWORD_LENGTH) {
			return this.localizer.text(
					"admin.users.error.passwordLength",
					realm.passwordMinLength(),
					CredentialService.MAX_PASSWORD_LENGTH
			);
		}
		if (!password.equals(confirmPassword)) {
			return this.localizer.text("admin.users.error.passwordMismatch");
		}
		return null;
	}

	String resolvePasswordPolicyError(PasswordPolicyViolationException ex) {
		if (ex.getViolations().size() == 1
				&& ex.getViolations().contains(PasswordPolicyViolationException.Violation.TOO_SHORT)) {
			return this.localizer.text(
					"admin.users.error.passwordLength",
					ex.getMinLength(),
					CredentialService.MAX_PASSWORD_LENGTH
			);
		}
		List<String> parts = new ArrayList<>();
		for (PasswordPolicyViolationException.Violation violation : ex.getViolations()) {
			switch (violation) {
				case TOO_SHORT -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.tooShort", ex.getMinLength()));
				case MISSING_UPPERCASE -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.uppercase"));
				case MISSING_LOWERCASE -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.lowercase"));
				case MISSING_DIGIT -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.digit"));
				case MISSING_SPECIAL -> parts.add(this.localizer.text("admin.users.error.passwordPolicy.special"));
			}
		}
		return this.localizer.text("admin.users.error.passwordPolicy.prefix", String.join(", ", parts));
	}

	String resolveDuplicateError(UUID realmId, String trimmedUsername, String trimmedEmail) {
		if (!trimmedUsername.isEmpty() && this.userService.findByUsername(realmId, trimmedUsername).isPresent()) {
			return this.localizer.text("admin.users.error.usernameAlreadyExists", trimmedUsername);
		}
		if (!trimmedEmail.isEmpty()) {
			String normalizedEmail = trimmedEmail.toLowerCase(Locale.ROOT);
			if (this.userService.findByEmail(realmId, normalizedEmail).isPresent()) {
				return this.localizer.text("admin.users.error.emailAlreadyExists", normalizedEmail);
			}
		}
		return this.localizer.text("admin.users.error.alreadyExists");
	}

	String resolveCreateValidationError(String trimmedUsername, IllegalArgumentException ex) {
		if (trimmedUsername.isEmpty()) {
			return this.localizer.text("admin.users.error.usernameRequired");
		}
		String message = ex.getMessage();
		if (message != null && message.toLowerCase(Locale.ROOT).contains("email")) {
			return this.localizer.text("admin.users.error.emailInvalid");
		}
		return this.localizer.text("admin.users.error.usernameInvalid");
	}

	static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

	static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

	private static void ensureDefaultFlashAttributes(Model model) {
		List<String> keys = List.of(
				"editErrorMessage",
				"editStatusMessage",
				"passwordErrorMessage",
				"passwordStatusMessage",
				"mfaStatusMessage",
				"groupsErrorMessage",
				"groupsStatusMessage",
				"rolesErrorMessage",
				"rolesStatusMessage",
				"sessionsStatusMessage",
				"trustedDevicesStatusMessage",
				"connectedAccountsStatusMessage",
				"metadataErrorMessage",
				"metadataStatusMessage",
				"statusUpdateMessage",
				"verificationStatusMessage",
				"deleteErrorMessage"
		);
		for (String key : keys) {
			if (!model.containsAttribute(key)) {
				model.addAttribute(key, null);
			}
		}
	}

	private static boolean matchesRoleQuery(Role role, String query) {
		if (query == null || query.isEmpty()) {
			return true;
		}
		String lowerQuery = query.toLowerCase(Locale.ROOT);
		if (role.name() != null && role.name().toLowerCase(Locale.ROOT).contains(lowerQuery)) {
			return true;
		}
		return role.description() != null && role.description().toLowerCase(Locale.ROOT).contains(lowerQuery);
	}

	private static String normalizeTab(String tab) {
		if (tab == null || tab.isBlank()) {
			return "details";
		}
		String normalized = tab.trim().toLowerCase(Locale.ROOT);
		return VALID_DETAIL_TABS.contains(normalized) ? normalized : "details";
	}

	List<AdminConnectedAccountView> loadConnectedAccounts(Realm realm, User user) {
		List<FederatedIdentity> links = this.federatedIdentityService.findAllByUser(realm.id(), user.id());
		if (links.isEmpty()) {
			return List.of();
		}
		Map<UUID, IdentityProvider> providersById = this.identityProviderService.findAllByRealm(realm.id()).stream()
				.collect(Collectors.toMap(IdentityProvider::id, p -> p));
		List<AdminConnectedAccountView> views = new ArrayList<>(links.size());
		for (FederatedIdentity link : links) {
			IdentityProvider provider = providersById.get(link.providerId());
			boolean isLastAuthMethod = !this.federatedIdentityService.hasOtherAuthMethodExcluding(
					realm.id(), user.id(), link.id());
			views.add(new AdminConnectedAccountView(
					link.id(),
					link.providerId(),
					provider != null ? provider.displayName() : link.providerId().toString(),
					provider != null ? provider.providerType().name() : "UNKNOWN",
					provider != null ? provider.alias() : "unknown",
					provider != null ? provider.providerType().iconName() : "link-2",
					link.externalUserId(),
					link.externalEmail(),
					link.externalUsername(),
					link.createdAt(),
					link.lastUsedAt(),
					isLastAuthMethod
			));
		}
		return views;
	}

	private static String buildRawUserJson(
			Realm realm,
			User user,
			boolean hasPassword,
			boolean mfaEnabled,
			List<String> effectiveRoleNames,
			List<String> assignedGroupNames,
			List<AdminConnectedAccountView> connectedAccounts,
			boolean redactPrivateMetadata
	) {
		StringBuilder sb = new StringBuilder(512);
		sb.append("{\n");
		appendJsonField(sb, "id", user.id().toString(), true);
		appendJsonField(sb, "realm", realm.name(), true);
		appendJsonField(sb, "realm_id", user.realmId().toString(), true);
		appendJsonField(sb, "username", user.username(), true);
		appendJsonField(sb, "email", user.email(), true);
		sb.append("  \"email_verified\": ").append(user.emailVerified()).append(",\n");
		appendJsonField(sb, "first_name", user.firstName(), true);
		appendJsonField(sb, "last_name", user.lastName(), true);
		sb.append("  \"enabled\": ").append(user.enabled()).append(",\n");
		sb.append("  \"has_password\": ").append(hasPassword).append(",\n");
		sb.append("  \"mfa_enabled\": ").append(mfaEnabled).append(",\n");
		sb.append("  \"failed_login_attempts\": ").append(user.failedLoginAttempts()).append(",\n");
		appendJsonField(sb, "locked_until", user.lockedUntil() != null ? user.lockedUntil().toString() : null, true);
		sb.append("  \"roles\": [");
		if (effectiveRoleNames != null && !effectiveRoleNames.isEmpty()) {
			sb.append('\n');
			for (int i = 0; i < effectiveRoleNames.size(); i++) {
				sb.append("    ").append(jsonString(effectiveRoleNames.get(i)));
				if (i + 1 < effectiveRoleNames.size()) {
					sb.append(',');
				}
				sb.append('\n');
			}
			sb.append("  ");
		}
		sb.append("],\n");
		sb.append("  \"groups\": [");
		if (assignedGroupNames != null && !assignedGroupNames.isEmpty()) {
			sb.append('\n');
			for (int i = 0; i < assignedGroupNames.size(); i++) {
				sb.append("    ").append(jsonString(assignedGroupNames.get(i)));
				if (i + 1 < assignedGroupNames.size()) {
					sb.append(',');
				}
				sb.append('\n');
			}
			sb.append("  ");
		}
		sb.append("],\n");
		sb.append("  \"identities\": [");
		if (connectedAccounts != null && !connectedAccounts.isEmpty()) {
			sb.append('\n');
			for (int i = 0; i < connectedAccounts.size(); i++) {
				AdminConnectedAccountView account = connectedAccounts.get(i);
				sb.append("    {\n");
				sb.append("      \"provider\": ").append(jsonString(account.providerType())).append(",\n");
				sb.append("      \"connection\": ").append(jsonString(account.providerAlias())).append(",\n");
				sb.append("      \"user_id\": ").append(jsonString(account.externalUserId())).append(",\n");
				sb.append("      \"email\": ").append(jsonString(account.externalEmail())).append(",\n");
				sb.append("      \"linked_at\": ")
						.append(jsonString(account.createdAt() != null ? account.createdAt().toString() : null))
						.append('\n');
				sb.append("    }");
				if (i + 1 < connectedAccounts.size()) {
					sb.append(',');
				}
				sb.append('\n');
			}
			sb.append("  ");
		}
		sb.append("],\n");
		sb.append("  \"public_metadata\": ").append(indentRawJson(user.publicMetadata(), 2)).append(",\n");
		if (redactPrivateMetadata) {
			sb.append("  \"private_metadata\": \"[REDACTED]\",\n");
		}
		else {
			sb.append("  \"private_metadata\": ").append(indentRawJson(user.privateMetadata(), 2)).append(",\n");
		}
		appendJsonField(sb, "created_at", user.createdAt().toString(), true);
		appendJsonField(sb, "updated_at", user.updatedAt().toString(), false);
		sb.append('}');
		return sb.toString();
	}

	private static String indentRawJson(String rawJson, int spaces) {
		String pretty = UserMetadataValidator.formatPretty(rawJson);
		String pad = " ".repeat(spaces);
		return pretty.replace("\n", "\n" + pad);
	}

	private static void appendJsonField(StringBuilder sb, String key, String value, boolean comma) {
		sb.append("  \"").append(key).append("\": ").append(jsonString(value));
		if (comma) {
			sb.append(',');
		}
		sb.append('\n');
	}

	private static String jsonString(String value) {
		if (value == null) {
			return "null";
		}
		StringBuilder escaped = new StringBuilder(value.length() + 2);
		escaped.append('"');
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			switch (ch) {
				case '"' -> escaped.append("\\\"");
				case '\\' -> escaped.append("\\\\");
				case '\b' -> escaped.append("\\b");
				case '\f' -> escaped.append("\\f");
				case '\n' -> escaped.append("\\n");
				case '\r' -> escaped.append("\\r");
				case '\t' -> escaped.append("\\t");
				default -> {
					if (ch < 0x20) {
						escaped.append(String.format(Locale.ROOT, "\\u%04x", (int) ch));
					}
					else {
						escaped.append(ch);
					}
				}
			}
		}
		escaped.append('"');
		return escaped.toString();
	}

}
