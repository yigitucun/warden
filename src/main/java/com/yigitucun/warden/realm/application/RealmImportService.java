package com.yigitucun.warden.realm.application;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RealmImportService {

	private static final Pattern PLACEHOLDER_PATTERN = Pattern.compile("\\$\\{([^}]*)\\}");
	private static final Pattern ENV_VAR_NAME_PATTERN = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*$");

	private final RealmService realmService;
	private final RealmBrandingService realmBrandingService;
	private final RealmForwardAuthService realmForwardAuthService;
	private final RoleService roleService;
	private final GroupService groupService;
	private final OAuth2ClientService oauth2ClientService;
	private final IdentityProviderService identityProviderService;
	private final RealmSmtpService realmSmtpService;
	private final RealmConfigCodec codec;
	private final Function<String, String> envResolver;

	@Autowired
	public RealmImportService(
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			RealmForwardAuthService realmForwardAuthService,
			RoleService roleService,
			GroupService groupService,
			OAuth2ClientService oauth2ClientService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			RealmConfigCodec codec
	) {
		this(
				realmService,
				realmBrandingService,
				realmForwardAuthService,
				roleService,
				groupService,
				oauth2ClientService,
				identityProviderService,
				realmSmtpService,
				codec,
				System::getenv
		);
	}

	public RealmImportService(
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			RealmForwardAuthService realmForwardAuthService,
			RoleService roleService,
			GroupService groupService,
			OAuth2ClientService oauth2ClientService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			RealmConfigCodec codec,
			Function<String, String> envResolver
	) {
		this.realmService = realmService;
		this.realmBrandingService = realmBrandingService;
		this.realmForwardAuthService = realmForwardAuthService;
		this.roleService = roleService;
		this.groupService = groupService;
		this.oauth2ClientService = oauth2ClientService;
		this.identityProviderService = identityProviderService;
		this.realmSmtpService = realmSmtpService;
		this.codec = codec;
		this.envResolver = envResolver != null ? envResolver : System::getenv;
	}

	@Transactional
	public RealmImportSummary importConfig(byte[] payload, RealmExportFormat format, RealmImportStrategy strategy) {
		RealmConfigDocument document = this.codec.parse(payload, format);
		return importDocument(document, strategy, this.envResolver);
	}

	@Transactional
	public RealmImportSummary importConfig(String content, RealmExportFormat format, RealmImportStrategy strategy) {
		RealmConfigDocument document = this.codec.parse(content, format);
		return importDocument(document, strategy, this.envResolver);
	}

	@Transactional
	public RealmImportSummary importConfig(
			String content,
			RealmExportFormat format,
			RealmImportStrategy strategy,
			Function<String, String> customEnvResolver
	) {
		RealmConfigDocument document = this.codec.parse(content, format);
		return importDocument(document, strategy, customEnvResolver != null ? customEnvResolver : this.envResolver);
	}

	@Transactional
	public RealmImportSummary importDocument(RealmConfigDocument document, RealmImportStrategy strategy) {
		return importDocument(document, strategy, this.envResolver);
	}

	private RealmImportSummary importDocument(
			RealmConfigDocument document,
			RealmImportStrategy strategy,
			Function<String, String> activeEnvResolver
	) {
		RealmImportStrategy effectiveStrategy = strategy != null ? strategy : RealmImportStrategy.SKIP_EXISTING;
		validateDocumentStructure(document);

		RealmConfigDocument.RealmConfig cfg = document.realm();
		String slug = cfg.slug().trim();

		int created = 0;
		int updated = 0;
		int skipped = 0;

		Optional<Realm> existingRealmOpt = this.realmService.findByName(slug);
		Realm realm;
		if (existingRealmOpt.isPresent()) {
			if (effectiveStrategy == RealmImportStrategy.CREATE_ONLY) {
				throw new RealmAlreadyExistsException(slug);
			}
			realm = existingRealmOpt.get();
			if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				realm = applyRealmSettings(realm, cfg, true);
				updated++;
			}
		}
		else {
			String displayName = (cfg.displayName() == null || cfg.displayName().isBlank())
					? slug
					: cfg.displayName().trim();
			realm = this.realmService.create(slug, displayName);
			realm = applyRealmSettings(realm, cfg, false);
			created++;
		}

		UUID realmId = realm.id();

		validateGroupRoleReferences(realmId, cfg);

		if (cfg.branding() != null) {
			boolean brandingExists = this.realmBrandingService.findByRealmId(realmId).isPresent();
			if (brandingExists && effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				this.realmBrandingService.save(realmId, toBrandingUpdate(cfg.branding()));
				if (brandingExists) {
					updated++;
				}
				else {
					created++;
				}
			}
		}

		if (cfg.forwardAuth() != null) {
			boolean forwardAuthExists = this.realmForwardAuthService.findByRealmId(realmId).isPresent();
			if (forwardAuthExists && effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				this.realmForwardAuthService.save(realmId, cfg.forwardAuth().enabled(), cfg.forwardAuth().allowedHosts());
				if (forwardAuthExists) {
					updated++;
				}
				else {
					created++;
				}
			}
		}

		if (cfg.smtp() != null) {
			boolean smtpExists = this.realmSmtpService.findByRealmId(realmId).isPresent();
			if (smtpExists && effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				String resolvedPassword = resolveSecret(cfg.smtp().password(), activeEnvResolver);
				this.realmSmtpService.saveSettings(
						realmId,
						cfg.smtp().enabled(),
						cfg.smtp().host(),
						cfg.smtp().port(),
						cfg.smtp().username(),
						resolvedPassword,
						cfg.smtp().fromAddress(),
						cfg.smtp().fromName(),
						cfg.smtp().starttlsEnabled(),
						cfg.smtp().sslEnabled()
				);
				if (smtpExists) {
					updated++;
				}
				else {
					created++;
				}
			}
		}

		for (RealmConfigDocument.RoleConfig roleCfg : cfg.roles()) {
			String roleName = roleCfg.name().trim();
			Optional<Role> existingRole = this.roleService.findByName(realmId, roleName);
			if (existingRole.isEmpty()) {
				this.roleService.create(realmId, roleName, roleCfg.description());
				created++;
			}
			else if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				this.roleService.updateDescription(realmId, existingRole.get().id(), roleCfg.description());
				updated++;
			}
		}

		Map<String, Role> rolesByName = new LinkedHashMap<>();
		for (Role role : this.roleService.findAllByRealm(realmId)) {
			rolesByName.put(role.name(), role);
		}

		for (RealmConfigDocument.GroupConfig groupCfg : cfg.groups()) {
			String groupName = groupCfg.name().trim();
			Optional<Group> existingGroup = this.groupService.findByName(realmId, groupName);
			if (existingGroup.isEmpty()) {
				Group createdGroup = this.groupService.create(realmId, groupName, groupCfg.description());
				for (String roleName : groupCfg.roles()) {
					Role role = rolesByName.get(roleName.trim());
					this.groupService.addRole(realmId, createdGroup.id(), role.id());
				}
				created++;
			}
			else if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				Group group = this.groupService.update(realmId, existingGroup.get().id(), groupName, groupCfg.description());
				syncGroupRoles(realmId, group.id(), groupCfg.roles(), rolesByName);
				updated++;
			}
		}

		for (RealmConfigDocument.ClientConfig clientCfg : cfg.clients()) {
			String clientId = clientCfg.clientId().trim();
			String resolvedSecret = resolveSecret(clientCfg.clientSecret(), activeEnvResolver);
			OAuth2ClientSettings settings = new OAuth2ClientSettings(
					clientCfg.clientName(),
					clientCfg.authenticationMethods(),
					clientCfg.grantTypes(),
					clientCfg.redirectUris(),
					clientCfg.postLogoutRedirectUris(),
					clientCfg.scopes(),
					clientCfg.requirePkce(),
					clientCfg.requireConsent(),
					clientCfg.includeGroupsClaim(),
					clientCfg.accessTokenTtlSeconds(),
					clientCfg.refreshTokenTtlSeconds(),
					OAuth2ApplicationType.parse(clientCfg.applicationType()),
					clientCfg.firstParty() == null || clientCfg.firstParty(),
					clientCfg.description(),
					clientCfg.allowedWebOrigins(),
					clientCfg.applicationLoginUri(),
					clientCfg.nonVerifiableCallbackOverride(),
					clientCfg.jwkSetUrl(),
					clientCfg.tokenEndpointAuthSigningAlg(),
					clientCfg.x509CertificateSubjectDn()
			);
			Optional<OAuth2Client> existingClient = this.oauth2ClientService.findByClientId(realmId, clientId);
			if (existingClient.isEmpty()) {
				OAuth2Client createdClient = this.oauth2ClientService
						.createWithSecret(realmId, clientId, settings, resolvedSecret)
						.client();
				if (Boolean.FALSE.equals(clientCfg.enabled())) {
					this.oauth2ClientService.setEnabled(realmId, createdClient.id(), false);
				}
				created++;
			}
			else if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				OAuth2Client updatedClient = this.oauth2ClientService.update(
						realmId, existingClient.get().id(), settings, resolvedSecret);
				if (clientCfg.enabled() != null) {
					this.oauth2ClientService.setEnabled(realmId, updatedClient.id(), clientCfg.enabled());
				}
				updated++;
			}
		}

		for (RealmConfigDocument.IdentityProviderConfig idpCfg : cfg.identityProviders()) {
			IdentityProviderPreset preset = IdentityProviderPreset.parse(idpCfg.preset());
			String alias = (idpCfg.alias() == null || idpCfg.alias().isBlank())
					? preset.key()
					: idpCfg.alias().trim().toLowerCase(Locale.ROOT);
			String resolvedSecret = resolveSecret(idpCfg.clientSecret(), activeEnvResolver);
			boolean enabled = idpCfg.enabled() == null || idpCfg.enabled();

			Optional<IdentityProvider> existingIdp = this.identityProviderService.findByAlias(realmId, alias);
			if (existingIdp.isEmpty()) {
				this.identityProviderService.create(
						realmId,
						preset,
						alias,
						idpCfg.displayName(),
						enabled,
						idpCfg.clientId(),
						resolvedSecret,
						idpCfg.issuerUri(),
						idpCfg.authorizationUri(),
						idpCfg.tokenUri(),
						idpCfg.userInfoUri(),
						idpCfg.jwkSetUri(),
						idpCfg.scopes(),
						idpCfg.userIdAttribute(),
						idpCfg.emailAttribute(),
						idpCfg.nameAttribute(),
						idpCfg.autoCreateUsers()
				);
				created++;
			}
			else if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				IdentityProvider updatedIdp = this.identityProviderService.update(
						realmId,
						existingIdp.get().id(),
						idpCfg.displayName(),
						idpCfg.clientId(),
						resolvedSecret,
						idpCfg.issuerUri(),
						idpCfg.authorizationUri(),
						idpCfg.tokenUri(),
						idpCfg.userInfoUri(),
						idpCfg.jwkSetUri(),
						idpCfg.scopes(),
						idpCfg.userIdAttribute(),
						idpCfg.emailAttribute(),
						idpCfg.nameAttribute(),
						idpCfg.autoCreateUsers()
				);
				if (idpCfg.enabled() != null) {
					this.identityProviderService.setEnabled(realmId, updatedIdp.id(), idpCfg.enabled());
				}
				updated++;
			}
		}

		return new RealmImportSummary(realmId, realm.name(), effectiveStrategy, created, updated, skipped);
	}

	String resolveSecret(String rawValue, Function<String, String> activeEnvResolver) {
		if (rawValue == null || rawValue.isBlank()) {
			return null;
		}
		Matcher matcher = PLACEHOLDER_PATTERN.matcher(rawValue);
		StringBuilder resolved = new StringBuilder();
		int lastEnd = 0;
		while (matcher.find()) {
			String between = rawValue.substring(lastEnd, matcher.start());
			if (between.contains("${")) {
				throw new RealmConfigException("Malformed secret placeholder in configuration");
			}
			String varName = matcher.group(1);
			if (!ENV_VAR_NAME_PATTERN.matcher(varName).matches()) {
				throw new RealmConfigException("Invalid environment variable placeholder: ${" + varName + "}");
			}
			String envValue = activeEnvResolver.apply(varName);
			if (envValue == null || envValue.isBlank()) {
				throw new RealmConfigException("Missing required environment variable for secret placeholder: " + varName);
			}
			matcher.appendReplacement(resolved, Matcher.quoteReplacement(envValue));
			lastEnd = matcher.end();
		}
		String tail = rawValue.substring(lastEnd);
		if (tail.contains("${")) {
			throw new RealmConfigException("Malformed secret placeholder in configuration");
		}
		matcher.appendTail(resolved);
		return resolved.toString();
	}

	private Realm applyRealmSettings(Realm realm, RealmConfigDocument.RealmConfig cfg, boolean existing) {
		Realm current = realm;
		if (existing && cfg.displayName() != null && !cfg.displayName().isBlank()) {
			current = this.realmService.update(current.id(), cfg.displayName());
		}
		if (cfg.securityPolicy() != null) {
			RealmConfigDocument.SecurityPolicyConfig sp = cfg.securityPolicy();
			boolean passkeysEnabled = sp.passkeysEnabled() != null
					? sp.passkeysEnabled()
					: current.passkeysEnabled();
			boolean requireCallbackConfirm = sp.requireNonVerifiableCallbackConfirmation() != null
					? sp.requireNonVerifiableCallbackConfirmation()
					: current.requireNonVerifiableCallbackConfirmation();
			current = this.realmService.updateSecurityPolicy(
					current.id(),
					sp.passwordMinLength(),
					sp.passwordRequireUppercase(),
					sp.passwordRequireLowercase(),
					sp.passwordRequireDigit(),
					sp.passwordRequireSpecial(),
					sp.bruteForceEnabled(),
					sp.maxLoginFailures(),
					sp.lockoutDurationSeconds(),
					sp.mfaRequired(),
					passkeysEnabled,
					requireCallbackConfirm
			);
		}
		if (cfg.selfService() != null) {
			RealmConfigDocument.SelfServiceConfig ss = cfg.selfService();
			current = this.realmService.updateSelfServiceSettings(
					current.id(),
					ss.registrationEnabled(),
					ss.emailVerificationRequired(),
					ss.passwordResetEnabled()
			);
		}
		if (cfg.enabled() != null && current.enabled() != cfg.enabled()) {
			current = this.realmService.setEnabled(current.id(), cfg.enabled());
		}
		return current;
	}

	private void syncGroupRoles(UUID realmId, UUID groupId, List<String> desiredRoleNames, Map<String, Role> rolesByName) {
		Set<String> desired = new LinkedHashSet<>();
		for (String roleName : desiredRoleNames) {
			desired.add(roleName.trim());
		}
		List<Role> currentRoles = this.groupService.findRoles(realmId, groupId);
		Set<String> currentNames = new HashSet<>();
		for (Role currentRole : currentRoles) {
			currentNames.add(currentRole.name());
			if (!desired.contains(currentRole.name())) {
				this.groupService.removeRole(realmId, groupId, currentRole.id());
			}
		}
		for (String roleName : desired) {
			if (!currentNames.contains(roleName)) {
				Role role = rolesByName.get(roleName);
				this.groupService.addRole(realmId, groupId, role.id());
			}
		}
	}

	private void validateGroupRoleReferences(UUID realmId, RealmConfigDocument.RealmConfig cfg) {
		Set<String> knownRoleNames = new HashSet<>();
		for (Role existingRole : this.roleService.findAllByRealm(realmId)) {
			knownRoleNames.add(existingRole.name());
		}
		for (RealmConfigDocument.RoleConfig roleCfg : cfg.roles()) {
			knownRoleNames.add(roleCfg.name().trim());
		}
		for (RealmConfigDocument.GroupConfig groupCfg : cfg.groups()) {
			for (String roleName : groupCfg.roles()) {
				if (roleName == null || roleName.isBlank()) {
					throw new RealmConfigException(
							"Group '" + groupCfg.name() + "' contains a blank role reference");
				}
				String trimmedRole = roleName.trim();
				if (!knownRoleNames.contains(trimmedRole)) {
					throw new RealmConfigException(
							"Group '" + groupCfg.name() + "' references unknown role: " + trimmedRole);
				}
			}
		}
	}

	private static void validateDocumentStructure(RealmConfigDocument document) {
		if (document == null) {
			throw new RealmConfigException("Realm configuration document must not be null");
		}
		if (document.formatVersion() != RealmConfigDocument.CURRENT_FORMAT_VERSION) {
			throw new RealmConfigException(
					"Unsupported realm configuration formatVersion: " + document.formatVersion()
							+ " (expected " + RealmConfigDocument.CURRENT_FORMAT_VERSION + ")");
		}
		if (document.realm() == null) {
			throw new RealmConfigException("Realm configuration must include a 'realm' object");
		}
		RealmConfigDocument.RealmConfig cfg = document.realm();
		if (cfg.slug() == null || cfg.slug().isBlank()) {
			throw new RealmConfigException("Realm slug is required");
		}

		Set<String> roleNames = new HashSet<>();
		for (RealmConfigDocument.RoleConfig role : cfg.roles()) {
			if (role == null || role.name() == null || role.name().isBlank()) {
				throw new RealmConfigException("Role name must not be blank");
			}
			if (!roleNames.add(role.name().trim())) {
				throw new RealmConfigException("Duplicate role name in configuration: " + role.name().trim());
			}
		}

		Set<String> groupNames = new HashSet<>();
		for (RealmConfigDocument.GroupConfig group : cfg.groups()) {
			if (group == null || group.name() == null || group.name().isBlank()) {
				throw new RealmConfigException("Group name must not be blank");
			}
			if (!groupNames.add(group.name().trim())) {
				throw new RealmConfigException("Duplicate group name in configuration: " + group.name().trim());
			}
		}

		Set<String> clientIds = new HashSet<>();
		for (RealmConfigDocument.ClientConfig client : cfg.clients()) {
			if (client == null || client.clientId() == null || client.clientId().isBlank()) {
				throw new RealmConfigException("Client ID must not be blank");
			}
			if (!clientIds.add(client.clientId().trim())) {
				throw new RealmConfigException("Duplicate clientId in configuration: " + client.clientId().trim());
			}
		}

		Set<String> idpAliases = new HashSet<>();
		for (RealmConfigDocument.IdentityProviderConfig idp : cfg.identityProviders()) {
			if (idp == null) {
				throw new RealmConfigException("Identity provider entry must not be null");
			}
			IdentityProviderPreset preset = IdentityProviderPreset.parse(idp.preset());
			String alias = (idp.alias() == null || idp.alias().isBlank())
					? preset.key()
					: idp.alias().trim().toLowerCase(Locale.ROOT);
			if (!idpAliases.add(alias)) {
				throw new RealmConfigException("Duplicate identity provider alias in configuration: " + alias);
			}
		}
	}

	private static RealmBrandingUpdate toBrandingUpdate(RealmConfigDocument.BrandingConfig cfg) {
		return new RealmBrandingUpdate(
				cfg.displayName(),
				cfg.logoUrl(),
				cfg.logoDarkUrl(),
				cfg.faviconUrl(),
				cfg.primaryColorLight(),
				cfg.primaryColorDark(),
				cfg.pageBgLight(),
				cfg.pageBgDark(),
				cfg.cardBgLight(),
				cfg.cardBgDark(),
				cfg.borderRadius(),
				cfg.supportUrl(),
				cfg.privacyUrl(),
				cfg.termsUrl(),
				cfg.footerText()
		);
	}

}
