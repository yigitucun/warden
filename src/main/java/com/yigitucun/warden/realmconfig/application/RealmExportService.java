package com.yigitucun.warden.realmconfig.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.IpThrottleMode;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.client.application.ClientApplicationIdsValidator;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientConnection;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.DefaultEmailTemplates;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.domain.RealmForwardAuth;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationService.OrganizationExportSnapshot;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.permission.domain.Permission;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.SubFormat;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.domain.ClientApiAccess;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import com.yigitucun.warden.resourceserver.domain.ResourceServerScope;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class RealmExportService {

	private final RealmService realmService;
	private final RealmBrandingService realmBrandingService;
	private final RealmForwardAuthService realmForwardAuthService;
	private final RoleService roleService;
	private final GroupService groupService;
	private final OAuth2ClientService oauth2ClientService;
	private final ClientConnectionService clientConnectionService;
	private final IdentityProviderService identityProviderService;
	private final RealmSmtpService realmSmtpService;
	private final ResourceServerService resourceServerService;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final OrganizationService organizationService;
	private final PermissionService permissionService;
	private final AccessRuleService accessRuleService;
	private final EmailTemplateService emailTemplateService;
	private final WebhookService webhookService;
	private final RealmConfigCodec codec;
	private final Clock clock;

	@Autowired
	public RealmExportService(
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			RealmForwardAuthService realmForwardAuthService,
			RoleService roleService,
			GroupService groupService,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			ResourceServerService resourceServerService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			OrganizationService organizationService,
			PermissionService permissionService,
			AccessRuleService accessRuleService,
			EmailTemplateService emailTemplateService,
			WebhookService webhookService,
			RealmConfigCodec codec
	) {
		this(
				realmService,
				realmBrandingService,
				realmForwardAuthService,
				roleService,
				groupService,
				oauth2ClientService,
				clientConnectionService,
				identityProviderService,
				realmSmtpService,
				resourceServerService,
				attackProtectionSettingsService,
				organizationService,
				permissionService,
				accessRuleService,
				emailTemplateService,
				webhookService,
				codec,
				Clock.systemUTC()
		);
	}

	RealmExportService(
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			RealmForwardAuthService realmForwardAuthService,
			RoleService roleService,
			GroupService groupService,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			ResourceServerService resourceServerService,
			RealmConfigCodec codec,
			Clock clock
	) {
		this(
				realmService,
				realmBrandingService,
				realmForwardAuthService,
				roleService,
				groupService,
				oauth2ClientService,
				clientConnectionService,
				identityProviderService,
				realmSmtpService,
				resourceServerService,
				null,
				null,
				codec,
				clock
		);
	}

	RealmExportService(
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			RealmForwardAuthService realmForwardAuthService,
			RoleService roleService,
			GroupService groupService,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			ResourceServerService resourceServerService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			RealmConfigCodec codec,
			Clock clock
	) {
		this(
				realmService,
				realmBrandingService,
				realmForwardAuthService,
				roleService,
				groupService,
				oauth2ClientService,
				clientConnectionService,
				identityProviderService,
				realmSmtpService,
				resourceServerService,
				attackProtectionSettingsService,
				null,
				codec,
				clock
		);
	}

	RealmExportService(
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			RealmForwardAuthService realmForwardAuthService,
			RoleService roleService,
			GroupService groupService,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			ResourceServerService resourceServerService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			OrganizationService organizationService,
			RealmConfigCodec codec,
			Clock clock
	) {
		this(
				realmService,
				realmBrandingService,
				realmForwardAuthService,
				roleService,
				groupService,
				oauth2ClientService,
				clientConnectionService,
				identityProviderService,
				realmSmtpService,
				resourceServerService,
				attackProtectionSettingsService,
				organizationService,
				null,
				codec,
				clock
		);
	}

	RealmExportService(
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			RealmForwardAuthService realmForwardAuthService,
			RoleService roleService,
			GroupService groupService,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			ResourceServerService resourceServerService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			OrganizationService organizationService,
			PermissionService permissionService,
			RealmConfigCodec codec,
			Clock clock
	) {
		this(
				realmService,
				realmBrandingService,
				realmForwardAuthService,
				roleService,
				groupService,
				oauth2ClientService,
				clientConnectionService,
				identityProviderService,
				realmSmtpService,
				resourceServerService,
				attackProtectionSettingsService,
				organizationService,
				permissionService,
				null,
				null,
				null,
				codec,
				clock
		);
	}

	RealmExportService(
			RealmService realmService,
			RealmBrandingService realmBrandingService,
			RealmForwardAuthService realmForwardAuthService,
			RoleService roleService,
			GroupService groupService,
			OAuth2ClientService oauth2ClientService,
			ClientConnectionService clientConnectionService,
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			ResourceServerService resourceServerService,
			AttackProtectionSettingsService attackProtectionSettingsService,
			OrganizationService organizationService,
			PermissionService permissionService,
			AccessRuleService accessRuleService,
			EmailTemplateService emailTemplateService,
			WebhookService webhookService,
			RealmConfigCodec codec,
			Clock clock
	) {
		this.realmService = realmService;
		this.realmBrandingService = realmBrandingService;
		this.realmForwardAuthService = realmForwardAuthService;
		this.roleService = roleService;
		this.groupService = groupService;
		this.oauth2ClientService = oauth2ClientService;
		this.clientConnectionService = clientConnectionService;
		this.identityProviderService = identityProviderService;
		this.realmSmtpService = realmSmtpService;
		this.resourceServerService = resourceServerService;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.organizationService = organizationService;
		this.permissionService = permissionService;
		this.accessRuleService = accessRuleService;
		this.emailTemplateService = emailTemplateService;
		this.webhookService = webhookService;
		this.codec = codec;
		this.clock = clock;
	}

	public RealmConfigDocument exportDocument(UUID realmId) {
		Realm realm = this.realmService.getById(realmId);
		return buildDocument(realm);
	}

	public String export(UUID realmId, RealmExportFormat format) {
		RealmConfigDocument document = exportDocument(realmId);
		return this.codec.serialize(document, format);
	}

	public String exportBySlug(String realmSlug, RealmExportFormat format) {
		Realm realm = this.realmService.getByName(realmSlug);
		return this.codec.serialize(buildDocument(realm), format);
	}

	private RealmConfigDocument buildDocument(Realm realm) {
		UUID realmId = realm.id();

		RealmConfigDocument.SecurityPolicyConfig securityPolicy = new RealmConfigDocument.SecurityPolicyConfig(
				realm.passwordMinLength(),
				realm.passwordRequireUppercase(),
				realm.passwordRequireLowercase(),
				realm.passwordRequireDigit(),
				realm.passwordRequireSpecial(),
				realm.bruteForceEnabled(),
				realm.maxLoginFailures(),
				realm.lockoutDurationSeconds(),
				realm.mfaRequired(),
				realm.passkeysEnabled(),
				realm.requireNonVerifiableCallbackConfirmation(),
				realm.emailMfaEnabled(),
				realm.emailMfaCodeLength(),
				realm.emailMfaCodeLifetimeMinutes(),
				realm.mfaPolicy() != null ? realm.mfaPolicy().name() : null,
				realm.subFormat() != null ? realm.subFormat().name() : SubFormat.USERNAME.name(),
				realm.totpMfaEnabled(),
				realm.recoveryCodesEnabled(),
				realm.webauthnMfaEnabled(),
				realm.trustedDeviceEnabled(),
				realm.trustedDeviceTtlDays(),
				realm.passwordHistoryCount(),
				realm.deviceCodeTtlSeconds(),
				realm.devicePollingIntervalSeconds()
		);

		RealmConfigDocument.SelfServiceConfig selfService = new RealmConfigDocument.SelfServiceConfig(
				realm.registrationEnabled(),
				realm.emailVerificationRequired(),
				realm.passwordResetEnabled(),
				realm.accessMode().name(),
				realm.allowlistEnabled(),
				realm.emailVerificationLinkEnabled(),
				realm.emailVerificationCodeEnabled(),
				realm.passwordlessEmailOtpEnabled(),
				realm.passwordlessMagicLinkEnabled(),
				realm.accountLinkingMode() != null ? realm.accountLinkingMode().name() : null,
				realm.allowSelfServiceAccountLinking(),
				realm.homeRealmDiscoveryEnabled()
		);

		RealmConfigDocument.BrandingConfig branding = this.realmBrandingService.findByRealmId(realmId)
				.filter(RealmBranding::isCustomized)
				.map(RealmExportService::toBrandingConfig)
				.orElse(null);

		RealmConfigDocument.ForwardAuthConfig forwardAuth = this.realmForwardAuthService.findByRealmId(realmId)
				.map(RealmExportService::toForwardAuthConfig)
				.orElse(null);

		List<RealmConfigDocument.PermissionConfig> permissions = this.permissionService == null
				? List.of()
				: this.permissionService.findAllByRealm(realmId).stream()
						.sorted(Comparator.comparing(Permission::name))
						.map(p -> new RealmConfigDocument.PermissionConfig(p.name(), p.description()))
						.toList();

		List<Role> realmRoles = this.roleService.findAllByRealm(realmId);
		Map<UUID, List<String>> permissionNamesByRole = (realmRoles.isEmpty() || this.permissionService == null)
				? Map.of()
				: this.permissionService.findPermissionNamesByRoleForRealm(realmId);
		List<RealmConfigDocument.RoleConfig> roles = realmRoles.stream()
				.sorted(Comparator.comparing(Role::name))
				.map(role -> {
					List<String> rolePerms = permissionNamesByRole.getOrDefault(role.id(), List.of());
					return new RealmConfigDocument.RoleConfig(
							role.name(),
							role.description(),
							rolePerms.isEmpty() ? null : rolePerms
					);
				})
				.toList();

		List<Group> realmGroups = this.groupService.findAllByRealm(realmId);
		Map<UUID, List<String>> roleNamesByGroup = realmGroups.isEmpty()
				? Map.of()
				: this.groupService.findRoleNamesByGroupForRealm(realmId);
		List<RealmConfigDocument.GroupConfig> groups = realmGroups.stream()
				.sorted(Comparator.comparing(Group::name))
				.map(group -> new RealmConfigDocument.GroupConfig(
						group.name(),
						group.description(),
						roleNamesByGroup.getOrDefault(group.id(), List.of())
				))
				.toList();

		List<ResourceServer> realmResourceServers = this.resourceServerService.findAllByRealm(realmId);
		Map<UUID, String> serverIdentifierById = new HashMap<>();
		Map<UUID, List<ResourceServerScope>> scopesByServer = new HashMap<>();
		if (!realmResourceServers.isEmpty()) {
			for (ResourceServer rs : realmResourceServers) {
				serverIdentifierById.put(rs.id(), rs.identifier());
			}
			for (ResourceServerScope scope : this.resourceServerService.findAllScopesByRealm(realmId)) {
				scopesByServer.computeIfAbsent(scope.resourceServerId(), ignored -> new ArrayList<>()).add(scope);
			}
		}
		List<RealmConfigDocument.ResourceServerConfig> resourceServers = realmResourceServers.stream()
				.sorted(Comparator.comparing(ResourceServer::identifier))
				.map(rs -> new RealmConfigDocument.ResourceServerConfig(
						rs.identifier(),
						rs.name(),
						rs.description(),
						rs.accessTokenTtlSeconds(),
						rs.enabled(),
						scopesByServer.getOrDefault(rs.id(), List.of()).stream()
								.sorted(Comparator.comparing(ResourceServerScope::name))
								.map(s -> new RealmConfigDocument.ResourceServerScopeConfig(s.name(), s.description()))
								.toList()
				))
				.toList();

		Map<UUID, List<RealmConfigDocument.ClientApiAccessConfig>> apiAccessByClient = new HashMap<>();
		if (!realmResourceServers.isEmpty()) {
			for (ClientApiAccess access : this.resourceServerService.findAllClientApiAccessByRealm(realmId)) {
				String resourceIdentifier = serverIdentifierById.get(access.resourceServerId());
				if (resourceIdentifier == null) {
					continue;
				}
				apiAccessByClient
						.computeIfAbsent(access.registeredClientId(), ignored -> new ArrayList<>())
						.add(new RealmConfigDocument.ClientApiAccessConfig(
								resourceIdentifier,
								access.accessChannel().name(),
								access.enabled(),
								sortedCopy(access.allowedScopes())
						));
			}
		}

		List<IdentityProvider> realmIdps = this.identityProviderService.findAllByRealm(realmId);
		Map<UUID, String> idpAliasById = new HashMap<>();
		for (IdentityProvider idp : realmIdps) {
			idpAliasById.put(idp.id(), idp.alias());
		}

		Map<UUID, List<OAuth2ClientConnection>> connectionsByClient = new HashMap<>();
		for (OAuth2ClientConnection conn : this.clientConnectionService.findAllByRealm(realmId)) {
			connectionsByClient.computeIfAbsent(conn.registeredClientId(), ignored -> new ArrayList<>()).add(conn);
		}

		List<OAuth2Client> realmClients = this.oauth2ClientService.findAllByRealm(realmId);
		Map<UUID, String> clientIdById = new HashMap<>(realmClients.size());
		Map<UUID, String> m2mClientIdById = new HashMap<>();
		for (OAuth2Client client : realmClients) {
			clientIdById.put(client.id(), client.clientId());
			if (client.supportsClientCredentials()) {
				m2mClientIdById.put(client.id(), client.clientId());
			}
		}

		List<RealmConfigDocument.ClientConfig> clients = realmClients.stream()
				.sorted(Comparator.comparing(OAuth2Client::clientId))
				.map(client -> toClientConfig(
						client,
						apiAccessByClient.getOrDefault(client.id(), List.of()),
						toClientConnectionsConfig(connectionsByClient.getOrDefault(client.id(), List.of()), idpAliasById)
				))
				.toList();

		List<RealmConfigDocument.IdentityProviderConfig> identityProviders = realmIdps.stream()
				.sorted(Comparator.comparing(IdentityProvider::alias))
				.map(RealmExportService::toIdentityProviderConfig)
				.toList();

		RealmConfigDocument.SmtpConfig smtp = this.realmSmtpService.findByRealmId(realmId)
				.map(RealmExportService::toSmtpConfig)
				.orElse(null);

		RealmConfigDocument.AttackProtectionConfig attackProtection = exportAttackProtection(realmId);
		List<RealmConfigDocument.AccessRuleConfig> accessRules = exportAccessRules(realmId);
		List<RealmConfigDocument.EmailTemplateConfig> emailTemplates = exportEmailTemplates(realmId);
		List<RealmConfigDocument.WebhookConfig> webhooks = exportWebhooks(realmId);

		List<RealmConfigDocument.OrganizationConfig> organizations =
				exportOrganizations(realmId, idpAliasById, clientIdById, m2mClientIdById);

		RealmConfigDocument.RealmConfig realmConfig = new RealmConfigDocument.RealmConfig(
				realm.name(),
				realm.displayName(),
				realm.enabled(),
				securityPolicy,
				selfService,
				branding,
				forwardAuth,
				roles,
				groups,
				clients,
				identityProviders,
				smtp,
				resourceServers.isEmpty() ? null : resourceServers,
				null, // Legacy top-level botDetection superseded by attackProtection.botDetection
				organizations.isEmpty() ? null : organizations,
				permissions.isEmpty() ? null : permissions,
				attackProtection,
				accessRules.isEmpty() ? null : accessRules,
				emailTemplates.isEmpty() ? null : emailTemplates,
				webhooks.isEmpty() ? null : webhooks
		);

		return new RealmConfigDocument(
				RealmConfigDocument.CURRENT_FORMAT_VERSION,
				Instant.now(this.clock).truncatedTo(ChronoUnit.SECONDS),
				realmConfig
		);
	}

	private static RealmConfigDocument.BrandingConfig toBrandingConfig(RealmBranding branding) {
		return new RealmConfigDocument.BrandingConfig(
				branding.displayName(),
				branding.logoUrl(),
				branding.logoDarkUrl(),
				branding.faviconUrl(),
				branding.primaryColorLight(),
				branding.primaryColorDark(),
				branding.pageBgLight(),
				branding.pageBgDark(),
				branding.cardBgLight(),
				branding.cardBgDark(),
				branding.borderRadius(),
				branding.supportUrl(),
				branding.privacyUrl(),
				branding.termsUrl(),
				branding.footerText(),
				branding.hasThemeOverrides() ? branding.themeConfig() : null,
				branding.hasTextOverrides() ? branding.textOverrides() : null
		);
	}

	private static RealmConfigDocument.ForwardAuthConfig toForwardAuthConfig(RealmForwardAuth config) {
		return new RealmConfigDocument.ForwardAuthConfig(
				config.enabled(),
				sortedCopy(config.allowedHosts())
		);
	}

	private static RealmConfigDocument.ClientConfig toClientConfig(
			OAuth2Client client,
			List<RealmConfigDocument.ClientApiAccessConfig> apiAccess,
			RealmConfigDocument.ClientConnectionsConfig connections
	) {
		List<RealmConfigDocument.ClientApiAccessConfig> sortedApiAccess = apiAccess.isEmpty()
				? null
				: apiAccess.stream()
						.sorted(Comparator.comparing(RealmConfigDocument.ClientApiAccessConfig::resourceIdentifier)
								.thenComparing(RealmConfigDocument.ClientApiAccessConfig::channel))
						.toList();
		List<String> fingerprints = ClientApplicationIdsValidator.toFingerprintList(client.androidSha256Fingerprints());
		return new RealmConfigDocument.ClientConfig(
				client.clientId(),
				client.clientName(),
				client.enabled(),
				null, // Never export client secret or secret hash
				sortedCopy(client.authenticationMethods()),
				sortedCopy(client.grantTypes()),
				sortedCopy(client.redirectUris()),
				sortedCopy(client.postLogoutRedirectUris()),
				sortedCopy(client.scopes()),
				client.requirePkce(),
				client.requireConsent(),
				client.includeGroupsClaim(),
				client.accessTokenTtlSeconds(),
				client.refreshTokenTtlSeconds(),
				client.applicationType().name(),
				client.firstParty(),
				client.description(),
				client.allowedWebOrigins().isEmpty() ? null : sortedCopy(client.allowedWebOrigins()),
				client.applicationLoginUri(),
				client.nonVerifiableCallbackOverride(),
				client.jwkSetUrl(),
				client.tokenEndpointAuthSigningAlg(),
				client.x509CertificateSubjectDn(),
				sortedApiAccess,
				connections,
				client.iosTeamId(),
				client.iosBundleId(),
				client.androidPackageName(),
				fingerprints.isEmpty() ? null : sortedCopy(fingerprints),
				client.loginExperience() != null && client.loginExperience() != ClientLoginExperience.INDIVIDUALS
						? client.loginExperience().name()
						: null,
				client.allowAnyOrgM2m() ? Boolean.TRUE : null,
				client.showOrgPrompt() ? Boolean.TRUE : null,
				client.backchannelLogoutUri(),
				client.backchannelLogoutSessionRequired() ? Boolean.TRUE : null,
				toClaimTemplateConfigs(client.claimTemplates())
		);
	}

	private static List<RealmConfigDocument.ClaimTemplateConfig> toClaimTemplateConfigs(List<ClaimTemplateRule> rules) {
		if (rules == null || rules.isEmpty()) {
			return null;
		}
		return rules.stream()
				.map(rule -> new RealmConfigDocument.ClaimTemplateConfig(
						rule.claimName(),
						rule.source().name(),
						rule.path(),
						rule.staticValue(),
						rule.target().name()
				))
				.toList();
	}

	private static RealmConfigDocument.ClientConnectionsConfig toClientConnectionsConfig(
			List<OAuth2ClientConnection> rows,
			Map<UUID, String> idpAliasById
	) {
		if (rows == null || rows.isEmpty()) {
			return null;
		}
		boolean passwordEnabled = true;
		boolean passkeyEnabled = true;
		List<String> disabledIdps = new ArrayList<>();
		for (OAuth2ClientConnection row : rows) {
			switch (row.connectionType()) {
				case PASSWORD -> passwordEnabled = row.enabled();
				case PASSKEY -> passkeyEnabled = row.enabled();
				case IDP -> {
					if (!row.enabled() && row.idpId() != null) {
						String alias = idpAliasById.get(row.idpId());
						if (alias != null) {
							disabledIdps.add(alias);
						}
					}
				}
			}
		}
		if (passwordEnabled && passkeyEnabled && disabledIdps.isEmpty()) {
			return null;
		}
		List<String> sortedDisabledIdps = disabledIdps.isEmpty() ? null : sortedCopy(disabledIdps);
		return new RealmConfigDocument.ClientConnectionsConfig(passwordEnabled, passkeyEnabled, sortedDisabledIdps);
	}

	private static RealmConfigDocument.IdentityProviderConfig toIdentityProviderConfig(IdentityProvider idp) {
		return new RealmConfigDocument.IdentityProviderConfig(
				idp.alias(),
				idp.preset().key(),
				idp.displayName(),
				idp.enabled(),
				idp.clientId(),
				null, // Never export IdP client secret
				idp.issuerUri(),
				idp.authorizationUri(),
				idp.tokenUri(),
				idp.userInfoUri(),
				idp.jwkSetUri(),
				idp.scopes(),
				idp.userIdAttribute(),
				idp.emailAttribute(),
				idp.nameAttribute(),
				idp.autoCreateUsers()
		);
	}

	private static RealmConfigDocument.SmtpConfig toSmtpConfig(RealmSmtpSettings smtp) {
		return new RealmConfigDocument.SmtpConfig(
				smtp.enabled(),
				smtp.providerType().name(),
				smtp.providerRegion(),
				smtp.providerDomain(),
				null, // Never export API key
				smtp.host(),
				smtp.port(),
				smtp.username(),
				null, // Never export SMTP password
				smtp.fromAddress(),
				smtp.fromName(),
				smtp.starttlsEnabled(),
				smtp.sslEnabled()
		);
	}

	private List<RealmConfigDocument.OrganizationConfig> exportOrganizations(
			UUID realmId,
			Map<UUID, String> idpAliasById,
			Map<UUID, String> clientIdById,
			Map<UUID, String> m2mClientIdById
	) {
		if (this.organizationService == null) {
			return List.of();
		}
		OrganizationExportSnapshot snapshot = this.organizationService.loadExportSnapshot(realmId);
		List<Organization> orgs = snapshot.organizations();
		if (orgs.isEmpty()) {
			return List.of();
		}
		return orgs.stream()
				.sorted(Comparator.comparing(Organization::name))
				.map(org -> {
					Map<String, String> metadata = new TreeMap<>(
							snapshot.metadataByOrg().getOrDefault(org.id(), Map.of()));
					List<RealmConfigDocument.OrganizationRoleConfig> orgRoles = snapshot.rolesByOrg()
							.getOrDefault(org.id(), List.of()).stream()
							.sorted(Comparator.comparing(OrganizationRole::name))
							.map(r -> new RealmConfigDocument.OrganizationRoleConfig(r.name(), r.description()))
							.toList();
					List<RealmConfigDocument.OrganizationGroupConfig> orgGroups = snapshot.linkedGroupsByOrg()
							.getOrDefault(org.id(), List.of()).stream()
							.sorted(Comparator.comparing(OrganizationService.OrganizationExportGroup::groupName))
							.map(gv -> new RealmConfigDocument.OrganizationGroupConfig(
									gv.groupName(),
									gv.orgRoleNames().stream().sorted().toList()
							))
							.toList();
					List<RealmConfigDocument.OrganizationConnectionConfig> orgConnections = snapshot.connectionsByOrg()
							.getOrDefault(org.id(), List.of()).stream()
							.map(conn -> {
								String alias = conn.connectionType() == ClientConnectionType.IDP && conn.idpId() != null
										? idpAliasById.get(conn.idpId())
										: null;
								if (conn.connectionType() == ClientConnectionType.IDP && alias == null) {
									return null;
								}
								return new RealmConfigDocument.OrganizationConnectionConfig(
										conn.connectionType().name(),
										alias,
										conn.enabled()
								);
							})
							.filter(java.util.Objects::nonNull)
							.sorted(Comparator.comparing(RealmConfigDocument.OrganizationConnectionConfig::type)
									.thenComparing(c -> c.alias() == null ? "" : c.alias()))
							.toList();
					List<String> applications = snapshot.applicationClientIdsByOrg()
							.getOrDefault(org.id(), java.util.Set.of()).stream()
							.map(clientIdById::get)
							.filter(java.util.Objects::nonNull)
							.sorted()
							.toList();
					List<String> m2mClients = snapshot.m2mClientIdsByOrg()
							.getOrDefault(org.id(), java.util.Set.of()).stream()
							.map(m2mClientIdById::get)
							.filter(java.util.Objects::nonNull)
							.sorted()
							.toList();
					List<RealmConfigDocument.OrganizationDomainConfig> domains = snapshot.domainsByOrg()
							.getOrDefault(org.id(), List.of()).stream()
							.sorted(Comparator.comparing(OrganizationDomain::domain))
							// Never export verificationToken or status; imported domains always start PENDING.
							.map(d -> new RealmConfigDocument.OrganizationDomainConfig(d.domain(), d.discoveryEnabled()))
							.toList();
					return new RealmConfigDocument.OrganizationConfig(
							org.name(),
							org.displayName(),
							org.logoUrl(),
							org.primaryColor(),
							org.pageBackgroundColor(),
							org.thirdPartyAccessPolicy() != null ? org.thirdPartyAccessPolicy().name() : null,
							org.perAppAccessEnabled(),
							metadata.isEmpty() ? null : metadata,
							orgRoles,
							orgGroups,
							orgConnections,
							applications,
							m2mClients,
							domains.isEmpty() ? null : domains
					);
				})
				.toList();
	}

	private RealmConfigDocument.AttackProtectionConfig exportAttackProtection(UUID realmId) {
		if (this.attackProtectionSettingsService == null) {
			return null;
		}
		RealmAttackProtection ap = this.attackProtectionSettingsService.getOrDefaults(realmId);
		if (ap.updatedAt() == null) {
			return null;
		}
		RealmConfigDocument.BruteForceConfig bruteForce = isBruteForceCustomized(ap)
				? new RealmConfigDocument.BruteForceConfig(
						ap.bruteForceEnabled(),
						ap.bruteForceUseCustom(),
						ap.maxFailedAttempts(),
						ap.failureWindowSeconds(),
						ap.lockoutDurationSeconds(),
						blankToNull(ap.bruteForceAllowlist())
				)
				: null;
		RealmConfigDocument.SuspiciousIpThrottlingConfig ipThrottling = isIpThrottlingCustomized(ap)
				? new RealmConfigDocument.SuspiciousIpThrottlingConfig(
						ap.ipThrottleEnabled(),
						ap.ipThrottleMode() != null ? ap.ipThrottleMode().name() : IpThrottleMode.ACTIVE.name(),
						ap.ipThrottleUseCustom(),
						ap.ipDistinctUsernamesThreshold(),
						ap.ipMaxFailedAttempts(),
						ap.ipThrottleWindowSeconds(),
						ap.ipBlockDurationSeconds(),
						blankToNull(ap.ipThrottleAllowlist())
				)
				: null;
		RealmConfigDocument.BreachedPasswordsConfig breachedPasswords = isHibpCustomized(ap)
				? new RealmConfigDocument.BreachedPasswordsConfig(
						ap.hibpEnabled(),
						ap.hibpAction() != null ? ap.hibpAction().name() : HibpAction.WARN.name(),
						ap.hibpProtectSignup(),
						ap.hibpProtectPasswordReset(),
						ap.hibpProtectPasswordChange(),
						ap.hibpTimeoutMs(),
						ap.hibpFailOpen()
				)
				: null;
		RealmConfigDocument.BotDetectionConfig botDetection = isBotDetectionCustomized(ap)
				? new RealmConfigDocument.BotDetectionConfig(
						ap.turnstileEnabled(),
						ap.botProvider().name(),
						ap.turnstileSiteKey(),
						null, // Never export bot detection secret key
						blankToNull(ap.turnstileIpAllowlist()),
						ap.turnstileLoginPolicy().name(),
						ap.turnstileSignupPolicy().name(),
						ap.turnstilePasswordResetPolicy().name(),
						ap.turnstileFailureThreshold(),
						ap.turnstileFailOpen(),
						ap.altchaDifficulty(),
						ap.altchaChallengeTtlSeconds()
				)
				: null;
		RealmConfigDocument.SignupProtectionConfig signupProtection = isSignupProtectionCustomized(ap)
				? new RealmConfigDocument.SignupProtectionConfig(
						ap.blockDisposableEmails(),
						ap.blockEmailSubaddresses(),
						ap.preventUserEnumeration()
				)
				: null;
		if (bruteForce == null
				&& ipThrottling == null
				&& breachedPasswords == null
				&& botDetection == null
				&& signupProtection == null) {
			return null;
		}
		return new RealmConfigDocument.AttackProtectionConfig(
				bruteForce,
				ipThrottling,
				breachedPasswords,
				botDetection,
				signupProtection
		);
	}

	private List<RealmConfigDocument.AccessRuleConfig> exportAccessRules(UUID realmId) {
		if (this.accessRuleService == null) {
			return List.of();
		}
		return this.accessRuleService.listByRealm(realmId, null, null).stream()
				.sorted(Comparator.comparing((RealmAccessRule r) -> r.ruleType().name())
						.thenComparing(r -> r.matchType().name())
						.thenComparing(RealmAccessRule::value))
				.map(r -> new RealmConfigDocument.AccessRuleConfig(
						r.ruleType().name(),
						r.matchType().name(),
						r.value(),
						r.reason()
				))
				.toList();
	}

	private List<RealmConfigDocument.EmailTemplateConfig> exportEmailTemplates(UUID realmId) {
		if (this.emailTemplateService == null) {
			return List.of();
		}
		return this.emailTemplateService.listByRealm(realmId).stream()
				.filter(t -> isEmailTemplateCustomized(t, DefaultEmailTemplates.defaultFor(realmId, t.templateKey(), null)))
				.sorted(Comparator.comparing(t -> t.templateKey().name()))
				.map(t -> new RealmConfigDocument.EmailTemplateConfig(
						t.templateKey().name(),
						t.enabled(),
						t.fromAddress(),
						t.subject(),
						t.bodyHtml(),
						t.bodyText(),
						t.redirectUrl(),
						t.urlLifetimeSeconds()
				))
				.toList();
	}

	private List<RealmConfigDocument.WebhookConfig> exportWebhooks(UUID realmId) {
		if (this.webhookService == null) {
			return List.of();
		}
		return this.webhookService.findAllByRealm(realmId).stream()
				.sorted(Comparator.comparing(RealmWebhook::name)
						.thenComparing(RealmWebhook::targetUrl)
						.thenComparing(RealmWebhook::id))
				.map(w -> new RealmConfigDocument.WebhookConfig(
						w.name(),
						w.targetUrl(),
						w.enabled(),
						sortedCopy(w.eventTypes()),
						null // Never export webhook signing secret
				))
				.toList();
	}

	static boolean isBruteForceCustomized(RealmAttackProtection ap) {
		return !ap.bruteForceEnabled()
				|| ap.bruteForceUseCustom()
				|| ap.maxFailedAttempts() != RealmAttackProtection.DEFAULT_MAX_FAILED_ATTEMPTS
				|| ap.failureWindowSeconds() != RealmAttackProtection.DEFAULT_FAILURE_WINDOW_SECONDS
				|| ap.lockoutDurationSeconds() != RealmAttackProtection.DEFAULT_LOCKOUT_DURATION_SECONDS
				|| blankToNull(ap.bruteForceAllowlist()) != null;
	}

	static boolean isIpThrottlingCustomized(RealmAttackProtection ap) {
		return !ap.ipThrottleEnabled()
				|| ap.ipThrottleMode() != IpThrottleMode.ACTIVE
				|| ap.ipThrottleUseCustom()
				|| ap.ipDistinctUsernamesThreshold() != RealmAttackProtection.DEFAULT_IP_DISTINCT_USERNAMES_THRESHOLD
				|| ap.ipMaxFailedAttempts() != RealmAttackProtection.DEFAULT_IP_MAX_FAILED_ATTEMPTS
				|| ap.ipThrottleWindowSeconds() != RealmAttackProtection.DEFAULT_IP_THROTTLE_WINDOW_SECONDS
				|| ap.ipBlockDurationSeconds() != RealmAttackProtection.DEFAULT_IP_BLOCK_DURATION_SECONDS
				|| blankToNull(ap.ipThrottleAllowlist()) != null;
	}

	static boolean isHibpCustomized(RealmAttackProtection ap) {
		return ap.hibpEnabled()
				|| ap.hibpAction() != HibpAction.WARN
				|| !ap.hibpProtectSignup()
				|| !ap.hibpProtectPasswordReset()
				|| !ap.hibpProtectPasswordChange()
				|| ap.hibpTimeoutMs() != RealmAttackProtection.DEFAULT_HIBP_TIMEOUT_MS
				|| !ap.hibpFailOpen();
	}

	static boolean isBotDetectionCustomized(RealmAttackProtection ap) {
		return ap.turnstileEnabled()
				|| ap.botProvider() != BotDetectionProvider.TURNSTILE
				|| blankToNull(ap.turnstileSiteKey()) != null
				|| ap.hasTurnstileSecret()
				|| blankToNull(ap.turnstileIpAllowlist()) != null
				|| ap.turnstileLoginPolicy() != TurnstilePolicy.NEVER
				|| ap.turnstileSignupPolicy() != TurnstilePolicy.NEVER
				|| ap.turnstilePasswordResetPolicy() != TurnstilePolicy.NEVER
				|| ap.turnstileFailureThreshold() != RealmAttackProtection.DEFAULT_TURNSTILE_FAILURE_THRESHOLD
				|| !ap.turnstileFailOpen()
				|| ap.altchaDifficulty() != RealmAttackProtection.DEFAULT_ALTCHA_DIFFICULTY
				|| ap.altchaChallengeTtlSeconds() != RealmAttackProtection.DEFAULT_ALTCHA_TTL_SECONDS;
	}

	static boolean isSignupProtectionCustomized(RealmAttackProtection ap) {
		return ap.blockDisposableEmails()
				|| ap.blockEmailSubaddresses()
				|| ap.preventUserEnumeration();
	}

	static boolean isEmailTemplateCustomized(RealmEmailTemplate template, RealmEmailTemplate factoryDefault) {
		return template.enabled() != factoryDefault.enabled()
				|| !Objects.equals(template.fromAddress(), factoryDefault.fromAddress())
				|| !Objects.equals(template.subject(), factoryDefault.subject())
				|| !Objects.equals(template.bodyHtml(), factoryDefault.bodyHtml())
				|| !Objects.equals(template.bodyText(), factoryDefault.bodyText())
				|| !Objects.equals(template.redirectUrl(), factoryDefault.redirectUrl())
				|| !Objects.equals(template.urlLifetimeSeconds(), factoryDefault.urlLifetimeSeconds());
	}

	private static String blankToNull(String value) {
		return (value == null || value.isBlank()) ? null : value;
	}

	private static List<String> sortedCopy(List<String> values) {
		if (values == null || values.isEmpty()) {
			return List.of();
		}
		return values.stream().sorted().toList();
	}

}
