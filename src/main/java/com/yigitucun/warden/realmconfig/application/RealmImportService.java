package com.yigitucun.warden.realmconfig.application;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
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

import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.application.EmailIdentifierNormalizer;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.IpAllowListMatcher;
import com.yigitucun.warden.attackprotection.domain.IpThrottleMode;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.client.application.ClientApplicationIdsValidator;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.ClientConnectionValidationException;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.client.domain.ClaimTemplateTarget;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.DefaultEmailTemplates;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.organization.application.OrganizationDomainService;
import com.yigitucun.warden.organization.application.OrganizationDomainValidator;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.permission.domain.Permission;
import com.yigitucun.warden.realm.application.RealmAlreadyExistsException;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.AccountLinkingMode;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.SubFormat;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import com.yigitucun.warden.resourceserver.domain.ResourceServerScope;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class RealmImportService {

	public static final String STARTUP_SECRET_ENV_PREFIX = "WARDEN_IMPORT_SECRET_";

	private static final Pattern PLACEHOLDER_PATTERN = Pattern.compile("\\$\\{([^}]*)\\}");
	private static final Pattern ENV_VAR_NAME_PATTERN = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*$");

	private static final int MAX_WEBHOOK_NAME_LENGTH = 128;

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
	private final OrganizationDomainService organizationDomainService;
	private final PermissionService permissionService;
	private final AccessRuleService accessRuleService;
	private final EmailTemplateService emailTemplateService;
	private final WebhookService webhookService;
	private final RealmConfigCodec codec;
	private final Function<String, String> envResolver;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	@Autowired
	public RealmImportService(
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
			OrganizationDomainService organizationDomainService,
			PermissionService permissionService,
			AccessRuleService accessRuleService,
			EmailTemplateService emailTemplateService,
			WebhookService webhookService,
			RealmConfigCodec codec,
			@Nullable PlatformTransactionManager transactionManager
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
				organizationDomainService,
				permissionService,
				accessRuleService,
				emailTemplateService,
				webhookService,
				codec,
				System::getenv,
				transactionManager
		);
	}

	public RealmImportService(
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
			Function<String, String> envResolver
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
				envResolver
		);
	}

	public RealmImportService(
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
			Function<String, String> envResolver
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
				envResolver
		);
	}

	public RealmImportService(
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
			Function<String, String> envResolver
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
				envResolver
		);
	}

	public RealmImportService(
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
			Function<String, String> envResolver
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
				codec,
				envResolver,
				null
		);
	}

	public RealmImportService(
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
			Function<String, String> envResolver,
			@Nullable PlatformTransactionManager transactionManager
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
				permissionService,
				null,
				null,
				null,
				codec,
				envResolver,
				transactionManager
		);
	}

	public RealmImportService(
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
			OrganizationDomainService organizationDomainService,
			PermissionService permissionService,
			AccessRuleService accessRuleService,
			EmailTemplateService emailTemplateService,
			WebhookService webhookService,
			RealmConfigCodec codec,
			Function<String, String> envResolver,
			@Nullable PlatformTransactionManager transactionManager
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
		this.organizationDomainService = organizationDomainService;
		this.permissionService = permissionService;
		this.accessRuleService = accessRuleService;
		this.emailTemplateService = emailTemplateService;
		this.webhookService = webhookService;
		this.codec = codec;
		this.envResolver = envResolver != null ? envResolver : System::getenv;
		if (transactionManager != null) {
			TransactionTemplate readTemplate = new TransactionTemplate(transactionManager);
			readTemplate.setReadOnly(true);
			this.readTx = readTemplate;
			this.writeTx = new TransactionTemplate(transactionManager);
		}
		else {
			this.readTx = TransactionOperations.withoutTransaction();
			this.writeTx = TransactionOperations.withoutTransaction();
		}
	}

	public RealmImportSummary importConfig(byte[] payload, RealmExportFormat format, RealmImportStrategy strategy) {
		RealmConfigDocument document = this.codec.parse(payload, format);
		return importDocument(document, strategy, null, true);
	}

	public RealmImportSummary importConfigForRealm(
			String expectedRealmSlug,
			byte[] payload,
			RealmExportFormat format,
			RealmImportStrategy strategy
	) {
		return importConfigForRealm(expectedRealmSlug, payload, format, strategy, true);
	}

	public RealmImportSummary importConfigForRealm(
			String expectedRealmSlug,
			byte[] payload,
			RealmExportFormat format,
			RealmImportStrategy strategy,
			boolean allowRealmStatusChange
	) {
		RealmConfigDocument document = this.codec.parse(payload, format);
		validateDocumentStructure(document);
		String documentSlug = document.realm().slug().trim();
		if (expectedRealmSlug == null || !expectedRealmSlug.equals(documentSlug)) {
			throw new RealmConfigException(
					"Imported configuration slug '" + documentSlug
							+ "' does not match target realm '" + expectedRealmSlug + "'");
		}
		return importDocument(document, strategy, null, allowRealmStatusChange);
	}

	public RealmImportSummary importConfig(String content, RealmExportFormat format, RealmImportStrategy strategy) {
		RealmConfigDocument document = this.codec.parse(content, format);
		return importDocument(document, strategy, null, true);
	}

	public RealmImportSummary importConfig(
			String content,
			RealmExportFormat format,
			RealmImportStrategy strategy,
			Function<String, String> customEnvResolver
	) {
		RealmConfigDocument document = this.codec.parse(content, format);
		return importDocument(document, strategy, customEnvResolver != null ? customEnvResolver : this.envResolver, true);
	}

	public RealmImportSummary importStartupConfig(byte[] payload, RealmExportFormat format, RealmImportStrategy strategy) {
		return importStartupConfig(payload, format, strategy, this.envResolver);
	}

	public RealmImportSummary importStartupConfig(
			byte[] payload,
			RealmExportFormat format,
			RealmImportStrategy strategy,
			Function<String, String> customEnvResolver
	) {
		RealmConfigDocument document = this.codec.parse(payload, format);
		return importDocument(document, strategy, customEnvResolver != null ? customEnvResolver : this.envResolver, true);
	}

	public RealmImportSummary importDocument(RealmConfigDocument document, RealmImportStrategy strategy) {
		return importDocument(document, strategy, null, true);
	}

	public RealmImportSummary importDocument(
			RealmConfigDocument document,
			RealmImportStrategy strategy,
			boolean allowRealmStatusChange
	) {
		return importDocument(document, strategy, null, allowRealmStatusChange);
	}

	private RealmImportSummary importDocument(
			RealmConfigDocument document,
			RealmImportStrategy strategy,
			Function<String, String> activeEnvResolver,
			boolean allowRealmStatusChange
	) {
		RealmImportStrategy effectiveStrategy = strategy != null ? strategy : RealmImportStrategy.SKIP_EXISTING;
		validateDocumentStructure(document);

		RealmConfigDocument.RealmConfig cfg = document.realm();
		String slug = cfg.slug().trim();

		// 1. Short read-only probe to fail fast on CREATE_ONLY and avoid unnecessary DNS/Argon2 work on SKIP_EXISTING.
		RealmConfigDocument.BotDetectionConfig effectiveBotCfg = effectiveBotDetection(cfg);
		record ExistingImportState(
				boolean realmExists,
				boolean smtpExists,
				boolean botDetectionCustomized,
				Set<String> clientIds,
				Set<String> idpAliases,
				Set<String> webhookNames
		) {
		}
		ExistingImportState existingState = this.readTx.execute(status -> {
			Optional<Realm> existingRealmOpt = this.realmService.findByName(slug);
			if (existingRealmOpt.isEmpty()) {
				return new ExistingImportState(false, false, false, Set.of(), Set.of(), Set.of());
			}
			if (effectiveStrategy == RealmImportStrategy.CREATE_ONLY) {
				throw new RealmAlreadyExistsException(slug);
			}
			if (effectiveStrategy != RealmImportStrategy.SKIP_EXISTING) {
				return new ExistingImportState(true, false, false, Set.of(), Set.of(), Set.of());
			}
			UUID existingRealmId = existingRealmOpt.get().id();
			boolean smtpExists = cfg.smtp() != null && this.realmSmtpService.findByRealmId(existingRealmId).isPresent();
			boolean botCustomized = effectiveBotCfg != null
					&& this.attackProtectionSettingsService != null
					&& RealmExportService.isBotDetectionCustomized(
							this.attackProtectionSettingsService.getOrDefaults(existingRealmId));
			Set<String> existingClients = new HashSet<>();
			if (!cfg.clients().isEmpty()) {
				for (OAuth2Client c : this.oauth2ClientService.findAllByRealm(existingRealmId)) {
					existingClients.add(c.clientId());
				}
			}
			Set<String> existingIdps = new HashSet<>();
			if (!cfg.identityProviders().isEmpty()) {
				for (IdentityProvider idp : this.identityProviderService.findAllByRealm(existingRealmId)) {
					existingIdps.add(idp.alias().toLowerCase(Locale.ROOT));
				}
			}
			Set<String> existingWebhookNames = new HashSet<>();
			if (!cfg.webhooks().isEmpty() && this.webhookService != null) {
				for (RealmWebhook webhook : this.webhookService.findAllByRealm(existingRealmId)) {
					existingWebhookNames.add(webhook.name());
				}
			}
			return new ExistingImportState(true, smtpExists, botCustomized, existingClients, existingIdps, existingWebhookNames);
		});

		// 2. Strictly outside any DB transaction: resolve secrets, validate outbound URLs/DNS, and hash client secrets.
		String preparedBotSecret = null;
		if (effectiveBotCfg != null
				&& this.attackProtectionSettingsService != null
				&& !(existingState.botDetectionCustomized() && effectiveStrategy == RealmImportStrategy.SKIP_EXISTING)) {
			preparedBotSecret = resolveSecret(effectiveBotCfg.secretKey(), activeEnvResolver);
		}

		RealmSmtpService.PreparedProviderSettings preparedSmtp = null;
		if (cfg.smtp() != null
				&& !(existingState.smtpExists() && effectiveStrategy == RealmImportStrategy.SKIP_EXISTING)) {
			String resolvedPassword = resolveSecret(cfg.smtp().password(), activeEnvResolver);
			String resolvedApiKey = resolveSecret(cfg.smtp().apiKey(), activeEnvResolver);
			EmailProviderType providerType = EmailProviderType.parse(cfg.smtp().providerType());
			preparedSmtp = this.realmSmtpService.prepareProviderSettings(
					cfg.smtp().enabled(),
					providerType,
					cfg.smtp().providerRegion(),
					cfg.smtp().providerDomain(),
					resolvedApiKey,
					false,
					cfg.smtp().host(),
					cfg.smtp().port(),
					cfg.smtp().username(),
					resolvedPassword,
					false,
					cfg.smtp().fromAddress(),
					cfg.smtp().fromName(),
					cfg.smtp().starttlsEnabled(),
					cfg.smtp().sslEnabled()
			);
		}

		Map<String, OAuth2ClientService.PreparedClientInput> preparedClients = new LinkedHashMap<>();
		for (RealmConfigDocument.ClientConfig clientCfg : cfg.clients()) {
			String clientId = clientCfg.clientId().trim();
			if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING && existingState.clientIds().contains(clientId)) {
				continue;
			}
			String resolvedSecret = resolveSecret(clientCfg.clientSecret(), activeEnvResolver);
			OAuth2ClientSettings settings = toClientSettings(clientCfg);
			preparedClients.put(clientId, this.oauth2ClientService.prepareClientInput(settings, resolvedSecret));
		}

		Map<String, IdentityProviderService.PreparedIdentityProviderInput> preparedIdps = new LinkedHashMap<>();
		for (RealmConfigDocument.IdentityProviderConfig idpCfg : cfg.identityProviders()) {
			IdentityProviderPreset preset = IdentityProviderPreset.parse(idpCfg.preset());
			String alias = (idpCfg.alias() == null || idpCfg.alias().isBlank())
					? preset.key()
					: idpCfg.alias().trim().toLowerCase(Locale.ROOT);
			if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING && existingState.idpAliases().contains(alias)) {
				continue;
			}
			String resolvedSecret = resolveSecret(idpCfg.clientSecret(), activeEnvResolver);
			preparedIdps.put(alias, this.identityProviderService.prepareInput(
					preset,
					alias,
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
					idpCfg.nameAttribute()
			));
		}

		Map<String, WebhookService.PreparedWebhookInput> preparedWebhooks = new LinkedHashMap<>();
		if (this.webhookService != null) {
			for (RealmConfigDocument.WebhookConfig whCfg : cfg.webhooks()) {
				String whName = whCfg.name().trim();
				if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING
						&& existingState.webhookNames().contains(whName)) {
					continue;
				}
				String resolvedSecret = resolveSecret(whCfg.secret(), activeEnvResolver);
				try {
					preparedWebhooks.put(whName, this.webhookService.prepareInput(
							whName, whCfg.targetUrl(), whCfg.eventTypes(), resolvedSecret));
				}
				catch (RuntimeException ex) {
					throw new RealmConfigException("Invalid webhook '" + whName + "': " + ex.getMessage(), ex);
				}
			}
		}

		// 3. Single short atomic write transaction using pre-validated and pre-hashed inputs.
		final String finalBotSecret = preparedBotSecret;
		final RealmSmtpService.PreparedProviderSettings finalPreparedSmtp = preparedSmtp;
		return this.writeTx.execute(status -> executeImportWrite(
				cfg,
				slug,
				effectiveStrategy,
				activeEnvResolver,
				allowRealmStatusChange,
				finalBotSecret,
				finalPreparedSmtp,
				preparedClients,
				preparedIdps,
				preparedWebhooks
		));
	}

	private RealmImportSummary executeImportWrite(
			RealmConfigDocument.RealmConfig cfg,
			String slug,
			RealmImportStrategy effectiveStrategy,
			Function<String, String> activeEnvResolver,
			boolean allowRealmStatusChange,
			@Nullable String preparedBotSecret,
			RealmSmtpService.@Nullable PreparedProviderSettings preparedSmtp,
			Map<String, OAuth2ClientService.PreparedClientInput> preparedClients,
			Map<String, IdentityProviderService.PreparedIdentityProviderInput> preparedIdps,
			Map<String, WebhookService.PreparedWebhookInput> preparedWebhooks
	) {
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
				realm = applyRealmSettings(realm, cfg, true, allowRealmStatusChange);
				updated++;
			}
		}
		else {
			String displayName = (cfg.displayName() == null || cfg.displayName().isBlank())
					? slug
					: cfg.displayName().trim();
			realm = this.realmService.create(slug, displayName);
			realm = applyRealmSettings(realm, cfg, false, allowRealmStatusChange);
			created++;
		}

		UUID realmId = realm.id();

		validateRolePermissionReferences(realmId, cfg);
		validateGroupRoleReferences(realmId, cfg);
		validateClientApiAccessReferences(realmId, cfg);
		validateClientConnectionReferences(realmId, cfg);
		validateOrganizationReferences(realmId, cfg);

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

		// Apply full attackProtection (and/or legacy top-level botDetection) AFTER applyRealmSettings
		// so securityPolicy brute-force values are never clobbered when attackProtection.bruteForce is omitted.
		if (this.attackProtectionSettingsService != null
				&& (cfg.attackProtection() != null || cfg.botDetection() != null)) {
			int[] apCounters = applyAttackProtection(
					realmId,
					existingRealmOpt.isPresent(),
					cfg,
					effectiveStrategy,
					activeEnvResolver,
					preparedBotSecret
			);
			created += apCounters[0];
			updated += apCounters[1];
			skipped += apCounters[2];
		}

		if (cfg.smtp() != null) {
			boolean smtpExists = this.realmSmtpService.findByRealmId(realmId).isPresent();
			if (smtpExists && effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				if (preparedSmtp != null) {
					this.realmSmtpService.savePreparedProviderSettings(realmId, preparedSmtp);
				}
				else {
					String resolvedPassword = resolveSecret(cfg.smtp().password(), activeEnvResolver);
					String resolvedApiKey = resolveSecret(cfg.smtp().apiKey(), activeEnvResolver);
					EmailProviderType providerType = EmailProviderType.parse(cfg.smtp().providerType());
					this.realmSmtpService.saveProviderSettings(
							realmId,
							cfg.smtp().enabled(),
							providerType,
							cfg.smtp().providerRegion(),
							cfg.smtp().providerDomain(),
							resolvedApiKey,
							false,
							cfg.smtp().host(),
							cfg.smtp().port(),
							cfg.smtp().username(),
							resolvedPassword,
							false,
							cfg.smtp().fromAddress(),
							cfg.smtp().fromName(),
							cfg.smtp().starttlsEnabled(),
							cfg.smtp().sslEnabled()
					);
				}
				if (smtpExists) {
					updated++;
				}
				else {
					created++;
				}
			}
		}

		if (this.permissionService != null) {
			for (RealmConfigDocument.PermissionConfig permCfg : cfg.permissions()) {
				String permName;
				try {
					permName = PermissionService.normalizeName(permCfg.name());
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException("Invalid permission name in configuration: " + ex.getMessage(), ex);
				}
				Optional<Permission> existingPerm = this.permissionService.findByName(realmId, permName);
				if (existingPerm.isEmpty()) {
					this.permissionService.create(realmId, permName, permCfg.description());
					created++;
				}
				else if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
					skipped++;
				}
				else {
					this.permissionService.updateDescription(realmId, existingPerm.get().id(), permCfg.description());
					updated++;
				}
			}
		}

		Map<String, Permission> permissionsByName = new LinkedHashMap<>();
		if (this.permissionService != null) {
			for (Permission permission : this.permissionService.findAllByRealm(realmId)) {
				permissionsByName.put(permission.name(), permission);
			}
		}

		for (RealmConfigDocument.RoleConfig roleCfg : cfg.roles()) {
			String roleName = roleCfg.name().trim();
			Optional<Role> existingRole = this.roleService.findByName(realmId, roleName);
			if (existingRole.isEmpty()) {
				Role createdRole = this.roleService.create(realmId, roleName, roleCfg.description());
				if (this.permissionService != null && !roleCfg.permissions().isEmpty()) {
					for (String rawPermName : roleCfg.permissions()) {
						Permission perm = permissionsByName.get(PermissionService.normalizeName(rawPermName));
						if (perm != null) {
							this.permissionService.assignPermissionToRole(realmId, createdRole.id(), perm.id());
						}
					}
				}
				created++;
			}
			else if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				Role updatedRole = this.roleService.updateDescription(realmId, existingRole.get().id(), roleCfg.description());
				if (this.permissionService != null) {
					syncRolePermissions(realmId, updatedRole.id(), roleCfg.permissions(), permissionsByName);
				}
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

		Map<String, ResourceServer> resourceServersByIdentifier = new LinkedHashMap<>();
		for (RealmConfigDocument.ResourceServerConfig rsCfg : cfg.resourceServers()) {
			String identifier = rsCfg.identifier().trim();
			boolean enabled = rsCfg.enabled() == null || rsCfg.enabled();
			Optional<ResourceServer> existingRs = this.resourceServerService.findByIdentifier(realmId, identifier);
			ResourceServer targetRs;
			if (existingRs.isEmpty()) {
				targetRs = this.resourceServerService.create(
						realmId,
						identifier,
						rsCfg.name(),
						rsCfg.description(),
						rsCfg.accessTokenTtlSeconds(),
						enabled
				);
				for (RealmConfigDocument.ResourceServerScopeConfig scopeCfg : rsCfg.scopes()) {
					this.resourceServerService.addScope(realmId, targetRs.id(), scopeCfg.name(), scopeCfg.description());
				}
				created++;
			}
			else if (effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				targetRs = existingRs.get();
				skipped++;
			}
			else {
				targetRs = this.resourceServerService.update(
						realmId,
						existingRs.get().id(),
						rsCfg.name(),
						rsCfg.description(),
						rsCfg.accessTokenTtlSeconds(),
						enabled
				);
				syncResourceServerScopes(realmId, targetRs.id(), rsCfg.scopes());
				updated++;
			}
			resourceServersByIdentifier.put(targetRs.identifier(), targetRs);
		}
		for (ResourceServer existing : this.resourceServerService.findAllByRealm(realmId)) {
			resourceServersByIdentifier.putIfAbsent(existing.identifier(), existing);
		}

		List<PendingClientConnections> pendingClientConnections = new ArrayList<>();
		for (RealmConfigDocument.ClientConfig clientCfg : cfg.clients()) {
			String clientId = clientCfg.clientId().trim();
			Optional<OAuth2Client> existingClient = this.oauth2ClientService.findByClientId(realmId, clientId);
			if (existingClient.isPresent() && effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
				continue;
			}
			OAuth2ClientService.PreparedClientInput prepared = preparedClients.get(clientId);
			if (prepared == null) {
				String resolvedSecret = resolveSecret(clientCfg.clientSecret(), activeEnvResolver);
				prepared = this.oauth2ClientService.prepareClientInput(toClientSettings(clientCfg), resolvedSecret);
			}
			if (existingClient.isEmpty()) {
				boolean enabled = !Boolean.FALSE.equals(clientCfg.enabled());
				OAuth2Client createdClient = this.oauth2ClientService
						.createPrepared(realmId, clientId, prepared, enabled, null)
						.client();
				applyClientApiAccess(realmId, createdClient.id(), clientCfg.apiAccess(), resourceServersByIdentifier);
				if (clientCfg.connections() != null) {
					pendingClientConnections.add(
							new PendingClientConnections(createdClient.id(), clientId, clientCfg.connections()));
				}
				created++;
			}
			else {
				OAuth2Client updatedClient = this.oauth2ClientService.updatePrepared(
						realmId, existingClient.get().id(), prepared, clientCfg.enabled(), null);
				applyClientApiAccess(realmId, updatedClient.id(), clientCfg.apiAccess(), resourceServersByIdentifier);
				if (clientCfg.connections() != null) {
					pendingClientConnections.add(
							new PendingClientConnections(updatedClient.id(), clientId, clientCfg.connections()));
				}
				updated++;
			}
		}

		for (RealmConfigDocument.IdentityProviderConfig idpCfg : cfg.identityProviders()) {
			IdentityProviderPreset preset = IdentityProviderPreset.parse(idpCfg.preset());
			String alias = (idpCfg.alias() == null || idpCfg.alias().isBlank())
					? preset.key()
					: idpCfg.alias().trim().toLowerCase(Locale.ROOT);
			Optional<IdentityProvider> existingIdp = this.identityProviderService.findByAlias(realmId, alias);
			if (existingIdp.isPresent() && effectiveStrategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
				continue;
			}
			IdentityProviderService.PreparedIdentityProviderInput prepared = preparedIdps.get(alias);
			if (prepared == null) {
				String resolvedSecret = resolveSecret(idpCfg.clientSecret(), activeEnvResolver);
				prepared = this.identityProviderService.prepareInput(
						preset,
						alias,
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
						idpCfg.nameAttribute()
				);
			}
			boolean enabled = idpCfg.enabled() == null || idpCfg.enabled();
			if (existingIdp.isEmpty()) {
				this.identityProviderService.createPrepared(realmId, prepared, enabled, idpCfg.autoCreateUsers());
				created++;
			}
			else {
				this.identityProviderService.updatePrepared(
						realmId,
						existingIdp.get().id(),
						prepared,
						idpCfg.autoCreateUsers(),
						idpCfg.enabled(),
						null
				);
				updated++;
			}
		}

		// Apply client connection overrides AFTER identity providers are imported so newly imported aliases resolve.
		Map<String, IdentityProvider> idpsByAlias = new HashMap<>();
		if (!pendingClientConnections.isEmpty() || !cfg.organizations().isEmpty()) {
			for (IdentityProvider idp : this.identityProviderService.findAllByRealm(realmId)) {
				idpsByAlias.put(idp.alias().toLowerCase(Locale.ROOT), idp);
			}
		}
		if (!pendingClientConnections.isEmpty()) {
			for (PendingClientConnections pending : pendingClientConnections) {
				applyClientConnections(realmId, pending, idpsByAlias);
			}
		}

		// Apply email templates AFTER clients so allowed redirect origins include newly imported clients.
		if (!cfg.emailTemplates().isEmpty() && this.emailTemplateService != null) {
			int[] templateCounters = importEmailTemplates(
					realmId, existingRealmOpt.isPresent(), cfg.emailTemplates(), effectiveStrategy);
			created += templateCounters[0];
			updated += templateCounters[1];
			skipped += templateCounters[2];
		}

		// Import organizations AFTER roles, groups, clients, and identity providers exist.
		if (!cfg.organizations().isEmpty() && this.organizationService != null) {
			int[] counters = importOrganizations(realmId, cfg.organizations(), idpsByAlias, effectiveStrategy);
			created += counters[0];
			updated += counters[1];
			skipped += counters[2];
		}

		if (!cfg.accessRules().isEmpty() && this.accessRuleService != null) {
			int[] ruleCounters = importAccessRules(realmId, cfg.accessRules(), effectiveStrategy);
			created += ruleCounters[0];
			updated += ruleCounters[1];
			skipped += ruleCounters[2];
		}

		if (!cfg.webhooks().isEmpty() && this.webhookService != null) {
			int[] webhookCounters = importWebhooks(
					realmId, cfg.webhooks(), preparedWebhooks, activeEnvResolver, effectiveStrategy);
			created += webhookCounters[0];
			updated += webhookCounters[1];
			skipped += webhookCounters[2];
		}

		return new RealmImportSummary(realmId, realm.name(), effectiveStrategy, created, updated, skipped);
	}

	private static OAuth2ClientSettings toClientSettings(RealmConfigDocument.ClientConfig clientCfg) {
		return new OAuth2ClientSettings(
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
				clientCfg.x509CertificateSubjectDn(),
				clientCfg.iosTeamId(),
				clientCfg.iosBundleId(),
				clientCfg.androidPackageName(),
				ClientApplicationIdsValidator.normalizeAndroidSha256Fingerprints(clientCfg.androidSha256Fingerprints()),
				ClientLoginExperience.parse(clientCfg.loginExperience()),
				Boolean.TRUE.equals(clientCfg.allowAnyOrgM2m()),
				Boolean.TRUE.equals(clientCfg.showOrgPrompt()),
				clientCfg.backchannelLogoutUri(),
				Boolean.TRUE.equals(clientCfg.backchannelLogoutSessionRequired()),
				toClaimTemplateRules(clientCfg.claimTemplates())
		);
	}

	private static List<ClaimTemplateRule> toClaimTemplateRules(List<RealmConfigDocument.ClaimTemplateConfig> configs) {
		if (configs == null || configs.isEmpty()) {
			return List.of();
		}
		return configs.stream()
				.map(cfg -> {
					if (cfg == null) {
						throw new RealmConfigException("Claim template entry must not be null");
					}
					try {
						return new ClaimTemplateRule(
								cfg.claimName(),
								ClaimTemplateSource.parse(cfg.source()),
								cfg.path(),
								cfg.staticValue(),
								ClaimTemplateTarget.parse(cfg.target())
						);
					}
					catch (IllegalArgumentException ex) {
						throw new RealmConfigException("Invalid claim template configuration: " + ex.getMessage(), ex);
					}
				})
				.toList();
	}

	String resolveSecret(String rawValue, Function<String, String> activeEnvResolver) {
		if (rawValue == null || rawValue.isBlank()) {
			return null;
		}
		if (activeEnvResolver == null) {
			if (rawValue.contains("${")) {
				throw new RealmConfigException(
						"Environment variable placeholders (${...}) are not allowed in HTTP or Admin UI realm imports");
			}
			return rawValue;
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
			if (!varName.startsWith(STARTUP_SECRET_ENV_PREFIX)) {
				throw new RealmConfigException(
						"Environment variable placeholder '${" + varName + "}' is not allowed; startup import placeholders must start with '"
								+ STARTUP_SECRET_ENV_PREFIX + "'");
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

	private Realm applyRealmSettings(
			Realm realm,
			RealmConfigDocument.RealmConfig cfg,
			boolean existing,
			boolean allowRealmStatusChange
	) {
		if (existing && !allowRealmStatusChange && cfg.enabled() != null && realm.enabled() != cfg.enabled()) {
			throw new RealmStatusChangeForbiddenException(
					"Changing realm enabled status via configuration import requires Super Admin privileges");
		}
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
			if (sp.emailMfaEnabled() != null || sp.emailMfaCodeLength() != null || sp.emailMfaCodeLifetimeMinutes() != null) {
				boolean emailMfaEnabled = sp.emailMfaEnabled() != null ? sp.emailMfaEnabled() : current.emailMfaEnabled();
				int codeLength = sp.emailMfaCodeLength() != null ? sp.emailMfaCodeLength() : current.emailMfaCodeLength();
				int codeLifetime = sp.emailMfaCodeLifetimeMinutes() != null
						? sp.emailMfaCodeLifetimeMinutes()
						: current.emailMfaCodeLifetimeMinutes();
				current = this.realmService.updateEmailMfaConfig(current.id(), emailMfaEnabled, codeLength, codeLifetime);
			}
			if (sp.totpMfaEnabled() != null
					|| sp.recoveryCodesEnabled() != null
					|| sp.webauthnMfaEnabled() != null
					|| sp.trustedDeviceEnabled() != null
					|| sp.trustedDeviceTtlDays() != null
					|| (sp.mfaPolicy() != null && !sp.mfaPolicy().isBlank())) {
				boolean totpEnabled = sp.totpMfaEnabled() != null ? sp.totpMfaEnabled() : current.totpMfaEnabled();
				boolean recoveryEnabled = sp.recoveryCodesEnabled() != null
						? sp.recoveryCodesEnabled()
						: current.recoveryCodesEnabled();
				boolean webauthnMfaEnabled = sp.webauthnMfaEnabled() != null
						? sp.webauthnMfaEnabled()
						: current.webauthnMfaEnabled();
				boolean trustedDeviceEnabled = sp.trustedDeviceEnabled() != null
						? sp.trustedDeviceEnabled()
						: current.trustedDeviceEnabled();
				int trustedDeviceTtlDays = sp.trustedDeviceTtlDays() != null
						? sp.trustedDeviceTtlDays()
						: current.trustedDeviceTtlDays();
				MfaPolicy mfaPolicy = (sp.mfaPolicy() != null && !sp.mfaPolicy().isBlank())
						? MfaPolicy.parse(sp.mfaPolicy())
						: current.mfaPolicy();
				current = this.realmService.updateMfaSettings(
						current.id(),
						totpEnabled,
						recoveryEnabled,
						webauthnMfaEnabled,
						trustedDeviceEnabled,
						trustedDeviceTtlDays,
						mfaPolicy
				);
			}
			if (sp.passwordHistoryCount() != null) {
				current = this.realmService.updatePasswordHistoryCount(current.id(), sp.passwordHistoryCount());
			}
			if (sp.deviceCodeTtlSeconds() != null || sp.devicePollingIntervalSeconds() != null) {
				int deviceCodeTtl = sp.deviceCodeTtlSeconds() != null
						? sp.deviceCodeTtlSeconds()
						: current.deviceCodeTtlSeconds();
				int devicePollingInterval = sp.devicePollingIntervalSeconds() != null
						? sp.devicePollingIntervalSeconds()
						: current.devicePollingIntervalSeconds();
				current = this.realmService.updateDeviceFlowSettings(current.id(), deviceCodeTtl, devicePollingInterval);
			}
			if (sp.subFormat() != null && !sp.subFormat().isBlank()) {
				current = this.realmService.updateSubFormat(current.id(), SubFormat.parse(sp.subFormat()));
			}
			else if (!existing) {
				// Preserve backward compatibility for pre-V41 exports omitting subFormat.
				current = this.realmService.updateSubFormat(current.id(), SubFormat.USERNAME);
			}
		}
		else if (!existing) {
			current = this.realmService.updateSubFormat(current.id(), SubFormat.USERNAME);
		}
		if (cfg.selfService() != null) {
			RealmConfigDocument.SelfServiceConfig ss = cfg.selfService();
			boolean verifyLink = ss.emailVerificationLinkEnabled() != null
					? ss.emailVerificationLinkEnabled()
					: current.emailVerificationLinkEnabled();
			boolean verifyCode = ss.emailVerificationCodeEnabled() != null
					? ss.emailVerificationCodeEnabled()
					: current.emailVerificationCodeEnabled();
			boolean otpEnabled = ss.passwordlessEmailOtpEnabled() != null
					? ss.passwordlessEmailOtpEnabled()
					: current.passwordlessEmailOtpEnabled();
			boolean magicEnabled = ss.passwordlessMagicLinkEnabled() != null
					? ss.passwordlessMagicLinkEnabled()
					: current.passwordlessMagicLinkEnabled();
			current = this.realmService.updateSelfServiceAndEmailAuthSettings(
					current.id(),
					ss.registrationEnabled(),
					ss.emailVerificationRequired(),
					ss.passwordResetEnabled(),
					verifyLink,
					verifyCode,
					otpEnabled,
					magicEnabled
			);
			if (ss.accessMode() != null && !ss.accessMode().isBlank()) {
				AccessMode mode = AccessMode.parse(ss.accessMode());
				boolean allowlist = Boolean.TRUE.equals(ss.allowlistEnabled());
				current = this.realmService.updateAccessSettings(current.id(), mode, allowlist);
			}
			else if (ss.allowlistEnabled() != null) {
				current = this.realmService.updateAccessSettings(current.id(), current.accessMode(), ss.allowlistEnabled());
			}
			if ((ss.accountLinkingMode() != null && !ss.accountLinkingMode().isBlank())
					|| ss.allowSelfServiceAccountLinking() != null) {
				AccountLinkingMode linkingMode = (ss.accountLinkingMode() != null && !ss.accountLinkingMode().isBlank())
						? AccountLinkingMode.parse(ss.accountLinkingMode())
						: current.accountLinkingMode();
				boolean allowSelfService = ss.allowSelfServiceAccountLinking() != null
						? ss.allowSelfServiceAccountLinking()
						: current.allowSelfServiceAccountLinking();
				current = this.realmService.updateAccountLinkingSettings(current.id(), linkingMode, allowSelfService);
			}
			if (ss.homeRealmDiscoveryEnabled() != null) {
				current = this.realmService.updateHomeRealmDiscoveryEnabled(
						current.id(), ss.homeRealmDiscoveryEnabled());
			}
		}
		if (cfg.enabled() != null && current.enabled() != cfg.enabled()) {
			if (!allowRealmStatusChange) {
				throw new RealmStatusChangeForbiddenException(
						"Changing realm enabled status via configuration import requires Super Admin privileges");
			}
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

	private void syncResourceServerScopes(
			UUID realmId,
			UUID resourceServerId,
			List<RealmConfigDocument.ResourceServerScopeConfig> desiredScopes
	) {
		Set<String> desiredNames = new LinkedHashSet<>();
		for (RealmConfigDocument.ResourceServerScopeConfig scopeCfg : desiredScopes) {
			desiredNames.add(scopeCfg.name().trim());
		}
		List<ResourceServerScope> currentScopes = this.resourceServerService.findScopes(realmId, resourceServerId);
		Set<String> currentNames = new HashSet<>();
		for (ResourceServerScope current : currentScopes) {
			currentNames.add(current.name());
			if (!desiredNames.contains(current.name())) {
				this.resourceServerService.deleteScope(realmId, resourceServerId, current.id());
			}
		}
		for (RealmConfigDocument.ResourceServerScopeConfig scopeCfg : desiredScopes) {
			String name = scopeCfg.name().trim();
			if (!currentNames.contains(name)) {
				this.resourceServerService.addScope(realmId, resourceServerId, name, scopeCfg.description());
			}
		}
	}

	private void applyClientApiAccess(
			UUID realmId,
			UUID clientId,
			List<RealmConfigDocument.ClientApiAccessConfig> grants,
			Map<String, ResourceServer> resourceServersByIdentifier
	) {
		if (grants == null || grants.isEmpty()) {
			return;
		}
		for (RealmConfigDocument.ClientApiAccessConfig grant : grants) {
			String identifier = grant.resourceIdentifier().trim();
			ResourceServer server = resourceServersByIdentifier.get(identifier);
			if (server == null) {
				throw new RealmConfigException(
						"Client API access references unknown resource server: " + identifier);
			}
			ApiAccessChannel channel = ApiAccessChannel.parse(grant.channel());
			this.resourceServerService.updateClientChannelAccess(
					realmId,
					clientId,
					server.id(),
					channel,
					grant.enabled(),
					grant.allowedScopes()
			);
		}
	}

	private void applyClientConnections(
			UUID realmId,
			PendingClientConnections pending,
			Map<String, IdentityProvider> idpsByAlias
	) {
		RealmConfigDocument.ClientConnectionsConfig connCfg = pending.config();
		boolean passwordEnabled = connCfg.passwordEnabled() == null || connCfg.passwordEnabled();
		boolean passkeyEnabled = connCfg.passkeyEnabled() == null || connCfg.passkeyEnabled();
		Map<UUID, Boolean> idpOverrides = new LinkedHashMap<>();
		for (String rawAlias : connCfg.disabledIdentityProviders()) {
			String normalizedAlias = rawAlias.trim().toLowerCase(Locale.ROOT);
			IdentityProvider idp = idpsByAlias.get(normalizedAlias);
			if (idp == null) {
				throw new RealmConfigException(
						"Client '" + pending.clientId() + "' connections reference unknown identity provider: " + rawAlias);
			}
			idpOverrides.put(idp.id(), false);
		}
		try {
			this.clientConnectionService.updateConnections(
					realmId,
					pending.registeredClientId(),
					passwordEnabled,
					passkeyEnabled,
					idpOverrides,
					true
			);
		}
		catch (ClientConnectionValidationException ex) {
			throw new RealmConfigException(
					"Invalid connections for client '" + pending.clientId() + "': " + ex.getMessage(), ex);
		}
	}

	private void validateClientConnectionReferences(UUID realmId, RealmConfigDocument.RealmConfig cfg) {
		Set<String> knownIdpAliases = new HashSet<>();
		for (IdentityProvider existing : this.identityProviderService.findAllByRealm(realmId)) {
			knownIdpAliases.add(existing.alias().toLowerCase(Locale.ROOT));
		}
		for (RealmConfigDocument.IdentityProviderConfig idpCfg : cfg.identityProviders()) {
			IdentityProviderPreset preset = IdentityProviderPreset.parse(idpCfg.preset());
			String alias = (idpCfg.alias() == null || idpCfg.alias().isBlank())
					? preset.key()
					: idpCfg.alias().trim().toLowerCase(Locale.ROOT);
			knownIdpAliases.add(alias);
		}
		for (RealmConfigDocument.ClientConfig clientCfg : cfg.clients()) {
			RealmConfigDocument.ClientConnectionsConfig connCfg = clientCfg.connections();
			if (connCfg == null) {
				continue;
			}
			for (String rawAlias : connCfg.disabledIdentityProviders()) {
				if (rawAlias == null || rawAlias.isBlank()) {
					throw new RealmConfigException(
							"Client '" + clientCfg.clientId() + "' contains a blank disabled identity provider alias");
				}
				String normalized = rawAlias.trim().toLowerCase(Locale.ROOT);
				if (!knownIdpAliases.contains(normalized)) {
					throw new RealmConfigException(
							"Client '" + clientCfg.clientId() + "' references unknown identity provider: " + rawAlias);
				}
			}
		}
	}

	private record PendingClientConnections(
			UUID registeredClientId,
			String clientId,
			RealmConfigDocument.ClientConnectionsConfig config
	) {
	}

	private void validateClientApiAccessReferences(UUID realmId, RealmConfigDocument.RealmConfig cfg) {
		Map<String, Set<String>> knownScopesByIdentifier = new HashMap<>();
		for (ResourceServer existing : this.resourceServerService.findAllByRealm(realmId)) {
			Set<String> scopeNames = new HashSet<>();
			for (ResourceServerScope scope : this.resourceServerService.findScopes(realmId, existing.id())) {
				scopeNames.add(scope.name());
			}
			knownScopesByIdentifier.put(existing.identifier(), scopeNames);
		}
		for (RealmConfigDocument.ResourceServerConfig rsCfg : cfg.resourceServers()) {
			String identifier = rsCfg.identifier().trim();
			Set<String> scopeNames = new HashSet<>();
			for (RealmConfigDocument.ResourceServerScopeConfig scopeCfg : rsCfg.scopes()) {
				scopeNames.add(scopeCfg.name().trim());
			}
			knownScopesByIdentifier.put(identifier, scopeNames);
		}

		for (RealmConfigDocument.ClientConfig clientCfg : cfg.clients()) {
			for (RealmConfigDocument.ClientApiAccessConfig accessCfg : clientCfg.apiAccess()) {
				if (accessCfg == null || accessCfg.resourceIdentifier() == null || accessCfg.resourceIdentifier().isBlank()) {
					throw new RealmConfigException(
							"Client '" + clientCfg.clientId() + "' contains a blank API access resource reference");
				}
				String identifier = accessCfg.resourceIdentifier().trim();
				Set<String> knownScopes = knownScopesByIdentifier.get(identifier);
				if (knownScopes == null) {
					throw new RealmConfigException(
							"Client '" + clientCfg.clientId() + "' references unknown resource server: " + identifier);
				}
				try {
					ApiAccessChannel.parse(accessCfg.channel());
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Client '" + clientCfg.clientId() + "' contains invalid API access channel: " + accessCfg.channel());
				}
				if (accessCfg.enabled()) {
					for (String scope : accessCfg.allowedScopes()) {
						if (scope == null || scope.isBlank() || !knownScopes.contains(scope.trim())) {
							throw new RealmConfigException(
									"Client '" + clientCfg.clientId() + "' references unknown scope '" + scope
											+ "' on resource server: " + identifier);
						}
					}
				}
			}
		}
	}

	private int[] importOrganizations(
			UUID realmId,
			List<RealmConfigDocument.OrganizationConfig> orgConfigs,
			Map<String, IdentityProvider> idpsByAlias,
			RealmImportStrategy strategy
	) {
		int created = 0;
		int updated = 0;
		int skipped = 0;
		Map<String, Group> groupsByName = new HashMap<>();
		for (Group g : this.groupService.findAllByRealm(realmId)) {
			groupsByName.put(g.name(), g);
		}
		Map<String, OAuth2Client> clientsByClientId = new HashMap<>();
		for (OAuth2Client c : this.oauth2ClientService.findAllByRealm(realmId)) {
			clientsByClientId.put(c.clientId(), c);
		}

		for (RealmConfigDocument.OrganizationConfig orgCfg : orgConfigs) {
			String name = OrganizationService.normalizeName(orgCfg.name());
			String displayName = (orgCfg.displayName() == null || orgCfg.displayName().isBlank())
					? name
					: orgCfg.displayName().trim();
			Optional<Organization> existingOpt = this.organizationService.findByIdentifier(realmId, name);
			Organization org;
			if (existingOpt.isEmpty()) {
				org = this.organizationService.create(realmId, name, displayName);
				created++;
			}
			else if (strategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
				continue;
			}
			else {
				org = this.organizationService.updateBasicInfo(realmId, existingOpt.get().id(), name, displayName);
				updated++;
			}

			UUID orgId = org.id();
			if (orgCfg.logoUrl() != null || orgCfg.primaryColor() != null || orgCfg.pageBackgroundColor() != null) {
				this.organizationService.updateBranding(
						realmId, orgId, orgCfg.logoUrl(), orgCfg.primaryColor(), orgCfg.pageBackgroundColor());
			}
			else if (existingOpt.isPresent()) {
				this.organizationService.updateBranding(realmId, orgId, null, null, null);
			}

			ThirdPartyAccessPolicy policy = ThirdPartyAccessPolicy.parse(orgCfg.thirdPartyAccessPolicy());
			boolean perApp = Boolean.TRUE.equals(orgCfg.perAppAccessEnabled());
			this.organizationService.updateApplicationPolicy(realmId, orgId, policy, perApp);

			this.organizationService.replaceMetadata(realmId, orgId, orgCfg.metadata() != null ? orgCfg.metadata() : Map.of());

			// Sync org-scoped roles
			Map<String, OrganizationRole> existingRolesByName = new LinkedHashMap<>();
			for (OrganizationRole r : this.organizationService.findRoles(realmId, orgId)) {
				existingRolesByName.put(r.name(), r);
			}
			Set<String> desiredRoleNames = new LinkedHashSet<>();
			for (RealmConfigDocument.OrganizationRoleConfig rc : orgCfg.roles()) {
				String roleName = rc.name().trim();
				desiredRoleNames.add(roleName);
				OrganizationRole existingRole = existingRolesByName.get(roleName);
				if (existingRole == null) {
					OrganizationRole createdRole = this.organizationService.createRole(realmId, orgId, roleName, rc.description());
					existingRolesByName.put(createdRole.name(), createdRole);
				}
				else {
					this.organizationService.updateRole(realmId, orgId, existingRole.id(), roleName, rc.description());
				}
			}

			// Sync linked groups and their org roles
			for (RealmConfigDocument.OrganizationGroupConfig gc : orgCfg.groups()) {
				Group group = groupsByName.get(gc.name().trim());
				if (group == null) {
					throw new RealmConfigException(
							"Organization '" + name + "' references unknown group: " + gc.name());
				}
				List<UUID> roleIds = new ArrayList<>();
				for (String rn : gc.roles()) {
					OrganizationRole role = existingRolesByName.get(rn.trim());
					if (role == null) {
						throw new RealmConfigException(
								"Organization '" + name + "' group '" + gc.name() + "' references unknown org role: " + rn);
					}
					roleIds.add(role.id());
				}
				if (this.organizationService.findGroup(realmId, orgId, group.id()).isPresent()) {
					this.organizationService.setGroupRoles(realmId, orgId, group.id(), roleIds);
				}
				else {
					this.organizationService.linkGroup(realmId, orgId, group.id(), roleIds);
				}
			}

			// Sync org connections
			Map<String, OrganizationConnection> existingConns = new HashMap<>();
			for (OrganizationConnection conn : this.organizationService.findConnections(realmId, orgId)) {
				existingConns.put(conn.connectionKey(), conn);
			}
			for (RealmConfigDocument.OrganizationConnectionConfig cc : orgCfg.connections()) {
				ClientConnectionType type = ClientConnectionType.valueOf(cc.type().trim().toUpperCase(Locale.ROOT));
				boolean enabled = cc.enabled() == null || cc.enabled();
				UUID idpId = null;
				String key;
				if (type == ClientConnectionType.IDP) {
					IdentityProvider idp = idpsByAlias.get(cc.alias().trim().toLowerCase(Locale.ROOT));
					if (idp == null) {
						throw new RealmConfigException(
								"Organization '" + name + "' references unknown identity provider: " + cc.alias());
					}
					idpId = idp.id();
					key = OrganizationConnection.keyForIdp(idpId);
				}
				else {
					key = type.name();
				}
				OrganizationConnection existingConn = existingConns.get(key);
				if (existingConn == null) {
					this.organizationService.addConnection(realmId, orgId, type, idpId, enabled);
				}
				else if (existingConn.enabled() != enabled) {
					this.organizationService.setConnectionEnabled(realmId, orgId, existingConn.id(), enabled);
				}
			}

			// Sync org applications
			for (String clientId : orgCfg.applications()) {
				OAuth2Client client = clientsByClientId.get(clientId.trim());
				if (client == null) {
					throw new RealmConfigException(
							"Organization '" + name + "' references unknown application client: " + clientId);
				}
				this.organizationService.addApplication(realmId, orgId, client.id());
			}

			// Sync org M2M access grants
			for (String clientId : orgCfg.m2mClients()) {
				OAuth2Client client = clientsByClientId.get(clientId.trim());
				if (client == null) {
					throw new RealmConfigException(
							"Organization '" + name + "' references unknown M2M client: " + clientId);
				}
				this.organizationService.grantM2mAccess(realmId, orgId, client.id());
			}

			// Sync org domains: new domains ALWAYS start PENDING with discoveryEnabled=false and a fresh token.
			if (!orgCfg.domains().isEmpty() && this.organizationDomainService != null) {
				Map<String, OrganizationDomain> existingDomainsByName = new HashMap<>();
				for (OrganizationDomain domain : this.organizationDomainService.findAllByOrganization(realmId, orgId)) {
					existingDomainsByName.put(domain.domain(), domain);
				}
				for (RealmConfigDocument.OrganizationDomainConfig dc : orgCfg.domains()) {
					String normalizedDomain;
					try {
						normalizedDomain = OrganizationDomainValidator.normalize(dc.domain());
					}
					catch (RuntimeException ex) {
						throw new RealmConfigException(
								"Organization '" + name + "' contains invalid domain '" + dc.domain() + "': " + ex.getMessage(),
								ex
						);
					}
					OrganizationDomain existingDomain = existingDomainsByName.get(normalizedDomain);
					if (existingDomain == null) {
						OrganizationDomain added = this.organizationDomainService.addDomain(
								realmId, orgId, normalizedDomain, null, "realm-import", null, null, false);
						existingDomainsByName.put(added.domain(), added);
					}
					else if (existingDomain.isVerified()
							&& dc.discoveryEnabled() != null
							&& existingDomain.discoveryEnabled() != dc.discoveryEnabled()) {
						// Preserve existing verification status & token; only toggle discovery on already-VERIFIED domains.
						this.organizationDomainService.setDiscoveryEnabled(
								realmId, orgId, existingDomain.id(), dc.discoveryEnabled(), null, "realm-import", null, null, false);
					}
				}
			}
		}
		return new int[] { created, updated, skipped };
	}

	private int[] applyAttackProtection(
			UUID realmId,
			boolean realmExisted,
			RealmConfigDocument.RealmConfig cfg,
			RealmImportStrategy strategy,
			Function<String, String> activeEnvResolver,
			@Nullable String preparedBotSecret
	) {
		int created = 0;
		int updated = 0;
		int skipped = 0;
		RealmConfigDocument.AttackProtectionConfig apCfg = cfg.attackProtection();
		RealmAttackProtection existing = this.attackProtectionSettingsService.getOrDefaults(realmId);

		if (apCfg != null && apCfg.bruteForce() != null) {
			boolean customized = realmExisted && RealmExportService.isBruteForceCustomized(existing);
			if (customized && strategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				RealmConfigDocument.BruteForceConfig bf = apCfg.bruteForce();
				boolean enabled = bf.enabled() != null ? bf.enabled() : existing.bruteForceEnabled();
				boolean useCustom = bf.useCustom() != null ? bf.useCustom() : existing.bruteForceUseCustom();
				int maxFailed = bf.maxFailedAttempts() != null ? bf.maxFailedAttempts() : existing.maxFailedAttempts();
				int window = bf.failureWindowSeconds() != null ? bf.failureWindowSeconds() : existing.failureWindowSeconds();
				int lockout = bf.lockoutDurationSeconds() != null ? bf.lockoutDurationSeconds() : existing.lockoutDurationSeconds();
				String allowlist = bf.allowlist() != null ? bf.allowlist() : existing.bruteForceAllowlist();
				try {
					existing = this.attackProtectionSettingsService.updateBruteForce(
							realmId, enabled, useCustom, maxFailed, window, lockout, allowlist);
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException("Invalid attackProtection.bruteForce configuration: " + ex.getMessage(), ex);
				}
				if (customized) {
					updated++;
				}
				else {
					created++;
				}
			}
		}

		if (apCfg != null && apCfg.suspiciousIpThrottling() != null) {
			boolean customized = realmExisted && RealmExportService.isIpThrottlingCustomized(existing);
			if (customized && strategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				RealmConfigDocument.SuspiciousIpThrottlingConfig ip = apCfg.suspiciousIpThrottling();
				boolean enabled = ip.enabled() != null ? ip.enabled() : existing.ipThrottleEnabled();
				IpThrottleMode mode;
				try {
					mode = (ip.mode() != null && !ip.mode().isBlank())
							? IpThrottleMode.parse(ip.mode())
							: existing.ipThrottleMode();
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Invalid attackProtection.suspiciousIpThrottling.mode: " + ip.mode(), ex);
				}
				boolean useCustom = ip.useCustom() != null ? ip.useCustom() : existing.ipThrottleUseCustom();
				int distinct = ip.distinctUsernamesThreshold() != null
						? ip.distinctUsernamesThreshold()
						: existing.ipDistinctUsernamesThreshold();
				int maxFailed = ip.maxFailedAttempts() != null ? ip.maxFailedAttempts() : existing.ipMaxFailedAttempts();
				int window = ip.windowSeconds() != null ? ip.windowSeconds() : existing.ipThrottleWindowSeconds();
				int blockDuration = ip.blockDurationSeconds() != null
						? ip.blockDurationSeconds()
						: existing.ipBlockDurationSeconds();
				String allowlist = ip.allowlist() != null ? ip.allowlist() : existing.ipThrottleAllowlist();
				try {
					existing = this.attackProtectionSettingsService.updateIpThrottling(
							realmId, enabled, mode, useCustom, distinct, maxFailed, window, blockDuration, allowlist);
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Invalid attackProtection.suspiciousIpThrottling configuration: " + ex.getMessage(), ex);
				}
				if (customized) {
					updated++;
				}
				else {
					created++;
				}
			}
		}

		if (apCfg != null && apCfg.breachedPasswords() != null) {
			boolean customized = realmExisted && RealmExportService.isHibpCustomized(existing);
			if (customized && strategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				RealmConfigDocument.BreachedPasswordsConfig bp = apCfg.breachedPasswords();
				boolean enabled = bp.enabled() != null ? bp.enabled() : existing.hibpEnabled();
				HibpAction action;
				try {
					action = (bp.action() != null && !bp.action().isBlank())
							? HibpAction.parse(bp.action())
							: existing.hibpAction();
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Invalid attackProtection.breachedPasswords.action: " + bp.action(), ex);
				}
				boolean protectSignup = bp.protectSignup() != null ? bp.protectSignup() : existing.hibpProtectSignup();
				boolean protectReset = bp.protectPasswordReset() != null
						? bp.protectPasswordReset()
						: existing.hibpProtectPasswordReset();
				boolean protectChange = bp.protectPasswordChange() != null
						? bp.protectPasswordChange()
						: existing.hibpProtectPasswordChange();
				int timeoutMs = bp.timeoutMs() != null ? bp.timeoutMs() : existing.hibpTimeoutMs();
				boolean failOpen = bp.failOpen() != null ? bp.failOpen() : existing.hibpFailOpen();
				try {
					existing = this.attackProtectionSettingsService.updateHibp(
							realmId, enabled, action, protectSignup, protectReset, protectChange, timeoutMs, failOpen);
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Invalid attackProtection.breachedPasswords configuration: " + ex.getMessage(), ex);
				}
				if (customized) {
					updated++;
				}
				else {
					created++;
				}
			}
		}

		RealmConfigDocument.BotDetectionConfig botCfg = effectiveBotDetection(cfg);
		if (botCfg != null) {
			boolean customized = realmExisted && RealmExportService.isBotDetectionCustomized(existing);
			if (customized && strategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				String resolvedBotSecret = preparedBotSecret != null
						? preparedBotSecret
						: resolveSecret(botCfg.secretKey(), activeEnvResolver);
				try {
					BotDetectionProvider provider = BotDetectionProvider.parse(botCfg.provider());
					int difficulty = botCfg.altchaDifficulty() != null
							? botCfg.altchaDifficulty()
							: RealmAttackProtection.DEFAULT_ALTCHA_DIFFICULTY;
					int ttl = botCfg.altchaChallengeTtlSeconds() != null
							? botCfg.altchaChallengeTtlSeconds()
							: RealmAttackProtection.DEFAULT_ALTCHA_TTL_SECONDS;
					existing = this.attackProtectionSettingsService.updateBotDetection(
							realmId,
							botCfg.enabled(),
							provider,
							botCfg.siteKey(),
							resolvedBotSecret,
							false,
							botCfg.ipAllowlist(),
							TurnstilePolicy.parse(botCfg.loginPolicy()),
							TurnstilePolicy.parse(botCfg.signupPolicy()),
							TurnstilePolicy.parse(botCfg.passwordResetPolicy()),
							botCfg.failureThreshold() > 0
									? botCfg.failureThreshold()
									: RealmAttackProtection.DEFAULT_TURNSTILE_FAILURE_THRESHOLD,
							botCfg.failOpen(),
							difficulty,
							ttl
					);
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Invalid botDetection configuration: " + ex.getMessage(), ex);
				}
				if (customized) {
					updated++;
				}
				else {
					created++;
				}
			}
		}

		if (apCfg != null && apCfg.signupProtection() != null) {
			boolean customized = realmExisted && RealmExportService.isSignupProtectionCustomized(existing);
			if (customized && strategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				RealmConfigDocument.SignupProtectionConfig sp = apCfg.signupProtection();
				boolean blockDisposable = sp.blockDisposableEmails() != null
						? sp.blockDisposableEmails()
						: existing.blockDisposableEmails();
				boolean blockSubaddresses = sp.blockEmailSubaddresses() != null
						? sp.blockEmailSubaddresses()
						: existing.blockEmailSubaddresses();
				boolean preventEnumeration = sp.preventUserEnumeration() != null
						? sp.preventUserEnumeration()
						: existing.preventUserEnumeration();
				this.attackProtectionSettingsService.updateSignupProtection(
						realmId, blockDisposable, blockSubaddresses, preventEnumeration);
				if (customized) {
					updated++;
				}
				else {
					created++;
				}
			}
		}

		return new int[] { created, updated, skipped };
	}

	private int[] importEmailTemplates(
			UUID realmId,
			boolean realmExisted,
			List<RealmConfigDocument.EmailTemplateConfig> templateConfigs,
			RealmImportStrategy strategy
	) {
		int created = 0;
		int updated = 0;
		int skipped = 0;
		Map<EmailTemplateKey, RealmEmailTemplate> currentByKey = new EnumMap<>(EmailTemplateKey.class);
		for (RealmEmailTemplate t : this.emailTemplateService.listByRealm(realmId)) {
			currentByKey.put(t.templateKey(), t);
		}
		for (RealmConfigDocument.EmailTemplateConfig tc : templateConfigs) {
			EmailTemplateKey key = EmailTemplateKey.parse(tc.templateKey())
					.orElseThrow(() -> new RealmConfigException("Invalid email template key: " + tc.templateKey()));
			RealmEmailTemplate factoryDefault = DefaultEmailTemplates.defaultFor(realmId, key, null);
			RealmEmailTemplate current = currentByKey.getOrDefault(key, factoryDefault);
			boolean customized = realmExisted && RealmExportService.isEmailTemplateCustomized(current, factoryDefault);
			if (customized && strategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
				continue;
			}
			boolean enabled = tc.enabled() != null ? tc.enabled() : current.enabled();
			String fromAddress = tc.fromAddress() != null ? tc.fromAddress() : current.fromAddress();
			String subject = tc.subject() != null ? tc.subject() : current.subject();
			String bodyHtml = tc.bodyHtml() != null ? tc.bodyHtml() : current.bodyHtml();
			String bodyText = tc.bodyText() != null ? tc.bodyText() : current.bodyText();
			String redirectUrl = tc.redirectUrl() != null ? tc.redirectUrl() : current.redirectUrl();
			Integer urlLifetimeSeconds = tc.urlLifetimeSeconds() != null
					? tc.urlLifetimeSeconds()
					: current.urlLifetimeSeconds();
			try {
				this.emailTemplateService.updateTemplate(
						realmId, key, enabled, fromAddress, subject, bodyHtml, bodyText, redirectUrl, urlLifetimeSeconds);
			}
			catch (IllegalArgumentException ex) {
				throw new RealmConfigException(
						"Invalid email template '" + key.name() + "': " + ex.getMessage(), ex);
			}
			if (customized) {
				updated++;
			}
			else {
				created++;
			}
		}
		return new int[] { created, updated, skipped };
	}

	private int[] importAccessRules(
			UUID realmId,
			List<RealmConfigDocument.AccessRuleConfig> ruleConfigs,
			RealmImportStrategy strategy
	) {
		int created = 0;
		int updated = 0;
		int skipped = 0;
		Map<String, RealmAccessRule> existingByKey = new HashMap<>();
		for (RealmAccessRule rule : this.accessRuleService.listByRealm(realmId, null, null)) {
			existingByKey.put(accessRuleKey(rule.ruleType(), rule.matchType(), rule.value()), rule);
		}
		for (RealmConfigDocument.AccessRuleConfig rc : ruleConfigs) {
			AccessRuleType ruleType;
			AccessRuleMatchType matchType;
			String normalizedValue;
			try {
				ruleType = AccessRuleType.parse(rc.ruleType());
				matchType = AccessRuleMatchType.parse(rc.matchType());
				normalizedValue = matchType == AccessRuleMatchType.EMAIL
						? EmailIdentifierNormalizer.normalizeEmail(rc.value())
						: EmailIdentifierNormalizer.normalizeDomain(rc.value());
			}
			catch (IllegalArgumentException ex) {
				throw new RealmConfigException("Invalid access rule configuration: " + ex.getMessage(), ex);
			}
			String key = accessRuleKey(ruleType, matchType, normalizedValue);
			RealmAccessRule existingRule = existingByKey.get(key);
			if (existingRule == null) {
				try {
					RealmAccessRule saved = this.accessRuleService.create(
							realmId, ruleType, matchType, normalizedValue, rc.reason(), null, "realm-import", null, null, false);
					existingByKey.put(key, saved);
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException("Invalid access rule configuration: " + ex.getMessage(), ex);
				}
				created++;
			}
			else if (strategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
			}
			else {
				try {
					this.accessRuleService.updateReason(realmId, existingRule.id(), rc.reason());
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException("Invalid access rule reason: " + ex.getMessage(), ex);
				}
				updated++;
			}
		}
		return new int[] { created, updated, skipped };
	}

	private int[] importWebhooks(
			UUID realmId,
			List<RealmConfigDocument.WebhookConfig> webhookConfigs,
			Map<String, WebhookService.PreparedWebhookInput> preparedWebhooks,
			Function<String, String> activeEnvResolver,
			RealmImportStrategy strategy
	) {
		int created = 0;
		int updated = 0;
		int skipped = 0;
		Map<String, List<RealmWebhook>> existingByName = new HashMap<>();
		for (RealmWebhook webhook : this.webhookService.findAllByRealm(realmId)) {
			existingByName.computeIfAbsent(webhook.name(), ignored -> new ArrayList<>()).add(webhook);
		}
		for (RealmConfigDocument.WebhookConfig whCfg : webhookConfigs) {
			String whName = whCfg.name().trim();
			List<RealmWebhook> matches = existingByName.getOrDefault(whName, List.of());
			if (!matches.isEmpty() && strategy == RealmImportStrategy.SKIP_EXISTING) {
				skipped++;
				continue;
			}
			if (matches.size() > 1) {
				throw new RealmConfigException(
						"Cannot upsert webhook '" + whName + "': multiple existing webhooks share this name");
			}
			WebhookService.PreparedWebhookInput prepared = preparedWebhooks.get(whName);
			if (prepared == null) {
				String resolvedSecret = resolveSecret(whCfg.secret(), activeEnvResolver);
				try {
					prepared = this.webhookService.prepareInput(
							whName, whCfg.targetUrl(), whCfg.eventTypes(), resolvedSecret);
				}
				catch (RuntimeException ex) {
					throw new RealmConfigException("Invalid webhook '" + whName + "': " + ex.getMessage(), ex);
				}
			}
			if (matches.isEmpty()) {
				boolean enabled = whCfg.enabled() == null || whCfg.enabled();
				this.webhookService.createPrepared(realmId, prepared, enabled);
				created++;
			}
			else {
				RealmWebhook existing = matches.getFirst();
				boolean enabled = whCfg.enabled() != null ? whCfg.enabled() : existing.enabled();
				this.webhookService.updatePrepared(realmId, existing.id(), prepared, enabled);
				updated++;
			}
		}
		return new int[] { created, updated, skipped };
	}

	private static RealmConfigDocument.BotDetectionConfig effectiveBotDetection(RealmConfigDocument.RealmConfig cfg) {
		if (cfg.attackProtection() != null && cfg.attackProtection().botDetection() != null) {
			return cfg.attackProtection().botDetection();
		}
		return cfg.botDetection();
	}

	private static String accessRuleKey(AccessRuleType ruleType, AccessRuleMatchType matchType, String value) {
		return ruleType.name() + ":" + matchType.name() + ":" + value;
	}

	private void validateOrganizationReferences(UUID realmId, RealmConfigDocument.RealmConfig cfg) {
		if (cfg.organizations().isEmpty()) {
			return;
		}
		Set<String> knownGroups = new HashSet<>();
		for (Group g : this.groupService.findAllByRealm(realmId)) {
			knownGroups.add(g.name());
		}
		for (RealmConfigDocument.GroupConfig g : cfg.groups()) {
			knownGroups.add(g.name().trim());
		}

		Set<String> knownClients = new HashSet<>();
		for (OAuth2Client c : this.oauth2ClientService.findAllByRealm(realmId)) {
			knownClients.add(c.clientId());
		}
		for (RealmConfigDocument.ClientConfig c : cfg.clients()) {
			knownClients.add(c.clientId().trim());
		}

		Set<String> knownIdpAliases = new HashSet<>();
		for (IdentityProvider existing : this.identityProviderService.findAllByRealm(realmId)) {
			knownIdpAliases.add(existing.alias().toLowerCase(Locale.ROOT));
		}
		for (RealmConfigDocument.IdentityProviderConfig idpCfg : cfg.identityProviders()) {
			IdentityProviderPreset preset = IdentityProviderPreset.parse(idpCfg.preset());
			String alias = (idpCfg.alias() == null || idpCfg.alias().isBlank())
					? preset.key()
					: idpCfg.alias().trim().toLowerCase(Locale.ROOT);
			knownIdpAliases.add(alias);
		}

		Set<String> orgNames = new HashSet<>();
		for (RealmConfigDocument.OrganizationConfig org : cfg.organizations()) {
			if (org == null || org.name() == null || org.name().isBlank()) {
				throw new RealmConfigException("Organization name must not be blank");
			}
			String normalizedName = OrganizationService.normalizeName(org.name());
			if (!orgNames.add(normalizedName)) {
				throw new RealmConfigException("Duplicate organization name in configuration: " + normalizedName);
			}
			if (org.thirdPartyAccessPolicy() != null && !org.thirdPartyAccessPolicy().isBlank()) {
				ThirdPartyAccessPolicy.parse(org.thirdPartyAccessPolicy());
			}
			Set<String> roleNames = new HashSet<>();
			for (RealmConfigDocument.OrganizationRoleConfig rc : org.roles()) {
				if (rc == null || rc.name() == null || rc.name().isBlank()) {
					throw new RealmConfigException("Organization role name must not be blank for: " + normalizedName);
				}
				if (!roleNames.add(rc.name().trim())) {
					throw new RealmConfigException(
							"Duplicate org role name '" + rc.name().trim() + "' in organization: " + normalizedName);
				}
			}
			for (RealmConfigDocument.OrganizationGroupConfig gc : org.groups()) {
				if (gc == null || gc.name() == null || gc.name().isBlank()) {
					throw new RealmConfigException("Organization group reference must not be blank for: " + normalizedName);
				}
				if (!knownGroups.contains(gc.name().trim())) {
					throw new RealmConfigException(
							"Organization '" + normalizedName + "' references unknown group: " + gc.name());
				}
				for (String rn : gc.roles()) {
					if (rn == null || rn.isBlank() || !roleNames.contains(rn.trim())) {
						throw new RealmConfigException(
								"Organization '" + normalizedName + "' group '" + gc.name() + "' references unknown org role: " + rn);
					}
				}
			}
			for (RealmConfigDocument.OrganizationConnectionConfig cc : org.connections()) {
				if (cc == null || cc.type() == null || cc.type().isBlank()) {
					throw new RealmConfigException("Organization connection type must not be blank for: " + normalizedName);
				}
				ClientConnectionType type;
				try {
					type = ClientConnectionType.valueOf(cc.type().trim().toUpperCase(Locale.ROOT));
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Organization '" + normalizedName + "' contains invalid connection type: " + cc.type(), ex);
				}
				if (type == ClientConnectionType.IDP) {
					if (cc.alias() == null || cc.alias().isBlank()) {
						throw new RealmConfigException(
								"Organization '" + normalizedName + "' IDP connection must specify an alias");
					}
					if (!knownIdpAliases.contains(cc.alias().trim().toLowerCase(Locale.ROOT))) {
						throw new RealmConfigException(
								"Organization '" + normalizedName + "' references unknown identity provider: " + cc.alias());
					}
				}
			}
			for (String clientId : org.applications()) {
				if (clientId == null || clientId.isBlank() || !knownClients.contains(clientId.trim())) {
					throw new RealmConfigException(
							"Organization '" + normalizedName + "' references unknown application client: " + clientId);
				}
			}
			for (String clientId : org.m2mClients()) {
				if (clientId == null || clientId.isBlank() || !knownClients.contains(clientId.trim())) {
					throw new RealmConfigException(
							"Organization '" + normalizedName + "' references unknown M2M client: " + clientId);
				}
			}
		}
	}

	private void syncRolePermissions(
			UUID realmId,
			UUID roleId,
			List<String> desiredPermissionNames,
			Map<String, Permission> permissionsByName
	) {
		Set<String> desired = new LinkedHashSet<>();
		for (String rawName : desiredPermissionNames) {
			desired.add(PermissionService.normalizeName(rawName));
		}
		List<Permission> currentPermissions = this.permissionService.findPermissionsByRole(realmId, roleId);
		Set<String> currentNames = new HashSet<>();
		for (Permission current : currentPermissions) {
			currentNames.add(current.name());
			if (!desired.contains(current.name())) {
				this.permissionService.revokePermissionFromRole(realmId, roleId, current.id());
			}
		}
		for (String permName : desired) {
			if (!currentNames.contains(permName)) {
				Permission perm = permissionsByName.get(permName);
				if (perm != null) {
					this.permissionService.assignPermissionToRole(realmId, roleId, perm.id());
				}
			}
		}
	}

	private void validateRolePermissionReferences(UUID realmId, RealmConfigDocument.RealmConfig cfg) {
		boolean anyRoleHasPermissions = cfg.roles().stream().anyMatch(r -> !r.permissions().isEmpty());
		if (!anyRoleHasPermissions) {
			return;
		}
		Set<String> knownPermissionNames = new HashSet<>();
		if (this.permissionService != null) {
			for (Permission existing : this.permissionService.findAllByRealm(realmId)) {
				knownPermissionNames.add(existing.name());
			}
		}
		for (RealmConfigDocument.PermissionConfig permCfg : cfg.permissions()) {
			try {
				knownPermissionNames.add(PermissionService.normalizeName(permCfg.name()));
			}
			catch (IllegalArgumentException ex) {
				throw new RealmConfigException("Invalid permission name in configuration: " + ex.getMessage(), ex);
			}
		}
		for (RealmConfigDocument.RoleConfig roleCfg : cfg.roles()) {
			for (String rawPermName : roleCfg.permissions()) {
				if (rawPermName == null || rawPermName.isBlank()) {
					throw new RealmConfigException(
							"Role '" + roleCfg.name() + "' contains a blank permission reference");
				}
				String normalizedPerm;
				try {
					normalizedPerm = PermissionService.normalizeName(rawPermName);
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Role '" + roleCfg.name() + "' contains invalid permission reference '" + rawPermName + "'", ex);
				}
				if (!knownPermissionNames.contains(normalizedPerm)) {
					throw new RealmConfigException(
							"Role '" + roleCfg.name() + "' references unknown permission: " + normalizedPerm);
				}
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

		Set<String> permissionNames = new HashSet<>();
		for (RealmConfigDocument.PermissionConfig permission : cfg.permissions()) {
			if (permission == null || permission.name() == null || permission.name().isBlank()) {
				throw new RealmConfigException("Permission name must not be blank");
			}
			String normalized;
			try {
				normalized = PermissionService.normalizeName(permission.name());
			}
			catch (IllegalArgumentException ex) {
				throw new RealmConfigException("Invalid permission name in configuration: " + ex.getMessage(), ex);
			}
			if (!permissionNames.add(normalized)) {
				throw new RealmConfigException("Duplicate permission name in configuration: " + normalized);
			}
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

		Set<String> resourceIdentifiers = new HashSet<>();
		for (RealmConfigDocument.ResourceServerConfig rs : cfg.resourceServers()) {
			if (rs == null || rs.identifier() == null || rs.identifier().isBlank()) {
				throw new RealmConfigException("Resource server identifier must not be blank");
			}
			String identifier = rs.identifier().trim();
			if (!resourceIdentifiers.add(identifier)) {
				throw new RealmConfigException("Duplicate resource server identifier in configuration: " + identifier);
			}
			if (rs.name() == null || rs.name().isBlank()) {
				throw new RealmConfigException("Resource server name must not be blank for: " + identifier);
			}
			Set<String> scopeNames = new HashSet<>();
			for (RealmConfigDocument.ResourceServerScopeConfig scope : rs.scopes()) {
				if (scope == null || scope.name() == null || scope.name().isBlank()) {
					throw new RealmConfigException("Scope name must not be blank for resource server: " + identifier);
				}
				if (!scopeNames.add(scope.name().trim())) {
					throw new RealmConfigException(
							"Duplicate scope name '" + scope.name().trim() + "' on resource server: " + identifier);
				}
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

		if (cfg.botDetection() != null
				&& cfg.attackProtection() != null
				&& cfg.attackProtection().botDetection() != null) {
			throw new RealmConfigException(
					"Cannot specify both legacy 'botDetection' and 'attackProtection.botDetection'");
		}

		validateAttackProtectionStructure(cfg.attackProtection(), effectiveBotDetection(cfg));

		for (RealmConfigDocument.OrganizationConfig org : cfg.organizations()) {
			if (org == null) {
				continue;
			}
			Set<String> orgDomains = new HashSet<>();
			for (RealmConfigDocument.OrganizationDomainConfig dc : org.domains()) {
				if (dc == null || dc.domain() == null || dc.domain().isBlank()) {
					throw new RealmConfigException(
							"Organization '" + org.name() + "' contains a blank domain entry");
				}
				String normalized;
				try {
					normalized = OrganizationDomainValidator.normalize(dc.domain());
				}
				catch (RuntimeException ex) {
					throw new RealmConfigException(
							"Organization '" + org.name() + "' contains invalid domain '" + dc.domain() + "': " + ex.getMessage(),
							ex
					);
				}
				if (!orgDomains.add(normalized)) {
					throw new RealmConfigException(
							"Duplicate domain '" + normalized + "' in organization: " + org.name());
				}
			}
		}

		Set<String> accessRuleKeys = new HashSet<>();
		for (RealmConfigDocument.AccessRuleConfig rule : cfg.accessRules()) {
			if (rule == null) {
				throw new RealmConfigException("Access rule entry must not be null");
			}
			AccessRuleType ruleType;
			AccessRuleMatchType matchType;
			String normalizedValue;
			try {
				ruleType = AccessRuleType.parse(rule.ruleType());
				matchType = AccessRuleMatchType.parse(rule.matchType());
				normalizedValue = matchType == AccessRuleMatchType.EMAIL
						? EmailIdentifierNormalizer.normalizeEmail(rule.value())
						: EmailIdentifierNormalizer.normalizeDomain(rule.value());
			}
			catch (IllegalArgumentException ex) {
				throw new RealmConfigException("Invalid access rule configuration: " + ex.getMessage(), ex);
			}
			if (rule.reason() != null && rule.reason().trim().length() > RealmAccessRule.MAX_REASON_LENGTH) {
				throw new RealmConfigException(
						"Access rule reason must not exceed " + RealmAccessRule.MAX_REASON_LENGTH + " characters");
			}
			String key = accessRuleKey(ruleType, matchType, normalizedValue);
			if (!accessRuleKeys.add(key)) {
				throw new RealmConfigException("Duplicate access rule in configuration: " + key);
			}
		}

		Set<EmailTemplateKey> templateKeys = EnumSet.noneOf(EmailTemplateKey.class);
		for (RealmConfigDocument.EmailTemplateConfig template : cfg.emailTemplates()) {
			if (template == null || template.templateKey() == null || template.templateKey().isBlank()) {
				throw new RealmConfigException("Email template key must not be blank");
			}
			EmailTemplateKey key = EmailTemplateKey.parse(template.templateKey())
					.orElseThrow(() -> new RealmConfigException("Invalid email template key: " + template.templateKey()));
			if (!templateKeys.add(key)) {
				throw new RealmConfigException("Duplicate email template key in configuration: " + key.name());
			}
			if (key.supportsLinkSettings() && template.urlLifetimeSeconds() != null) {
				int lifetime = template.urlLifetimeSeconds();
				if (lifetime < RealmEmailTemplate.MIN_URL_LIFETIME_SECONDS
						|| lifetime > RealmEmailTemplate.MAX_URL_LIFETIME_SECONDS) {
					throw new RealmConfigException(
							"Email template '" + key.name() + "' urlLifetimeSeconds must be between "
									+ RealmEmailTemplate.MIN_URL_LIFETIME_SECONDS + " and "
									+ RealmEmailTemplate.MAX_URL_LIFETIME_SECONDS);
				}
			}
		}

		Set<String> webhookNames = new HashSet<>();
		for (RealmConfigDocument.WebhookConfig webhook : cfg.webhooks()) {
			if (webhook == null || webhook.name() == null || webhook.name().isBlank()) {
				throw new RealmConfigException("Webhook name must not be blank");
			}
			String whName = webhook.name().trim();
			if (whName.length() > MAX_WEBHOOK_NAME_LENGTH) {
				throw new RealmConfigException(
						"Webhook name must not exceed " + MAX_WEBHOOK_NAME_LENGTH + " characters");
			}
			if (!webhookNames.add(whName)) {
				throw new RealmConfigException("Duplicate webhook name in configuration: " + whName);
			}
		}
	}

	private static void validateAttackProtectionStructure(
			RealmConfigDocument.@Nullable AttackProtectionConfig ap,
			RealmConfigDocument.@Nullable BotDetectionConfig bot
	) {
		if (ap != null && ap.bruteForce() != null) {
			RealmConfigDocument.BruteForceConfig bf = ap.bruteForce();
			validateOptionalRange(bf.maxFailedAttempts(),
					RealmAttackProtection.MIN_MAX_FAILED_ATTEMPTS,
					RealmAttackProtection.MAX_MAX_FAILED_ATTEMPTS,
					"attackProtection.bruteForce.maxFailedAttempts");
			validateOptionalRange(bf.failureWindowSeconds(),
					RealmAttackProtection.MIN_FAILURE_WINDOW_SECONDS,
					RealmAttackProtection.MAX_FAILURE_WINDOW_SECONDS,
					"attackProtection.bruteForce.failureWindowSeconds");
			validateOptionalRange(bf.lockoutDurationSeconds(),
					RealmAttackProtection.MIN_LOCKOUT_DURATION_SECONDS,
					RealmAttackProtection.MAX_LOCKOUT_DURATION_SECONDS,
					"attackProtection.bruteForce.lockoutDurationSeconds");
			validateOptionalAllowlist(bf.allowlist(), "attackProtection.bruteForce.allowlist");
		}
		if (ap != null && ap.suspiciousIpThrottling() != null) {
			RealmConfigDocument.SuspiciousIpThrottlingConfig ip = ap.suspiciousIpThrottling();
			if (ip.mode() != null && !ip.mode().isBlank()) {
				try {
					IpThrottleMode.parse(ip.mode());
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Invalid attackProtection.suspiciousIpThrottling.mode: " + ip.mode(), ex);
				}
			}
			validateOptionalRange(ip.distinctUsernamesThreshold(),
					RealmAttackProtection.MIN_IP_DISTINCT_USERNAMES_THRESHOLD,
					RealmAttackProtection.MAX_IP_DISTINCT_USERNAMES_THRESHOLD,
					"attackProtection.suspiciousIpThrottling.distinctUsernamesThreshold");
			validateOptionalRange(ip.maxFailedAttempts(),
					RealmAttackProtection.MIN_IP_MAX_FAILED_ATTEMPTS,
					RealmAttackProtection.MAX_IP_MAX_FAILED_ATTEMPTS,
					"attackProtection.suspiciousIpThrottling.maxFailedAttempts");
			validateOptionalRange(ip.windowSeconds(),
					RealmAttackProtection.MIN_IP_THROTTLE_WINDOW_SECONDS,
					RealmAttackProtection.MAX_IP_THROTTLE_WINDOW_SECONDS,
					"attackProtection.suspiciousIpThrottling.windowSeconds");
			validateOptionalRange(ip.blockDurationSeconds(),
					RealmAttackProtection.MIN_IP_BLOCK_DURATION_SECONDS,
					RealmAttackProtection.MAX_IP_BLOCK_DURATION_SECONDS,
					"attackProtection.suspiciousIpThrottling.blockDurationSeconds");
			validateOptionalAllowlist(ip.allowlist(), "attackProtection.suspiciousIpThrottling.allowlist");
		}
		if (ap != null && ap.breachedPasswords() != null) {
			RealmConfigDocument.BreachedPasswordsConfig bp = ap.breachedPasswords();
			if (bp.action() != null && !bp.action().isBlank()) {
				try {
					HibpAction.parse(bp.action());
				}
				catch (IllegalArgumentException ex) {
					throw new RealmConfigException(
							"Invalid attackProtection.breachedPasswords.action: " + bp.action(), ex);
				}
			}
			validateOptionalRange(bp.timeoutMs(),
					RealmAttackProtection.MIN_HIBP_TIMEOUT_MS,
					RealmAttackProtection.MAX_HIBP_TIMEOUT_MS,
					"attackProtection.breachedPasswords.timeoutMs");
		}
		if (bot != null) {
			try {
				BotDetectionProvider.parse(bot.provider());
				TurnstilePolicy.parse(bot.loginPolicy());
				TurnstilePolicy.parse(bot.signupPolicy());
				TurnstilePolicy.parse(bot.passwordResetPolicy());
			}
			catch (IllegalArgumentException ex) {
				throw new RealmConfigException("Invalid botDetection enum value: " + ex.getMessage(), ex);
			}
			if (bot.failureThreshold() != 0) {
				validateOptionalRange(bot.failureThreshold(),
						RealmAttackProtection.MIN_TURNSTILE_FAILURE_THRESHOLD,
						RealmAttackProtection.MAX_TURNSTILE_FAILURE_THRESHOLD,
						"botDetection.failureThreshold");
			}
			validateOptionalRange(bot.altchaDifficulty(),
					RealmAttackProtection.MIN_ALTCHA_DIFFICULTY,
					RealmAttackProtection.MAX_ALTCHA_DIFFICULTY,
					"botDetection.altchaDifficulty");
			validateOptionalRange(bot.altchaChallengeTtlSeconds(),
					RealmAttackProtection.MIN_ALTCHA_TTL_SECONDS,
					RealmAttackProtection.MAX_ALTCHA_TTL_SECONDS,
					"botDetection.altchaChallengeTtlSeconds");
			validateOptionalAllowlist(bot.ipAllowlist(), "botDetection.ipAllowlist");
		}
	}

	private static void validateOptionalRange(@Nullable Integer value, int min, int max, String field) {
		if (value != null && (value < min || value > max)) {
			throw new RealmConfigException(field + " must be between " + min + " and " + max);
		}
	}

	private static void validateOptionalAllowlist(@Nullable String raw, String field) {
		if (raw == null || raw.isBlank()) {
			return;
		}
		IpAllowListMatcher.ValidationResult result = IpAllowListMatcher.validate(raw);
		if (result.tooLong()) {
			throw new RealmConfigException(
					field + " must not exceed " + IpAllowListMatcher.MAX_ALLOWLIST_LENGTH + " characters");
		}
		if (!result.valid()) {
			throw new RealmConfigException(
					field + " contains invalid IP or CIDR entries: " + String.join(", ", result.invalidEntries()));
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
				cfg.footerText(),
				cfg.themeConfig(),
				cfg.textOverrides()
		);
	}

}
