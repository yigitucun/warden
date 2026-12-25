package com.yigitucun.warden.realm.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.domain.RealmForwardAuth;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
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
	private final IdentityProviderService identityProviderService;
	private final RealmSmtpService realmSmtpService;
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
			IdentityProviderService identityProviderService,
			RealmSmtpService realmSmtpService,
			RealmConfigCodec codec,
			Clock clock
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
				realm.requireNonVerifiableCallbackConfirmation()
		);

		RealmConfigDocument.SelfServiceConfig selfService = new RealmConfigDocument.SelfServiceConfig(
				realm.registrationEnabled(),
				realm.emailVerificationRequired(),
				realm.passwordResetEnabled()
		);

		RealmConfigDocument.BrandingConfig branding = this.realmBrandingService.findByRealmId(realmId)
				.filter(RealmBranding::isCustomized)
				.map(RealmExportService::toBrandingConfig)
				.orElse(null);

		RealmConfigDocument.ForwardAuthConfig forwardAuth = this.realmForwardAuthService.findByRealmId(realmId)
				.map(RealmExportService::toForwardAuthConfig)
				.orElse(null);

		List<RealmConfigDocument.RoleConfig> roles = this.roleService.findAllByRealm(realmId).stream()
				.sorted(Comparator.comparing(Role::name))
				.map(role -> new RealmConfigDocument.RoleConfig(role.name(), role.description()))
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

		List<RealmConfigDocument.ClientConfig> clients = this.oauth2ClientService.findAllByRealm(realmId).stream()
				.sorted(Comparator.comparing(OAuth2Client::clientId))
				.map(RealmExportService::toClientConfig)
				.toList();

		List<RealmConfigDocument.IdentityProviderConfig> identityProviders =
				this.identityProviderService.findAllByRealm(realmId).stream()
						.sorted(Comparator.comparing(IdentityProvider::alias))
						.map(RealmExportService::toIdentityProviderConfig)
						.toList();

		RealmConfigDocument.SmtpConfig smtp = this.realmSmtpService.findByRealmId(realmId)
				.map(RealmExportService::toSmtpConfig)
				.orElse(null);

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
				smtp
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
				branding.footerText()
		);
	}

	private static RealmConfigDocument.ForwardAuthConfig toForwardAuthConfig(RealmForwardAuth config) {
		return new RealmConfigDocument.ForwardAuthConfig(
				config.enabled(),
				sortedCopy(config.allowedHosts())
		);
	}

	private static RealmConfigDocument.ClientConfig toClientConfig(OAuth2Client client) {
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
				client.x509CertificateSubjectDn()
		);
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

	private static List<String> sortedCopy(List<String> values) {
		if (values == null || values.isEmpty()) {
			return List.of();
		}
		return values.stream().sorted().toList();
	}

}
