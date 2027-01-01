package com.yigitucun.warden.aot;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.Locale;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import com.webauthn4j.converter.jackson.WebAuthnCBORModule;
import com.webauthn4j.converter.jackson.WebAuthnJSONModule;
import com.webauthn4j.converter.jackson.deserializer.cbor.AuthenticationExtensionsAuthenticatorOutputsEnvelope;
import com.webauthn4j.converter.jackson.deserializer.cbor.COSEKeyEnvelope;
import com.webauthn4j.data.AuthenticatorAssertionResponse;
import com.webauthn4j.data.AuthenticatorAttestationResponse;
import com.webauthn4j.data.AuthenticatorResponse;
import com.webauthn4j.data.AuthenticatorTransport;
import com.webauthn4j.data.PublicKeyCredential;
import com.webauthn4j.data.PublicKeyCredentialDescriptor;
import com.webauthn4j.data.PublicKeyCredentialParameters;
import com.webauthn4j.data.PublicKeyCredentialType;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AKPCOSEKey;
import com.webauthn4j.data.attestation.authenticator.AbstractCOSEKey;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.attestation.authenticator.COSEKey;
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey;
import com.webauthn4j.data.attestation.authenticator.EdDSACOSEKey;
import com.webauthn4j.data.attestation.authenticator.RSACOSEKey;
import com.webauthn4j.data.attestation.statement.AndroidKeyAttestationStatement;
import com.webauthn4j.data.attestation.statement.AndroidSafetyNetAttestationStatement;
import com.webauthn4j.data.attestation.statement.AppleAnonymousAttestationStatement;
import com.webauthn4j.data.attestation.statement.AttestationStatement;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.attestation.statement.COSEKeyOperation;
import com.webauthn4j.data.attestation.statement.COSEKeyType;
import com.webauthn4j.data.attestation.statement.FIDOU2FAttestationStatement;
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement;
import com.webauthn4j.data.attestation.statement.PackedAttestationStatement;
import com.webauthn4j.data.attestation.statement.TPMAttestationStatement;
import com.webauthn4j.data.client.ClientDataType;
import com.webauthn4j.data.client.CollectedClientData;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.TokenBinding;
import com.webauthn4j.data.client.TokenBindingStatus;
import com.webauthn4j.data.extension.authenticator.AuthenticationExtensionsAuthenticatorOutputs;
import com.webauthn4j.data.extension.client.AuthenticationExtensionsClientOutputs;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.accesscontrol.domain.WaitlistStatus;
import com.yigitucun.warden.api.web.dto.AccessControlApiDtos;
import com.yigitucun.warden.api.web.dto.ClientApiDtos;
import com.yigitucun.warden.api.web.dto.DelegatedAdminApiDtos;
import com.yigitucun.warden.api.web.dto.KeyApiDtos;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos;
import com.yigitucun.warden.api.web.dto.OrganizationDomainApiDtos;
import com.yigitucun.warden.api.web.dto.OrganizationInvitationApiDtos;
import com.yigitucun.warden.api.web.dto.PermissionApiDtos;
import com.yigitucun.warden.api.web.dto.RealmApiDtos;
import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos;
import com.yigitucun.warden.api.web.dto.ResourceServerApiDtos;
import com.yigitucun.warden.api.web.dto.ScimTokenApiDtos;
import com.yigitucun.warden.api.web.dto.UserApiDtos;
import com.yigitucun.warden.api.web.dto.UserInvitationApiDtos;
import com.yigitucun.warden.attackprotection.application.TurnstileService;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.branding.domain.BrandingThemePresets;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.client.domain.ClaimTemplateTarget;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2ClientCredentialType;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.idp.domain.BrokerAuthorizationRequest;
import com.yigitucun.warden.invitation.domain.InvitationStatus;
import com.yigitucun.warden.mfa.domain.MfaFactorType;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDeliveryStatus;
import com.yigitucun.warden.oauth2.infrastructure.WardenUserDetailsDeserializer;
import com.yigitucun.warden.oauth2.infrastructure.WardenUserDetailsMixin;
import com.yigitucun.warden.oauth2.web.ApprovedCallbackConfirmation;
import com.yigitucun.warden.oauth2.web.PendingCallbackConfirmation;
import com.yigitucun.warden.organization.domain.OrganizationDomainStatus;
import com.yigitucun.warden.organization.domain.PendingOrganizationAuthContext;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;
import com.yigitucun.warden.passkey.application.PasskeyWebDtos;
import com.yigitucun.warden.passwordless.domain.PasswordlessChallengePurpose;
import com.yigitucun.warden.passwordless.domain.PendingPasswordlessLogin;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.AccountLinkingMode;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.SubFormat;
import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import com.yigitucun.warden.scim.web.ScimDtos;
import com.yigitucun.warden.security.domain.EmailNotVerifiedException;
import com.yigitucun.warden.security.domain.PendingHomeRealmLogin;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.userimport.application.BulkImportConflictMode;
import com.yigitucun.warden.userimport.application.BulkImportFormat;
import com.yigitucun.warden.userimport.application.BulkUserImportError;
import com.yigitucun.warden.userimport.application.BulkUserImportResult;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos;
import org.springframework.aot.hint.BindingReflectionHintsRegistrar;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;
import org.springframework.aot.hint.TypeReference;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.AccountExpiredException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;
import org.springframework.security.web.savedrequest.SavedCookie;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMapAdapter;
import org.springframework.web.servlet.FlashMap;

public class WardenRuntimeHints implements RuntimeHintsRegistrar {

	private static final MemberCategory[] SERIALIZATION_REFLECTION_CATEGORIES = {
			MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
			MemberCategory.INVOKE_DECLARED_METHODS,
			MemberCategory.ACCESS_DECLARED_FIELDS
	};

	// Precompiled JTE templates are loaded via ClassLoader#loadClass, inspected via Class#getDeclaredMethods()
	// in gg.jte.runtime.Template#findRenderMethods, and invoked exclusively through static render/renderMap methods.
	// Neither constructors nor the numerous private TEXT_PART_BINARY_* fields are accessed reflectively.
	private static final MemberCategory[] JTE_TEMPLATE_REFLECTION_CATEGORIES = {
			MemberCategory.INVOKE_DECLARED_METHODS
	};

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		registerSessionSerializable(hints,
				WardenUserDetails.class,
				PendingHomeRealmLogin.class,
				PendingHomeRealmLogin.Step.class,
				PendingMfaAuthentication.class,
				PendingMfaAuthentication.PrimaryAuthMethod.class,
				PendingPasswordlessLogin.class,
				PasswordlessChallengePurpose.class,
				EmailTemplateKey.class,
				PendingPasskeyChallenge.class,
				PendingCallbackConfirmation.class,
				ApprovedCallbackConfirmation.class,
				BotDetectionProvider.class,
				EmailProviderType.class,
				OAuth2ApplicationType.class,
				OAuth2ClientCredentialType.class,
				ClientConnectionType.class,
				ClientLoginExperience.class,
				ClaimTemplateSource.class,
				ClaimTemplateTarget.class,
				ThirdPartyAccessPolicy.class,
				OrganizationDomainStatus.class,
				PendingOrganizationAuthContext.class,
				ApiAccessChannel.class,
				MfaPolicy.class,
				MfaFactorType.class,
				BackChannelLogoutDeliveryStatus.class,
				SubFormat.class,
				AccessMode.class,
				AccountLinkingMode.class,
				AccessRuleType.class,
				AccessRuleMatchType.class,
				WaitlistStatus.class,
				InvitationStatus.class,
				DelegatedAdminAccessLevel.class,
				BrokerAuthorizationRequest.class,
				BrokerAuthorizationRequest.Intent.class,
				SecurityContextImpl.class,
				AbstractAuthenticationToken.class,
				UsernamePasswordAuthenticationToken.class,
				SimpleGrantedAuthority.class,
				WebAuthenticationDetails.class,
				DefaultSavedRequest.class,
				SavedCookie.class,
				DefaultCsrfToken.class,
				FlashMap.class,
				LinkedMultiValueMap.class,
				MultiValueMapAdapter.class,
				CopyOnWriteArrayList.class,
				BadCredentialsException.class,
				DisabledException.class,
				EmailNotVerifiedException.class,
				LockedException.class,
				AccountExpiredException.class,
				CredentialsExpiredException.class,
				InternalAuthenticationServiceException.class,
				UsernameNotFoundException.class,
				String.class,
				Boolean.class,
				Integer.class,
				Long.class,
				UUID.class,
				Locale.class,
				Instant.class,
				Duration.class,
				ArrayList.class,
				LinkedList.class,
				HashMap.class,
				LinkedHashMap.class,
				TreeMap.class,
				HashSet.class,
				LinkedHashSet.class,
				TreeSet.class,
				String.CASE_INSENSITIVE_ORDER.getClass()
		);

		registerSerializationTypeNames(hints,
				"java.util.Collections$UnmodifiableCollection",
				"java.util.Collections$UnmodifiableList",
				"java.util.Collections$UnmodifiableRandomAccessList",
				"java.util.Collections$UnmodifiableSet",
				"java.util.Collections$UnmodifiableMap",
				"java.util.Collections$EmptyList",
				"java.util.Collections$EmptySet",
				"java.util.Collections$EmptyMap",
				"java.util.Collections$SingletonList",
				"java.time.Ser",
				"org.springframework.security.core.authority.FactorGrantedAuthority",
				"org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest",
				"org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationResponseType"
		);

		registerReflection(hints,
				TurnstileService.TurnstileVerifyResponse.class,
				WardenUserDetailsMixin.class,
				WardenUserDetailsDeserializer.class,
				PasskeyWebDtos.PasskeyLoginOptionsRequest.class,
				PasskeyWebDtos.PasskeyLoginVerifyResponse.class,
				PasskeyWebDtos.PasskeyRenameRequest.class,
				PasskeyWebDtos.PasskeySummaryResponse.class,
				PasskeyWebDtos.PasskeyErrorResponse.class,
				PublicKeyCredential.class,
				AuthenticatorResponse.class,
				AuthenticatorAttestationResponse.class,
				AuthenticatorAssertionResponse.class,
				CollectedClientData.class,
				ClientDataType.class,
				Origin.class,
				TokenBinding.class,
				TokenBindingStatus.class,
				AttestationObject.class,
				AuthenticatorData.class,
				AttestedCredentialData.class,
				COSEKey.class,
				AbstractCOSEKey.class,
				EC2COSEKey.class,
				RSACOSEKey.class,
				EdDSACOSEKey.class,
				AKPCOSEKey.class,
				COSEKeyEnvelope.class,
				COSEAlgorithmIdentifier.class,
				COSEKeyType.class,
				COSEKeyOperation.class,
				AttestationStatement.class,
				NoneAttestationStatement.class,
				PackedAttestationStatement.class,
				FIDOU2FAttestationStatement.class,
				AndroidKeyAttestationStatement.class,
				AndroidSafetyNetAttestationStatement.class,
				TPMAttestationStatement.class,
				AppleAnonymousAttestationStatement.class,
				AuthenticationExtensionsClientOutputs.class,
				AuthenticationExtensionsAuthenticatorOutputs.class,
				AuthenticationExtensionsAuthenticatorOutputsEnvelope.class,
				AuthenticatorTransport.class,
				PublicKeyCredentialType.class,
				PublicKeyCredentialDescriptor.class,
				PublicKeyCredentialParameters.class,
				WebAuthnJSONModule.class,
				WebAuthnCBORModule.class
		);

		registerReflectionTypeNames(hints,
				"com.github.benmanes.caffeine.cache.SSMS",
				"com.github.benmanes.caffeine.cache.SSMSA",
				"com.github.benmanes.caffeine.cache.SSMSW",
				"com.github.benmanes.caffeine.cache.SSSMSW",
				"com.github.benmanes.caffeine.cache.PSMS",
				"com.github.benmanes.caffeine.cache.PSAMS",
				"com.github.benmanes.caffeine.cache.PSWMS",
				"com.github.benmanes.caffeine.cache.PD",
				"com.github.benmanes.caffeine.cache.PDA",
				"com.github.benmanes.caffeine.cache.PS",
				"com.github.benmanes.caffeine.cache.PSA",
				// Jakarta Mail / Angus Mail & Activation SPI loaded via generic FactoryFinder.find(...)
				"org.eclipse.angus.mail.util.MailStreamProvider",
				"org.eclipse.angus.mail.smtp.SMTPProvider",
				"org.eclipse.angus.mail.smtp.SMTPSSLProvider",
				"org.eclipse.angus.mail.smtp.SMTPTransport",
				"org.eclipse.angus.mail.smtp.SMTPSSLTransport",
				"org.eclipse.angus.mail.handlers.text_plain",
				"org.eclipse.angus.mail.handlers.text_html",
				"org.eclipse.angus.mail.handlers.text_xml",
				"org.eclipse.angus.mail.handlers.multipart_mixed",
				"org.eclipse.angus.mail.handlers.message_rfc822",
				"org.eclipse.angus.activation.MailcapRegistryProviderImpl",
				"org.eclipse.angus.activation.MimeTypeRegistryProviderImpl",
				"jakarta.mail.internet.MimeMessage",
				// Spring Security 7 Jackson 3 modules, mixins, deserializers, and OAuth2 value types
				"org.springframework.security.jackson.CoreJacksonModule",
				"org.springframework.security.jackson.AnonymousAuthenticationTokenMixin",
				"org.springframework.security.jackson.BadCredentialsExceptionMixin",
				"org.springframework.security.jackson.FactorGrantedAuthorityMixin",
				"org.springframework.security.jackson.OneTimeTokenAuthenticationMixin",
				"org.springframework.security.jackson.RememberMeAuthenticationTokenMixin",
				"org.springframework.security.jackson.SimpleGrantedAuthorityMixin",
				"org.springframework.security.jackson.TestingAuthenticationTokenMixin",
				"org.springframework.security.jackson.UserDeserializer",
				"org.springframework.security.jackson.UserMixin",
				"org.springframework.security.jackson.UsernamePasswordAuthenticationTokenDeserializer",
				"org.springframework.security.jackson.UsernamePasswordAuthenticationTokenMixin",
				"org.springframework.security.web.jackson.WebJacksonModule",
				"org.springframework.security.web.jackson.WebServletJacksonModule",
				"org.springframework.security.web.jackson.CookieDeserializer",
				"org.springframework.security.web.jackson.CookieMixin",
				"org.springframework.security.web.jackson.DefaultCsrfTokenMixin",
				"org.springframework.security.web.jackson.DefaultSavedRequestMixin",
				"org.springframework.security.web.jackson.PreAuthenticatedAuthenticationTokenDeserializer",
				"org.springframework.security.web.jackson.PreAuthenticatedAuthenticationTokenMixin",
				"org.springframework.security.web.jackson.SavedCookieMixin",
				"org.springframework.security.web.jackson.SwitchUserGrantedAuthorityMixIn",
				"org.springframework.security.web.jackson.WebAuthenticationDetailsMixin",
				"org.springframework.security.oauth2.server.authorization.jackson.OAuth2AuthorizationServerJacksonModule",
				"org.springframework.security.oauth2.server.authorization.jackson.JwsAlgorithmMixin",
				"org.springframework.security.oauth2.server.authorization.jackson.OAuth2AuthorizationRequestDeserializer",
				"org.springframework.security.oauth2.server.authorization.jackson.OAuth2AuthorizationRequestMixin",
				"org.springframework.security.oauth2.server.authorization.jackson.OAuth2TokenExchangeActorMixin",
				"org.springframework.security.oauth2.server.authorization.jackson.OAuth2TokenExchangeCompositeAuthenticationTokenMixin",
				"org.springframework.security.oauth2.server.authorization.jackson.OAuth2TokenFormatMixin",
				"org.springframework.security.core.userdetails.User",
				"org.springframework.security.oauth2.jose.jws.SignatureAlgorithm",
				"org.springframework.security.oauth2.jose.jws.MacAlgorithm",
				"org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat",
				"org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeActor",
				"org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeCompositeAuthenticationToken",
				"jakarta.servlet.http.Cookie",
				"java.util.Arrays$ArrayList",
				"java.net.URL",
				"java.util.Date"
		);

		registerPrecompiledJteHints(hints, classLoader);

		new BindingReflectionHintsRegistrar().registerReflectionHints(
				hints.reflection(),
				RealmConfigDocument.class,
				RealmConfigDocument.SecurityPolicyConfig.class,
				RealmConfigDocument.SelfServiceConfig.class,
				RealmConfigDocument.BrandingConfig.class,
				BrandingThemeConfig.class,
				BrandingThemeConfig.Colors.class,
				BrandingThemeConfig.Fonts.class,
				BrandingThemeConfig.Borders.class,
				BrandingThemeConfig.Widget.class,
				BrandingThemeConfig.Page.class,
				BrandingThemeConfig.LinkStyle.class,
				BrandingThemeConfig.ShapeStyle.class,
				BrandingThemeConfig.LogoPosition.class,
				BrandingThemeConfig.TextAlignment.class,
				BrandingThemeConfig.SocialButtonsLayout.class,
				BrandingThemeConfig.PageLayout.class,
				BrandingFontFamily.class,
				BrandingThemePresets.ThemePreset.class,
				BrandingTextOverrides.class,
				RealmResourceApiDtos.BrandingResponse.class,
				RealmResourceApiDtos.PutBrandingRequest.class,
				RealmResourceApiDtos.BrandingMetadataResponse.class,
				RealmResourceApiDtos.BrandingPresetResponse.class,
				RealmResourceApiDtos.BrandingFontResponse.class,
				RealmApiDtos.RealmResponse.class,
				RealmApiDtos.SecurityPolicyPatch.class,
				RealmApiDtos.SelfServicePatch.class,
				ResourceServerApiDtos.ResourceServerResponse.class,
				ResourceServerApiDtos.ResourceServerScopeResponse.class,
				ResourceServerApiDtos.CreateResourceServerRequest.class,
				ResourceServerApiDtos.CreateResourceServerScopeRequest.class,
				ResourceServerApiDtos.PatchResourceServerRequest.class,
				ResourceServerApiDtos.ClientApiAccessResponse.class,
				ResourceServerApiDtos.ClientApiAccessChannelResponse.class,
				ResourceServerApiDtos.UpdateClientApiAccessRequest.class,
				ClientApiDtos.ClientResponse.class,
				ClientApiDtos.ClientCreatedResponse.class,
				ClientApiDtos.ClientSecretRotationResponse.class,
				ClientApiDtos.CreateClientRequest.class,
				ClientApiDtos.PatchClientRequest.class,
				ClientApiDtos.ClientConnectionChannelResponse.class,
				ClientApiDtos.ClientIdentityProviderConnectionResponse.class,
				ClientApiDtos.ClientConnectionsResponse.class,
				ClientApiDtos.ClientIdentityProviderConnectionInput.class,
				ClientApiDtos.UpdateClientConnectionsRequest.class,
				ClientApiDtos.ClaimTemplateDto.class,
				ClaimTemplateRule.class,
				RealmConfigDocument.ClaimTemplateConfig.class,
				KeyApiDtos.RotateKeyRequest.class,
				KeyApiDtos.KeyResponse.class,
				RealmIntegrationApiDtos.SmtpSettingsResponse.class,
				RealmIntegrationApiDtos.PutSmtpSettingsRequest.class,
				UserInvitationApiDtos.InvitationResponse.class,
				UserInvitationApiDtos.InvitationPageResponse.class,
				UserInvitationApiDtos.CreateInvitationRequest.class,
				AccessControlApiDtos.WaitlistEntryResponse.class,
				AccessControlApiDtos.WaitlistPageResponse.class,
				AccessControlApiDtos.ApproveWaitlistRequest.class,
				AccessControlApiDtos.AccessRuleResponse.class,
				AccessControlApiDtos.CreateAccessRuleRequest.class,
				AccessControlApiDtos.SignupProtectionResponse.class,
				AccessControlApiDtos.UpdateSignupProtectionRequest.class,
				OrganizationApiDtos.OrganizationResponse.class,
				OrganizationApiDtos.OrganizationSummaryResponse.class,
				OrganizationApiDtos.OrganizationDetailResponse.class,
				OrganizationApiDtos.OrganizationPageResponse.class,
				OrganizationApiDtos.CreateOrganizationRequest.class,
				OrganizationApiDtos.PatchOrganizationRequest.class,
				OrganizationApiDtos.PutOrganizationBrandingRequest.class,
				OrganizationApiDtos.PutMetadataEntryRequest.class,
				OrganizationApiDtos.OrganizationRoleResponse.class,
				OrganizationApiDtos.CreateOrganizationRoleRequest.class,
				OrganizationApiDtos.PatchOrganizationRoleRequest.class,
				OrganizationApiDtos.OrganizationMemberResponse.class,
				OrganizationApiDtos.OrganizationRoleRef.class,
				OrganizationApiDtos.OrganizationMemberPageResponse.class,
				OrganizationApiDtos.AddOrganizationMemberRequest.class,
				OrganizationApiDtos.PutOrganizationRoleIdsRequest.class,
				OrganizationApiDtos.OrganizationGroupResponse.class,
				OrganizationApiDtos.LinkOrganizationGroupRequest.class,
				OrganizationApiDtos.OrganizationConnectionResponse.class,
				OrganizationApiDtos.OrganizationIdpConnectionResponse.class,
				OrganizationApiDtos.OrganizationConnectionsResponse.class,
				OrganizationApiDtos.AddOrganizationConnectionRequest.class,
				OrganizationApiDtos.PatchOrganizationConnectionRequest.class,
				OrganizationApiDtos.OrganizationApplicationResponse.class,
				OrganizationApiDtos.OrganizationApplicationsResponse.class,
				OrganizationApiDtos.PutApplicationPolicyRequest.class,
				OrganizationApiDtos.AddOrganizationApplicationRequest.class,
				OrganizationApiDtos.OrganizationM2mClientResponse.class,
				OrganizationApiDtos.OrganizationM2mResponse.class,
				OrganizationApiDtos.AnyOrgM2mClientResponse.class,
				OrganizationApiDtos.PutAnyOrgM2mRequest.class,
				OrganizationDomainApiDtos.OrganizationDomainResponse.class,
				OrganizationDomainApiDtos.CreateOrganizationDomainRequest.class,
				OrganizationDomainApiDtos.UpdateOrganizationDomainRequest.class,
				OrganizationInvitationApiDtos.OrganizationInvitationResponse.class,
				OrganizationInvitationApiDtos.OrganizationInvitationPageResponse.class,
				OrganizationInvitationApiDtos.CreateOrganizationInvitationRequest.class,
				RealmConfigDocument.OrganizationConfig.class,
				RealmConfigDocument.OrganizationRoleConfig.class,
				RealmConfigDocument.OrganizationGroupConfig.class,
				RealmConfigDocument.OrganizationConnectionConfig.class,
				RealmConfigDocument.PermissionConfig.class,
				PermissionApiDtos.PermissionResponse.class,
				PermissionApiDtos.CreatePermissionRequest.class,
				PermissionApiDtos.UpdatePermissionRequest.class,
				PermissionApiDtos.AssignPermissionsRequest.class,
				DelegatedAdminApiDtos.DelegatedAdminResponse.class,
				DelegatedAdminApiDtos.GrantDelegatedAdminRequest.class,
				DelegatedAdminApiDtos.UpdateDelegatedAdminRequest.class,
				UserApiDtos.LinkedIdentityResponse.class,
				UserApiDtos.BulkUserImportResponse.class,
				UserApiDtos.BulkUserImportErrorResponse.class,
				BulkImportFormat.class,
				BulkImportConflictMode.class,
				BulkUserImportResult.class,
				BulkUserImportError.class,
				WellKnownAppLinksDtos.AppleAppSiteAssociation.class,
				WellKnownAppLinksDtos.AppleAppLinks.class,
				WellKnownAppLinksDtos.AppleAppLinkDetail.class,
				WellKnownAppLinksDtos.AppleAppLinkComponent.class,
				WellKnownAppLinksDtos.AppleWebCredentials.class,
				WellKnownAppLinksDtos.AndroidAssetLink.class,
				WellKnownAppLinksDtos.AndroidAssetLinkTarget.class,
				ScimDtos.ScimErrorResponse.class,
				ScimDtos.ScimListResponse.class,
				ScimDtos.ScimMeta.class,
				ScimDtos.ScimName.class,
				ScimDtos.ScimEmail.class,
				ScimDtos.ScimUserGroup.class,
				ScimDtos.ScimGroupMember.class,
				ScimDtos.ScimUserResource.class,
				ScimDtos.ScimGroupResource.class,
				ScimDtos.FeatureSupport.class,
				ScimDtos.BulkSupport.class,
				ScimDtos.FilterSupport.class,
				ScimDtos.AuthenticationScheme.class,
				ScimDtos.ServiceProviderConfigResponse.class,
				ScimDtos.SchemaExtension.class,
				ScimDtos.ResourceTypeResponse.class,
				ScimDtos.SchemaAttribute.class,
				ScimDtos.SchemaResponse.class,
				ScimTokenApiDtos.CreateScimTokenRequest.class,
				ScimTokenApiDtos.ScimTokenResponse.class,
				ScimTokenApiDtos.ScimTokenCreatedResponse.class
		);

		hints.resources().registerPattern("messages*.properties");
		hints.resources().registerPattern("static/fonts/*.woff2");
		hints.resources().registerPattern("security/disposable-email-domains.txt");
		hints.resources().registerPattern("gg/jte/generated/precompiled/**/*.bin");
		hints.resources().registerPattern("META-INF/services/jakarta.mail.Provider");
		hints.resources().registerPattern("META-INF/services/jakarta.mail.util.StreamProvider");
		hints.resources().registerPattern("META-INF/services/jakarta.activation.spi.MailcapRegistryProvider");
		hints.resources().registerPattern("META-INF/services/jakarta.activation.spi.MimeTypeRegistryProvider");
		hints.resources().registerPattern("META-INF/jakarta.default.providers");
		hints.resources().registerPattern("META-INF/jakarta.providers");
		hints.resources().registerPattern("META-INF/javamail.default.providers");
		hints.resources().registerPattern("META-INF/javamail.providers");
		hints.resources().registerPattern("META-INF/jakarta.default.address.map");
		hints.resources().registerPattern("META-INF/jakarta.address.map");
		hints.resources().registerPattern("META-INF/javamail.default.address.map");
		hints.resources().registerPattern("META-INF/javamail.address.map");
		hints.resources().registerPattern("META-INF/jakarta.charset.map");
		hints.resources().registerPattern("META-INF/javamail.charset.map");
		hints.resources().registerPattern("META-INF/jakarta.mailcap");
		hints.resources().registerPattern("META-INF/jakarta.mailcap.default");
		hints.resources().registerPattern("META-INF/mailcap");
		hints.resources().registerPattern("META-INF/mailcap.default");
		hints.resources().registerPattern("META-INF/jakarta.mime.types");
		hints.resources().registerPattern("META-INF/jakarta.mimetypes.default");
		hints.resources().registerPattern("META-INF/mime.types");
		hints.resources().registerPattern("META-INF/mimetypes.default");
	}

	private static void registerPrecompiledJteHints(RuntimeHints hints, ClassLoader classLoader) {
		PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver(classLoader);
		String prefix = "gg/jte/generated/precompiled/";
		try {
			for (Resource resource : resolver.getResources("classpath*:" + prefix + "**/*.class")) {
				String url = resource.getURL().toString();
				int idx = url.indexOf(prefix);
				if (idx < 0) {
					continue;
				}
				String relativePath = url.substring(idx, url.length() - ".class".length());
				// Anonymous HtmlContent inner classes ($1, $2, ...) are instantiated directly from render(...) bytecode
				// and are never loaded or invoked reflectively by JTE.
				if (relativePath.indexOf('$') >= 0) {
					continue;
				}
				String className = relativePath.replace('/', '.');
				hints.reflection().registerType(TypeReference.of(className), builder -> builder
						.withMembers(JTE_TEMPLATE_REFLECTION_CATEGORIES));
			}
		}
		catch (IOException ex) {
			throw new UncheckedIOException("Failed to scan precompiled JTE template classes for native hints", ex);
		}
	}

	private static void registerSessionSerializable(RuntimeHints hints, Class<?>... types) {
		for (Class<?> type : types) {
			registerSerializationType(hints, TypeReference.of(type));
		}
	}

	private static void registerSerializationTypeNames(RuntimeHints hints, String... typeNames) {
		for (String typeName : typeNames) {
			registerSerializationType(hints, TypeReference.of(typeName));
		}
	}

	@SuppressWarnings("removal")
	private static void registerSerializationType(RuntimeHints hints, TypeReference typeRef) {
		hints.serialization().registerType(typeRef);
		hints.reflection().registerType(typeRef, builder -> builder
				.withJavaSerialization(true)
				.withMembers(SERIALIZATION_REFLECTION_CATEGORIES));
	}

	private static void registerReflection(RuntimeHints hints, Class<?>... types) {
		for (Class<?> type : types) {
			hints.reflection().registerType(type, builder -> builder
					.withMembers(SERIALIZATION_REFLECTION_CATEGORIES));
		}
	}

	private static void registerReflectionTypeNames(RuntimeHints hints, String... typeNames) {
		for (String typeName : typeNames) {
			hints.reflection().registerType(TypeReference.of(typeName), builder -> builder
					.withMembers(SERIALIZATION_REFLECTION_CATEGORIES));
		}
	}

}
