package com.yigitucun.warden;

import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.webauthn4j.data.PublicKeyCredential;
import com.yigitucun.warden.api.web.dto.RealmResourceApiDtos;
import com.yigitucun.warden.branding.domain.BrandingFontFamily;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.idp.domain.BrokerAuthorizationRequest;
import com.yigitucun.warden.oauth2.web.PendingCallbackConfirmation;
import com.yigitucun.warden.organization.domain.PendingOrganizationAuthContext;
import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.scim.web.ScimDtos;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.userimport.application.BulkUserImportResult;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos;
import org.junit.jupiter.api.Test;
import org.springframework.aot.hint.BindingReflectionHintsRegistrar;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;
import org.springframework.aot.hint.TypeHint;
import org.springframework.aot.hint.TypeReference;
import org.springframework.aot.hint.annotation.RegisterReflectionForBinding;
import org.springframework.aot.hint.predicate.RuntimeHintsPredicates;
import org.springframework.beans.BeanUtils;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.context.annotation.ImportRuntimeHints;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.type.filter.AnnotationTypeFilter;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

class WardenRuntimeHintsTest {

	private static final List<String> REQUIRED_CAFFEINE_TYPES = List.of(
			"com.github.benmanes.caffeine.cache.SSMS",
			"com.github.benmanes.caffeine.cache.SSMSA",
			"com.github.benmanes.caffeine.cache.SSMSW",
			"com.github.benmanes.caffeine.cache.SSSMSW",
			"com.github.benmanes.caffeine.cache.PSMS",
			"com.github.benmanes.caffeine.cache.PSAMS",
			"com.github.benmanes.caffeine.cache.PSWMS"
	);

	private static RuntimeHints collectAllApplicationRuntimeHints(ClassLoader classLoader) {
		RuntimeHints hints = new RuntimeHints();
		BindingReflectionHintsRegistrar bindingRegistrar = new BindingReflectionHintsRegistrar();
		Set<Class<? extends RuntimeHintsRegistrar>> registrars = new LinkedHashSet<>();

		ClassPathScanningCandidateComponentProvider scanner = new ClassPathScanningCandidateComponentProvider(false);
		scanner.addIncludeFilter(new AnnotationTypeFilter(ImportRuntimeHints.class));
		scanner.addIncludeFilter(new AnnotationTypeFilter(RegisterReflectionForBinding.class));

		for (BeanDefinition candidate : scanner.findCandidateComponents("com.yigitucun.warden")) {
			String className = candidate.getBeanClassName();
			if (className == null) {
				continue;
			}
			Class<?> beanClass;
			try {
				beanClass = Class.forName(className, false, classLoader);
			}
			catch (ClassNotFoundException ex) {
				throw new IllegalStateException("Failed to load scanned class " + className, ex);
			}

			MergedAnnotations annotations = MergedAnnotations.from(beanClass, MergedAnnotations.SearchStrategy.TYPE_HIERARCHY);
			annotations.stream(ImportRuntimeHints.class).forEach(ann -> {
				@SuppressWarnings("unchecked")
				Class<? extends RuntimeHintsRegistrar>[] values =
						(Class<? extends RuntimeHintsRegistrar>[]) ann.getClassArray("value");
				for (Class<? extends RuntimeHintsRegistrar> registrarClass : values) {
					registrars.add(registrarClass);
				}
			});
			annotations.stream(RegisterReflectionForBinding.class).forEach(ann -> {
				Class<?>[] classes = ann.getClassArray("classes");
				if (classes.length > 0) {
					bindingRegistrar.registerReflectionHints(hints.reflection(), classes);
				}
			});
		}

		assertThat(registrars)
				.as("Must discover root and per-module @ImportRuntimeHints registrars")
				.contains(WardenRuntimeHints.class)
				.hasSizeGreaterThanOrEqualTo(19);

		for (Class<? extends RuntimeHintsRegistrar> registrarClass : registrars) {
			BeanUtils.instantiateClass(registrarClass).registerHints(hints, classLoader);
		}
		return hints;
	}

	@Test
	void registersRequiredCaffeineCacheAndNodeFactoryReflectionHints() {
		RuntimeHints hints = collectAllApplicationRuntimeHints(getClass().getClassLoader());

		for (String className : REQUIRED_CAFFEINE_TYPES) {
			assertThatCode(() -> Class.forName(className, false, getClass().getClassLoader()))
					.as("Caffeine internal class %s must exist on classpath", className)
					.doesNotThrowAnyException();

			TypeReference typeRef = TypeReference.of(className);
			assertThat(RuntimeHintsPredicates.reflection()
					.onType(typeRef)
					.withMemberCategories(
							MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
							MemberCategory.INVOKE_DECLARED_METHODS,
							MemberCategory.ACCESS_DECLARED_FIELDS
					))
					.as("Reflection hint must be registered for %s", className)
					.accepts(hints);
		}
	}

	@Test
	void coversActualCaffeineCacheImplementationsUsedByWarden() {
		RuntimeHints hints = collectAllApplicationRuntimeHints(getClass().getClassLoader());

		Cache<Object, Object> expireAfterAccessCache = Caffeine.newBuilder()
				.maximumSize(16)
				.expireAfterAccess(Duration.ofMinutes(1))
				.build();
		Cache<Object, Object> expireAfterWriteCache = Caffeine.newBuilder()
				.maximumSize(16)
				.expireAfterWrite(Duration.ofMinutes(1))
				.build();
		Cache<Object, Object> expireAfterWriteStatsCache = Caffeine.newBuilder()
				.maximumSize(16)
				.expireAfterWrite(Duration.ofMinutes(1))
				.recordStats()
				.build();
		Cache<Object, Object> boundedCache = Caffeine.newBuilder()
				.maximumSize(16)
				.build();

		assertThat(RuntimeHintsPredicates.reflection()
				.onType(TypeReference.of(expireAfterAccessCache.asMap().getClass().getName())))
				.accepts(hints);
		assertThat(RuntimeHintsPredicates.reflection()
				.onType(TypeReference.of(expireAfterWriteCache.asMap().getClass().getName())))
				.accepts(hints);
		assertThat(RuntimeHintsPredicates.reflection()
				.onType(TypeReference.of(expireAfterWriteStatsCache.asMap().getClass().getName())))
				.accepts(hints);
		assertThat(RuntimeHintsPredicates.reflection()
				.onType(TypeReference.of(boundedCache.asMap().getClass().getName())))
				.accepts(hints);
	}

	@Test
	void registersRealmConfigDocumentAndModuleDtoBindingHints() {
		RuntimeHints hints = collectAllApplicationRuntimeHints(getClass().getClassLoader());

		List<Class<?>> configTypes = List.of(
				RealmConfigDocument.class,
				RealmConfigDocument.RealmConfig.class,
				RealmConfigDocument.SecurityPolicyConfig.class,
				RealmConfigDocument.SelfServiceConfig.class,
				RealmConfigDocument.BrandingConfig.class,
				BrandingThemeConfig.class,
				BrandingThemeConfig.Colors.class,
				BrandingThemeConfig.Fonts.class,
				BrandingThemeConfig.Borders.class,
				BrandingThemeConfig.Widget.class,
				BrandingThemeConfig.Page.class,
				BrandingFontFamily.class,
				BrandingTextOverrides.class,
				RealmResourceApiDtos.BrandingResponse.class,
				RealmResourceApiDtos.PutBrandingRequest.class,
				RealmResourceApiDtos.BrandingMetadataResponse.class,
				RealmConfigDocument.ForwardAuthConfig.class,
				RealmConfigDocument.RoleConfig.class,
				RealmConfigDocument.GroupConfig.class,
				RealmConfigDocument.ClientConfig.class,
				RealmConfigDocument.IdentityProviderConfig.class,
				RealmConfigDocument.SmtpConfig.class,
				RealmConfigDocument.OrganizationDomainConfig.class,
				RealmConfigDocument.BruteForceConfig.class,
				RealmConfigDocument.SuspiciousIpThrottlingConfig.class,
				RealmConfigDocument.BreachedPasswordsConfig.class,
				RealmConfigDocument.SignupProtectionConfig.class,
				RealmConfigDocument.AttackProtectionConfig.class,
				RealmConfigDocument.AccessRuleConfig.class,
				RealmConfigDocument.EmailTemplateConfig.class,
				RealmConfigDocument.WebhookConfig.class,
				ScimDtos.ScimUserResource.class,
				WellKnownAppLinksDtos.AppleAppSiteAssociation.class,
				WellKnownAppLinksDtos.AndroidAssetLink.class,
				BulkUserImportResult.class
		);

		for (Class<?> configType : configTypes) {
			assertThat(RuntimeHintsPredicates.reflection()
					.onType(configType)
					.withMemberCategories(
							MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
							MemberCategory.ACCESS_DECLARED_FIELDS
					))
					.as("Reflection binding hint must be registered for %s", configType.getName())
					.accepts(hints);
		}
	}

	@Test
	void registersJakartaMailActivationWebAuthnAndDisposableDomainHints() {
		RuntimeHints hints = collectAllApplicationRuntimeHints(getClass().getClassLoader());

		List<String> requiredResources = List.of(
				"security/disposable-email-domains.txt",
				"META-INF/services/jakarta.mail.Provider",
				"META-INF/services/jakarta.mail.util.StreamProvider",
				"META-INF/services/jakarta.activation.spi.MailcapRegistryProvider",
				"META-INF/services/jakarta.activation.spi.MimeTypeRegistryProvider",
				"META-INF/jakarta.default.providers",
				"META-INF/javamail.default.providers",
				"META-INF/jakarta.mailcap",
				"META-INF/mailcap"
		);
		for (String resource : requiredResources) {
			assertThat(RuntimeHintsPredicates.resource().forResource(resource))
					.as("Resource hint must be registered for %s", resource)
					.accepts(hints);
		}

		List<String> requiredMailTypes = List.of(
				"org.eclipse.angus.mail.util.MailStreamProvider",
				"org.eclipse.angus.mail.smtp.SMTPProvider",
				"org.eclipse.angus.mail.smtp.SMTPSSLProvider",
				"org.eclipse.angus.mail.smtp.SMTPTransport",
				"org.eclipse.angus.mail.smtp.SMTPSSLTransport",
				"org.eclipse.angus.mail.handlers.text_plain",
				"org.eclipse.angus.mail.handlers.text_html",
				"org.eclipse.angus.mail.handlers.multipart_mixed",
				"org.eclipse.angus.activation.MailcapRegistryProviderImpl",
				"org.eclipse.angus.activation.MimeTypeRegistryProviderImpl",
				"jakarta.mail.internet.MimeMessage"
		);
		for (String className : requiredMailTypes) {
			assertThatCode(() -> Class.forName(className, false, getClass().getClassLoader()))
					.as("Mail/Activation class %s must exist on classpath", className)
					.doesNotThrowAnyException();

			assertThat(RuntimeHintsPredicates.reflection()
					.onType(TypeReference.of(className))
					.withMemberCategories(
							MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
							MemberCategory.INVOKE_DECLARED_METHODS,
							MemberCategory.ACCESS_DECLARED_FIELDS
					))
					.as("Reflection hint must be registered for %s", className)
					.accepts(hints);
		}

		assertThat(RuntimeHintsPredicates.reflection().onType(PublicKeyCredential.class)).accepts(hints);
	}

	@Test
	void registersJavaSerializationViaReflectionHintsWithoutDeprecatedSerializationApi() {
		RuntimeHints hints = collectAllApplicationRuntimeHints(getClass().getClassLoader());

		List<Class<?>> sessionTypes = List.of(
				WardenUserDetails.class,
				PendingMfaAuthentication.class,
				PendingPasskeyChallenge.class,
				BrokerAuthorizationRequest.class,
				PendingOrganizationAuthContext.class,
				PendingCallbackConfirmation.class
		);
		for (Class<?> sessionType : sessionTypes) {
			TypeHint typeHint = hints.reflection().getTypeHint(sessionType);
			assertThat(typeHint)
					.as("Reflection hint must exist for session type %s", sessionType.getName())
					.isNotNull();
			assertThat(typeHint.hasJavaSerialization())
					.as("Java serialization must be enabled on reflection hint for %s", sessionType.getName())
					.isTrue();
		}
	}

	@Test
	void registersMinimalReflectionHintsForTopLevelPrecompiledJteTemplatesOnly() {
		RuntimeHints hints = collectAllApplicationRuntimeHints(getClass().getClassLoader());

		List<TypeHint> jteHints = hints.reflection().typeHints()
				.filter(hint -> hint.getType().getName().startsWith("gg.jte.generated.precompiled."))
				.toList();

		assertThat(jteHints).isNotEmpty();
		assertThat(jteHints).allSatisfy(hint -> {
			assertThat(hint.getType().getName())
					.as("Anonymous inner JTE classes must not be registered for reflection")
					.doesNotContain("$");
			assertThat(hint.getMemberCategories())
					.as("Precompiled JTE template %s only needs INVOKE_DECLARED_METHODS", hint.getType().getName())
					.containsExactly(MemberCategory.INVOKE_DECLARED_METHODS);
		});
	}

	@Test
	void allRegisteredReflectionHintsResolveToExistingClasses() {
		ClassLoader classLoader = getClass().getClassLoader();
		RuntimeHints hints = collectAllApplicationRuntimeHints(classLoader);

		hints.reflection().typeHints().forEach(hint -> {
			String typeName = hint.getType().getName();
			assertThatCode(() -> Class.forName(typeName, false, classLoader))
					.as("Registered reflection hint type %s must exist on classpath", typeName)
					.doesNotThrowAnyException();
		});
	}

	@Test
	void unconditionalOAuth2ReachabilityMetadataContainsOnlyExistingClasses() throws IOException {
		ClassLoader classLoader = getClass().getClassLoader();
		String resourcePath = "META-INF/native-image/com.yigitucun.warden/oauth2-unconditional/reachability-metadata.json";
		try (InputStream stream = classLoader.getResourceAsStream(resourcePath)) {
			assertThat(stream).as("Reachability metadata resource must exist").isNotNull();
			String json = new String(stream.readAllBytes(), UTF_8);
			Matcher matcher = Pattern.compile("\"type\"\\s*:\\s*\"([^\"]+)\"").matcher(json);
			int matchedCount = 0;
			while (matcher.find()) {
				matchedCount++;
				String className = matcher.group(1);
				assertThatCode(() -> Class.forName(className, false, classLoader))
						.as("reachability-metadata.json type %s must exist on classpath", className)
						.doesNotThrowAnyException();
			}
			assertThat(matchedCount).isGreaterThan(0);
		}
	}

}
