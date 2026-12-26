package com.yigitucun.warden.security.infrastructure;

import java.time.Duration;
import java.util.List;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.realm.application.RealmConfigDocument;
import org.junit.jupiter.api.Test;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.TypeReference;
import org.springframework.aot.hint.predicate.RuntimeHintsPredicates;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

class WardenRuntimeHintsTest {

	private static final List<String> REQUIRED_CAFFEINE_TYPES = List.of(
			"com.github.benmanes.caffeine.cache.SSMS",
			"com.github.benmanes.caffeine.cache.SSMSA",
			"com.github.benmanes.caffeine.cache.SSMSW",
			"com.github.benmanes.caffeine.cache.PSMS",
			"com.github.benmanes.caffeine.cache.PSAMS",
			"com.github.benmanes.caffeine.cache.PSWMS"
	);

	@Test
	void registersRequiredCaffeineCacheAndNodeFactoryReflectionHints() {
		RuntimeHints hints = new RuntimeHints();
		new WardenRuntimeHints().registerHints(hints, getClass().getClassLoader());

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
		RuntimeHints hints = new RuntimeHints();
		new WardenRuntimeHints().registerHints(hints, getClass().getClassLoader());

		Cache<Object, Object> expireAfterAccessCache = Caffeine.newBuilder()
				.maximumSize(16)
				.expireAfterAccess(Duration.ofMinutes(1))
				.build();
		Cache<Object, Object> expireAfterWriteCache = Caffeine.newBuilder()
				.maximumSize(16)
				.expireAfterWrite(Duration.ofMinutes(1))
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
				.onType(TypeReference.of(boundedCache.asMap().getClass().getName())))
				.accepts(hints);
	}

	@Test
	void registersRealmConfigDocumentHierarchyReflectionHints() {
		RuntimeHints hints = new RuntimeHints();
		new WardenRuntimeHints().registerHints(hints, getClass().getClassLoader());

		List<Class<?>> configTypes = List.of(
				RealmConfigDocument.class,
				RealmConfigDocument.RealmConfig.class,
				RealmConfigDocument.SecurityPolicyConfig.class,
				RealmConfigDocument.SelfServiceConfig.class,
				RealmConfigDocument.BrandingConfig.class,
				RealmConfigDocument.ForwardAuthConfig.class,
				RealmConfigDocument.RoleConfig.class,
				RealmConfigDocument.GroupConfig.class,
				RealmConfigDocument.ClientConfig.class,
				RealmConfigDocument.IdentityProviderConfig.class,
				RealmConfigDocument.SmtpConfig.class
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
	void registersJakartaMailAndActivationNativeHints() {
		RuntimeHints hints = new RuntimeHints();
		new WardenRuntimeHints().registerHints(hints, getClass().getClassLoader());

		List<String> requiredResources = List.of(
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
	}

}
