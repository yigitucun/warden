package com.yigitucun.warden;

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

/**
 * Cross-cutting GraalVM Native Image runtime hints for JDK/Spring/Caffeine/JTE framework
 * types and global web assets. Module-owned DTO, domain, and third-party protocol hints
 * live inside each owning module via {@code @ImportRuntimeHints} or
 * {@code @RegisterReflectionForBinding}.
 */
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

		hints.resources().registerPattern("messages*.properties");
		hints.resources().registerPattern("static/fonts/*.woff2");
		hints.resources().registerPattern("gg/jte/generated/precompiled/**/*.bin");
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

	private static void registerSerializationType(RuntimeHints hints, TypeReference typeRef) {
		hints.reflection().registerType(typeRef, builder -> builder
				.withJavaSerialization(true)
				.withMembers(SERIALIZATION_REFLECTION_CATEGORIES));
	}

	private static void registerReflectionTypeNames(RuntimeHints hints, String... typeNames) {
		for (String typeName : typeNames) {
			hints.reflection().registerType(TypeReference.of(typeName), builder -> builder
					.withMembers(SERIALIZATION_REFLECTION_CATEGORIES));
		}
	}

}
