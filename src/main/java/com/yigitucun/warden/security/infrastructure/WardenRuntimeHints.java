package com.yigitucun.warden.security.infrastructure;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.Locale;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;

import com.yigitucun.warden.idp.domain.BrokerAuthorizationRequest;
import com.yigitucun.warden.oauth2.infrastructure.WardenUserDetailsDeserializer;
import com.yigitucun.warden.oauth2.infrastructure.WardenUserDetailsMixin;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;
import org.springframework.aot.hint.TypeReference;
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

public class WardenRuntimeHints implements RuntimeHintsRegistrar {

	private static final MemberCategory[] SERIALIZATION_REFLECTION_CATEGORIES = {
			MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
			MemberCategory.INVOKE_DECLARED_METHODS,
			MemberCategory.ACCESS_DECLARED_FIELDS
	};

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		registerSessionSerializable(hints,
				WardenUserDetails.class,
				PendingMfaAuthentication.class,
				BrokerAuthorizationRequest.class,
				SecurityContextImpl.class,
				AbstractAuthenticationToken.class,
				UsernamePasswordAuthenticationToken.class,
				SimpleGrantedAuthority.class,
				WebAuthenticationDetails.class,
				DefaultSavedRequest.class,
				SavedCookie.class,
				DefaultCsrfToken.class,
				BadCredentialsException.class,
				DisabledException.class,
				LockedException.class,
				AccountExpiredException.class,
				CredentialsExpiredException.class,
				InternalAuthenticationServiceException.class,
				UsernameNotFoundException.class,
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
				String.CASE_INSENSITIVE_ORDER.getClass(),
				Collections.emptyList().getClass(),
				Collections.emptySet().getClass(),
				Collections.emptyMap().getClass(),
				Collections.singletonList("").getClass(),
				Collections.unmodifiableList(new ArrayList<>()).getClass(),
				Collections.unmodifiableList(new LinkedList<>()).getClass(),
				Collections.unmodifiableMap(new HashMap<>()).getClass(),
				Collections.unmodifiableSet(new HashSet<>()).getClass()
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
				"org.springframework.security.core.authority.FactorGrantedAuthority"
		);

		registerReflection(hints,
				WardenUserDetailsMixin.class,
				WardenUserDetailsDeserializer.class
		);

		hints.resources().registerPattern("messages*.properties");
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

}
