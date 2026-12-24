package com.yigitucun.warden.security.infrastructure;

import java.time.Duration;
import java.util.List;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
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

		assertThat(RuntimeHintsPredicates.reflection()
				.onType(TypeReference.of(expireAfterAccessCache.asMap().getClass().getName())))
				.accepts(hints);
		assertThat(RuntimeHintsPredicates.reflection()
				.onType(TypeReference.of(expireAfterWriteCache.asMap().getClass().getName())))
				.accepts(hints);
	}

}
