package com.yigitucun.warden.delegatedadmin.infrastructure;

import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;

public class DelegatedAdminRuntimeHints implements RuntimeHintsRegistrar {

	private static final MemberCategory[] SERIALIZATION_REFLECTION_CATEGORIES = {
			MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
			MemberCategory.INVOKE_DECLARED_METHODS,
			MemberCategory.ACCESS_DECLARED_FIELDS
	};

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		registerJavaSerializable(hints,
				DelegatedAdminAccessLevel.class
		);
	}

	private static void registerJavaSerializable(RuntimeHints hints, Class<?>... types) {
		for (Class<?> type : types) {
			hints.reflection().registerType(type, builder -> builder
					.withJavaSerialization(true)
					.withMembers(SERIALIZATION_REFLECTION_CATEGORIES));
		}
	}

}
