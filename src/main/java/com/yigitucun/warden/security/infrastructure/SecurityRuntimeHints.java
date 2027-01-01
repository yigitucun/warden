package com.yigitucun.warden.security.infrastructure;

import com.yigitucun.warden.security.domain.EmailNotVerifiedException;
import com.yigitucun.warden.security.domain.PendingHomeRealmLogin;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;

public class SecurityRuntimeHints implements RuntimeHintsRegistrar {

	private static final MemberCategory[] SERIALIZATION_REFLECTION_CATEGORIES = {
			MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
			MemberCategory.INVOKE_DECLARED_METHODS,
			MemberCategory.ACCESS_DECLARED_FIELDS
	};

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		registerJavaSerializable(hints,
				WardenUserDetails.class,
				PendingHomeRealmLogin.class,
				PendingHomeRealmLogin.Step.class,
				PendingMfaAuthentication.class,
				PendingMfaAuthentication.PrimaryAuthMethod.class,
				EmailNotVerifiedException.class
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
