package com.yigitucun.warden.organization.infrastructure;

import com.yigitucun.warden.organization.domain.OrganizationDomainStatus;
import com.yigitucun.warden.organization.domain.PendingOrganizationAuthContext;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;

public class OrganizationRuntimeHints implements RuntimeHintsRegistrar {

	private static final MemberCategory[] SERIALIZATION_REFLECTION_CATEGORIES = {
			MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
			MemberCategory.INVOKE_DECLARED_METHODS,
			MemberCategory.ACCESS_DECLARED_FIELDS
	};

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		registerJavaSerializable(hints,
				ThirdPartyAccessPolicy.class,
				OrganizationDomainStatus.class,
				PendingOrganizationAuthContext.class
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
