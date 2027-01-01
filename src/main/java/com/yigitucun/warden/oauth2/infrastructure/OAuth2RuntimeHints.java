package com.yigitucun.warden.oauth2.infrastructure;

import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDeliveryStatus;
import com.yigitucun.warden.oauth2.web.ApprovedCallbackConfirmation;
import com.yigitucun.warden.oauth2.web.PendingCallbackConfirmation;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;

public class OAuth2RuntimeHints implements RuntimeHintsRegistrar {

	private static final MemberCategory[] REFLECTION_CATEGORIES = {
			MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
			MemberCategory.INVOKE_DECLARED_METHODS,
			MemberCategory.ACCESS_DECLARED_FIELDS
	};

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		for (Class<?> type : new Class<?>[] {
				PendingCallbackConfirmation.class,
				ApprovedCallbackConfirmation.class,
				BackChannelLogoutDeliveryStatus.class
		}) {
			hints.reflection().registerType(type, builder -> builder
					.withJavaSerialization(true)
					.withMembers(REFLECTION_CATEGORIES));
		}

		for (Class<?> type : new Class<?>[] {
				WardenUserDetailsMixin.class,
				WardenUserDetailsDeserializer.class
		}) {
			hints.reflection().registerType(type, builder -> builder
					.withMembers(REFLECTION_CATEGORIES));
		}
	}

}
