package com.yigitucun.warden.scim.infrastructure;

import com.yigitucun.warden.scim.web.ScimDtos;
import org.springframework.aot.hint.BindingReflectionHintsRegistrar;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;

public class ScimRuntimeHints implements RuntimeHintsRegistrar {

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		new BindingReflectionHintsRegistrar().registerReflectionHints(
				hints.reflection(),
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
				ScimDtos.SchemaResponse.class
		);
	}

}
