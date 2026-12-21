package com.yigitucun.warden.api.openapi;

import com.yigitucun.warden.api.security.AdminApiScopes;
import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.OAuthFlow;
import io.swagger.v3.oas.models.security.OAuthFlows;
import io.swagger.v3.oas.models.security.Scopes;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
public class AdminApiOpenApiConfiguration {

	public static final String BEARER_SCHEME_NAME = "bearerAuth";
	public static final String OAUTH2_SCHEME_NAME = "oauth2";

	@Bean
	OpenAPI wardenAdminOpenApi() {
		Scopes scopes = new Scopes()
				.addString(AdminApiScopes.READ, "Read access to Admin REST API resources (GET/HEAD)")
				.addString(AdminApiScopes.WRITE, "Write access to Admin REST API resources (POST/PUT/PATCH/DELETE; does not imply read)");

		SecurityScheme bearerScheme = new SecurityScheme()
				.type(SecurityScheme.Type.HTTP)
				.scheme("bearer")
				.bearerFormat("JWT")
				.description("OAuth2 client_credentials Bearer JWT with warden:admin:read and/or warden:admin:write scopes.");

		SecurityScheme oauth2Scheme = new SecurityScheme()
				.type(SecurityScheme.Type.OAUTH2)
				.description("OAuth2 Client Credentials flow against /realms/{realm}/oauth2/token.")
				.flows(new OAuthFlows().clientCredentials(
						new OAuthFlow()
								.tokenUrl("/realms/master/oauth2/token")
								.scopes(scopes)
				));

		return new OpenAPI()
				.info(new Info()
						.title("Warden Admin REST API")
						.version("v1")
						.description("Stateless, multi-realm administration REST API for Warden IAM."))
				.components(new Components()
						.addSecuritySchemes(BEARER_SCHEME_NAME, bearerScheme)
						.addSecuritySchemes(OAUTH2_SCHEME_NAME, oauth2Scheme))
				.addSecurityItem(new SecurityRequirement().addList(BEARER_SCHEME_NAME))
				.addSecurityItem(new SecurityRequirement().addList(OAUTH2_SCHEME_NAME));
	}

}
