package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.resourceserver.application.ClientApiAccessView;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import com.yigitucun.warden.resourceserver.domain.ResourceServerScope;

public final class ResourceServerApiDtos {

	private ResourceServerApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ResourceServerScopeResponse(
			UUID id,
			String name,
			String description,
			Instant createdAt
	) {

		public static ResourceServerScopeResponse from(ResourceServerScope scope) {
			return new ResourceServerScopeResponse(
					scope.id(),
					scope.name(),
					scope.description(),
					scope.createdAt()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ResourceServerResponse(
			UUID id,
			String identifier,
			String name,
			String description,
			Integer accessTokenTtlSeconds,
			boolean enabled,
			List<ResourceServerScopeResponse> scopes,
			Instant createdAt,
			Instant updatedAt
	) {

		public ResourceServerResponse {
			scopes = scopes == null ? List.of() : List.copyOf(scopes);
		}

		public static ResourceServerResponse from(ResourceServer server, List<ResourceServerScope> scopes) {
			return new ResourceServerResponse(
					server.id(),
					server.identifier(),
					server.name(),
					server.description(),
					server.accessTokenTtlSeconds(),
					server.enabled(),
					scopes == null ? List.of() : scopes.stream().map(ResourceServerScopeResponse::from).toList(),
					server.createdAt(),
					server.updatedAt()
			);
		}

	}

	public record CreateResourceServerScopeRequest(
			String name,
			String description
	) {
	}

	public record CreateResourceServerRequest(
			String identifier,
			String name,
			String description,
			Integer accessTokenTtlSeconds,
			Boolean enabled,
			List<CreateResourceServerScopeRequest> scopes
	) {
	}

	public record PatchResourceServerRequest(
			String identifier,
			String name,
			String description,
			Integer accessTokenTtlSeconds,
			Boolean clearAccessTokenTtl,
			Boolean enabled
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientApiAccessChannelResponse(
			boolean supported,
			boolean enabled,
			List<String> allowedScopes
	) {

		public ClientApiAccessChannelResponse {
			allowedScopes = allowedScopes == null ? List.of() : List.copyOf(allowedScopes);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ClientApiAccessResponse(
			UUID resourceServerId,
			String resourceServerIdentifier,
			String resourceServerName,
			boolean resourceServerEnabled,
			List<String> definedScopes,
			ClientApiAccessChannelResponse userDelegated,
			ClientApiAccessChannelResponse clientM2m
	) {

		public ClientApiAccessResponse {
			definedScopes = definedScopes == null ? List.of() : List.copyOf(definedScopes);
		}

		public static ClientApiAccessResponse from(ClientApiAccessView view) {
			return new ClientApiAccessResponse(
					view.resourceServer().id(),
					view.resourceServer().identifier(),
					view.resourceServer().name(),
					view.resourceServer().enabled(),
					view.definedScopes().stream().map(ResourceServerScope::name).toList(),
					new ClientApiAccessChannelResponse(
							view.userDelegatedSupported(),
							view.userDelegatedEnabled(),
							view.userDelegatedScopes()
					),
					new ClientApiAccessChannelResponse(
							view.clientM2mSupported(),
							view.clientM2mEnabled(),
							view.clientM2mScopes()
					)
			);
		}

	}

	public record UpdateClientApiAccessRequest(
			Boolean userDelegatedEnabled,
			List<String> userDelegatedScopes,
			Boolean clientM2mEnabled,
			List<String> clientM2mScopes
	) {
	}

}
