package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.ResourceServerApiDtos.ClientApiAccessResponse;
import com.yigitucun.warden.api.web.dto.ResourceServerApiDtos.CreateResourceServerRequest;
import com.yigitucun.warden.api.web.dto.ResourceServerApiDtos.CreateResourceServerScopeRequest;
import com.yigitucun.warden.api.web.dto.ResourceServerApiDtos.PatchResourceServerRequest;
import com.yigitucun.warden.api.web.dto.ResourceServerApiDtos.ResourceServerResponse;
import com.yigitucun.warden.api.web.dto.ResourceServerApiDtos.ResourceServerScopeResponse;
import com.yigitucun.warden.api.web.dto.ResourceServerApiDtos.UpdateClientApiAccessRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.resourceserver.application.ClientApiAccessView;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import com.yigitucun.warden.resourceserver.domain.ResourceServerScope;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}", produces = MediaType.APPLICATION_JSON_VALUE)
public class ResourceServerApiController {

	private final RealmService realmService;
	private final ResourceServerService resourceServerService;
	private final OAuth2ClientService clientService;
	private final AdminApiAuditHelper auditHelper;

	public ResourceServerApiController(
			RealmService realmService,
			ResourceServerService resourceServerService,
			OAuth2ClientService clientService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.resourceServerService = resourceServerService;
		this.clientService = clientService;
		this.auditHelper = auditHelper;
	}

	@GetMapping("/resource-servers")
	public List<ResourceServerResponse> list(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		List<ResourceServer> servers = this.resourceServerService.findAllByRealm(realm.id());
		Map<UUID, List<ResourceServerScope>> scopesByServer = new HashMap<>();
		for (ResourceServerScope scope : this.resourceServerService.findAllScopesByRealm(realm.id())) {
			scopesByServer.computeIfAbsent(scope.resourceServerId(), ignored -> new ArrayList<>()).add(scope);
		}
		return servers.stream()
				.map(server -> ResourceServerResponse.from(server, scopesByServer.getOrDefault(server.id(), List.of())))
				.toList();
	}

	@PostMapping(path = "/resource-servers", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ResponseEntity<ResourceServerResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateResourceServerRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		boolean enabled = body.enabled() == null || body.enabled();
		ResourceServer created = this.resourceServerService.create(
				realm.id(),
				body.identifier(),
				body.name(),
				body.description(),
				body.accessTokenTtlSeconds(),
				enabled
		);
		List<ResourceServerScope> createdScopes = new ArrayList<>();
		if (body.scopes() != null) {
			for (CreateResourceServerScopeRequest scopeReq : body.scopes()) {
				if (scopeReq == null) {
					throw new IllegalArgumentException("Scope entry must not be null");
				}
				createdScopes.add(this.resourceServerService.addScope(
						realm.id(), created.id(), scopeReq.name(), scopeReq.description()));
			}
		}
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.RESOURCE_SERVER_CREATED,
				"RESOURCE_SERVER",
				created.id().toString(),
				request,
				created.identifier()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/resource-servers/" + created.id());
		return ResponseEntity.created(location).body(ResourceServerResponse.from(created, createdScopes));
	}

	@GetMapping("/resource-servers/{id}")
	public ResourceServerResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") UUID id
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		ResourceServer server = this.resourceServerService.getById(realm.id(), id);
		List<ResourceServerScope> scopes = this.resourceServerService.findScopes(realm.id(), server.id());
		return ResourceServerResponse.from(server, scopes);
	}

	@PatchMapping(path = "/resource-servers/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ResourceServerResponse patch(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") UUID id,
			@RequestBody PatchResourceServerRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		ResourceServer existing = this.resourceServerService.getById(realm.id(), id);
		this.resourceServerService.assertIdentifierUnchanged(existing, body.identifier());

		String name = body.name() != null ? body.name() : existing.name();
		String description = body.description() != null ? body.description() : existing.description();
		Integer ttl = Boolean.TRUE.equals(body.clearAccessTokenTtl())
				? null
				: (body.accessTokenTtlSeconds() != null ? body.accessTokenTtlSeconds() : existing.accessTokenTtlSeconds());
		boolean enabled = body.enabled() != null ? body.enabled() : existing.enabled();

		ResourceServer updated = this.resourceServerService.update(
				realm.id(), existing.id(), name, description, ttl, enabled);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.RESOURCE_SERVER_UPDATED,
				"RESOURCE_SERVER",
				updated.id().toString(),
				request,
				updated.identifier()
		);
		List<ResourceServerScope> scopes = this.resourceServerService.findScopes(realm.id(), updated.id());
		return ResourceServerResponse.from(updated, scopes);
	}

	@DeleteMapping("/resource-servers/{id}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") UUID id,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		ResourceServer existing = this.resourceServerService.getById(realm.id(), id);
		this.resourceServerService.delete(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.RESOURCE_SERVER_DELETED,
				"RESOURCE_SERVER",
				existing.id().toString(),
				request,
				existing.identifier()
		);
		return ResponseEntity.noContent().build();
	}

	@PostMapping(path = "/resource-servers/{id}/scopes", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ResponseEntity<ResourceServerScopeResponse> addScope(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") UUID id,
			@RequestBody CreateResourceServerScopeRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		ResourceServer server = this.resourceServerService.getById(realm.id(), id);
		ResourceServerScope scope = this.resourceServerService.addScope(
				realm.id(), server.id(), body.name(), body.description());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.RESOURCE_SERVER_SCOPE_ADDED,
				"RESOURCE_SERVER",
				server.id().toString(),
				request,
				server.identifier() + ":" + scope.name()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name()
				+ "/resource-servers/" + server.id() + "/scopes/" + scope.name());
		return ResponseEntity.created(location).body(ResourceServerScopeResponse.from(scope));
	}

	@DeleteMapping("/resource-servers/{id}/scopes/{scopeName}")
	@Transactional
	public ResponseEntity<Void> deleteScope(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") UUID id,
			@PathVariable("scopeName") String scopeName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		ResourceServer server = this.resourceServerService.getById(realm.id(), id);
		ResourceServerScope deleted = this.resourceServerService.deleteScopeByName(
				realm.id(), server.id(), scopeName);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.RESOURCE_SERVER_SCOPE_REMOVED,
				"RESOURCE_SERVER",
				server.id().toString(),
				request,
				server.identifier() + ":" + deleted.name()
		);
		return ResponseEntity.noContent().build();
	}

	@GetMapping("/clients/{clientId}/api-access")
	public List<ClientApiAccessResponse> listClientApiAccess(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client client = getClientOrNotFound(realm, clientId);
		return this.resourceServerService.findClientApiAccessViews(realm.id(), client.id()).stream()
				.map(ClientApiAccessResponse::from)
				.toList();
	}

	@PutMapping(path = "/clients/{clientId}/api-access/{resourceServerId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ClientApiAccessResponse updateClientApiAccess(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientId,
			@PathVariable("resourceServerId") UUID resourceServerId,
			@RequestBody UpdateClientApiAccessRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client client = getClientOrNotFound(realm, clientId);
		ResourceServer server = this.resourceServerService.getById(realm.id(), resourceServerId);

		this.resourceServerService.updateClientApiAccess(
				realm.id(),
				client.id(),
				server.id(),
				Boolean.TRUE.equals(body.userDelegatedEnabled()),
				body.userDelegatedScopes(),
				Boolean.TRUE.equals(body.clientM2mEnabled()),
				body.clientM2mScopes()
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.CLIENT_API_ACCESS_UPDATED,
				"CLIENT",
				client.id().toString(),
				request,
				client.clientId() + " -> " + server.identifier()
		);
		ClientApiAccessView view = this.resourceServerService.findClientApiAccessViews(realm.id(), client.id()).stream()
				.filter(v -> v.resourceServer().id().equals(server.id()))
				.findFirst()
				.orElseThrow();
		return ClientApiAccessResponse.from(view);
	}

	private OAuth2Client getClientOrNotFound(Realm realm, String clientId) {
		return this.clientService.findByClientId(realm.id(), clientId)
				.orElseThrow(() -> new OAuth2ClientNotFoundException("OAuth2 client not found: " + clientId));
	}

}
