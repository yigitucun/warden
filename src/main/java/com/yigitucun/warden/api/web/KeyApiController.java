package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.KeyApiDtos.KeyResponse;
import com.yigitucun.warden.api.web.dto.KeyApiDtos.RotateKeyRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.jwk.application.JwkKeyNotFoundException;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.domain.JwkKey;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/keys", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Signing Keys", description = "Inspect, rotate, and revoke realm JWK signing keys (public metadata only).")
public class KeyApiController {

	private final RealmService realmService;
	private final JwkKeyService jwkKeyService;
	private final AdminApiAuditHelper auditHelper;

	public KeyApiController(
			RealmService realmService,
			JwkKeyService jwkKeyService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.jwkKeyService = jwkKeyService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	@Operation(summary = "List realm signing keys", description = "Returns public metadata and public JWK material for all signing keys in the realm.")
	public List<KeyResponse> list(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		return this.jwkKeyService.findAllByRealm(realm.id()).stream()
				.map(KeyResponse::from)
				.toList();
	}

	@GetMapping("/{keyId}")
	@Operation(summary = "Get signing key by ID", description = "Returns public metadata and public JWK material for a single signing key in the realm.")
	public KeyResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("keyId") UUID keyId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		JwkKey key = this.jwkKeyService.findById(realm.id(), keyId)
				.orElseThrow(() -> new JwkKeyNotFoundException("JWK key not found: " + keyId));
		return KeyResponse.from(key);
	}

	@PostMapping("/rotate")
	@Operation(summary = "Rotate signing key", description = "Deactivates the current active signing key (keeping its public JWK verifiable) and generates a new active signing key using the requested algorithm (RS256, ES256, or EdDSA; defaults to RS256).")
	public ResponseEntity<KeyResponse> rotate(
			@PathVariable("realm") String realmSlug,
			@RequestBody(required = false) RotateKeyRequest requestBody,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		String algorithm = JwkKey.normalizeAlgorithm(requestBody != null ? requestBody.algorithm() : null);
		JwkKey rotated = this.jwkKeyService.rotateKey(
				realm.id(),
				algorithm,
				saved -> this.auditHelper.record(
						realm.id(),
						authentication,
						AuditAction.JWK_ROTATED,
						"JWK",
						saved.kid(),
						request,
						saved.algorithm()
				)
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/keys/" + rotated.id());
		return ResponseEntity.created(location).body(KeyResponse.from(rotated));
	}

	@PostMapping("/{keyId}/revoke")
	@Transactional
	@Operation(
			summary = "Revoke signing key",
			description = "Revokes a signing key and immediately removes it from the realm's public JWKS endpoint. "
					+ "Revoking the active key immediately invalidates tokens signed by it (a new key is lazily generated on next token issuance); "
					+ "use /rotate before revoking for zero-downtime key rollover."
	)
	public KeyResponse revoke(
			@PathVariable("realm") String realmSlug,
			@PathVariable("keyId") UUID keyId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		JwkKey revoked = this.jwkKeyService.revokeKey(realm.id(), keyId);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.JWK_REVOKED,
				"JWK",
				revoked.kid(),
				request,
				revoked.algorithm()
		);
		return KeyResponse.from(revoked);
	}

}
