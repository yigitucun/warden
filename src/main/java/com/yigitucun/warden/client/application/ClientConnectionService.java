package com.yigitucun.warden.client.application;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.application.ClientConnectionValidationException.ErrorCode;
import com.yigitucun.warden.client.application.ClientConnectionsView.ClientIdentityProviderConnectionView;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientConnection;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientConnectionRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ClientConnectionService {

	private final OAuth2ClientConnectionRepository connectionRepository;
	private final OAuth2ClientService clientService;
	private final ClientIdentityProviderPort identityProviderPort;
	private final RealmService realmService;
	private final Clock clock;

	@Autowired
	public ClientConnectionService(
			OAuth2ClientConnectionRepository connectionRepository,
			OAuth2ClientService clientService,
			ClientIdentityProviderPort identityProviderPort,
			RealmService realmService
	) {
		this(connectionRepository, clientService, identityProviderPort, realmService, Clock.systemUTC());
	}

	ClientConnectionService(
			OAuth2ClientConnectionRepository connectionRepository,
			OAuth2ClientService clientService,
			ClientIdentityProviderPort identityProviderPort,
			RealmService realmService,
			Clock clock
	) {
		this.connectionRepository = connectionRepository;
		this.clientService = clientService;
		this.identityProviderPort = identityProviderPort;
		this.realmService = realmService;
		this.clock = clock;
	}

	@Transactional(readOnly = true)
	public EffectiveClientConnections resolveEffectivePolicy(Realm realm, String pendingOAuth2ClientId) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		List<ClientIdentityProviderSummary> realmEnabledIdps = this.identityProviderPort.findEnabledByRealm(realm.id());
		if (pendingOAuth2ClientId == null || pendingOAuth2ClientId.isBlank()) {
			return new EffectiveClientConnections(
					null,
					null,
					true,
					realm.passkeysEnabled(),
					realmEnabledIdps
			);
		}

		Optional<OAuth2Client> clientOpt = this.clientService.findByClientId(realm.id(), pendingOAuth2ClientId.trim());
		if (clientOpt.isEmpty() || !clientOpt.get().enabled()) {
			return new EffectiveClientConnections(
					null,
					null,
					true,
					realm.passkeysEnabled(),
					realmEnabledIdps
			);
		}

		OAuth2Client client = clientOpt.get();
		List<OAuth2ClientConnection> overrides =
				this.connectionRepository.findAllByRealmIdAndRegisteredClientId(realm.id(), client.id());

		boolean passwordClientEnabled = true;
		boolean passkeyClientEnabled = true;
		Map<UUID, Boolean> idpOverrides = new HashMap<>();
		for (OAuth2ClientConnection row : overrides) {
			switch (row.connectionType()) {
				case PASSWORD -> passwordClientEnabled = row.enabled();
				case PASSKEY -> passkeyClientEnabled = row.enabled();
				case IDP -> {
					if (row.idpId() != null) {
						idpOverrides.put(row.idpId(), row.enabled());
					}
				}
			}
		}

		List<ClientIdentityProviderSummary> allowedIdps = realmEnabledIdps.stream()
				.filter(idp -> idpOverrides.getOrDefault(idp.id(), true))
				.toList();

		return new EffectiveClientConnections(
				client.id(),
				client.clientId(),
				passwordClientEnabled,
				realm.passkeysEnabled() && passkeyClientEnabled,
				allowedIdps
		);
	}

	@Transactional(readOnly = true)
	public ClientConnectionsView getClientConnectionsView(UUID realmId, UUID registeredClientId) {
		requireIds(realmId, registeredClientId);
		Realm realm = this.realmService.getById(realmId);
		OAuth2Client client = this.clientService.getById(realmId, registeredClientId);
		List<ClientIdentityProviderSummary> allIdps = sortedIdps(this.identityProviderPort.findAllByRealm(realmId));
		List<OAuth2ClientConnection> existing =
				this.connectionRepository.findAllByRealmIdAndRegisteredClientId(realmId, registeredClientId);
		return buildView(realm, client, allIdps, existing);
	}

	@Transactional
	public ClientConnectionsView updateConnections(
			UUID realmId,
			UUID registeredClientId,
			boolean passwordEnabled,
			boolean passkeyEnabled,
			Map<UUID, Boolean> idpOverrides,
			boolean resetUnspecifiedIdpsToTrue
	) {
		requireIds(realmId, registeredClientId);
		Realm realm = this.realmService.getById(realmId);
		OAuth2Client client = this.clientService.getById(realmId, registeredClientId);

		List<ClientIdentityProviderSummary> allIdps = sortedIdps(this.identityProviderPort.findAllByRealm(realmId));
		Map<UUID, ClientIdentityProviderSummary> realmIdpsById = new LinkedHashMap<>();
		for (ClientIdentityProviderSummary idp : allIdps) {
			realmIdpsById.put(idp.id(), idp);
		}

		Map<UUID, Boolean> safeOverrides = idpOverrides != null ? idpOverrides : Map.of();
		for (Map.Entry<UUID, Boolean> entry : safeOverrides.entrySet()) {
			UUID idpId = entry.getKey();
			if (idpId == null || !realmIdpsById.containsKey(idpId)) {
				throw new ClientConnectionValidationException(
						ErrorCode.UNKNOWN_IDENTITY_PROVIDER,
						"Identity provider does not belong to this realm: " + idpId
				);
			}
			if (entry.getValue() == null) {
				throw new ClientConnectionValidationException(
						ErrorCode.INVALID_INPUT,
						"Enabled flag must not be null for identity provider: " + idpId
				);
			}
		}

		List<OAuth2ClientConnection> existingRows =
				this.connectionRepository.findAllByRealmIdAndRegisteredClientId(realmId, registeredClientId);
		OAuth2ClientConnection existingPassword = null;
		OAuth2ClientConnection existingPasskey = null;
		Map<UUID, OAuth2ClientConnection> existingByIdp = new HashMap<>();
		for (OAuth2ClientConnection row : existingRows) {
			switch (row.connectionType()) {
				case PASSWORD -> existingPassword = row;
				case PASSKEY -> existingPasskey = row;
				case IDP -> {
					if (row.idpId() != null) {
						existingByIdp.put(row.idpId(), row);
					}
				}
			}
		}

		Map<UUID, Boolean> targetIdpEnabled = new LinkedHashMap<>();
		for (ClientIdentityProviderSummary idp : allIdps) {
			UUID idpId = idp.id();
			if (safeOverrides.containsKey(idpId)) {
				targetIdpEnabled.put(idpId, safeOverrides.get(idpId));
			}
			else if (resetUnspecifiedIdpsToTrue) {
				targetIdpEnabled.put(idpId, true);
			}
			else {
				OAuth2ClientConnection existingRow = existingByIdp.get(idpId);
				targetIdpEnabled.put(idpId, existingRow == null || existingRow.enabled());
			}
		}

		int effectiveEnabledCount = (passwordEnabled ? 1 : 0)
				+ (realm.passkeysEnabled() && passkeyEnabled ? 1 : 0);
		for (ClientIdentityProviderSummary idp : allIdps) {
			if (idp.enabled() && Boolean.TRUE.equals(targetIdpEnabled.get(idp.id()))) {
				effectiveEnabledCount++;
			}
		}
		if (effectiveEnabledCount == 0) {
			throw new ClientConnectionValidationException(
					ErrorCode.ZERO_EFFECTIVE_CONNECTIONS,
					"At least one realm-enabled connection must remain enabled for this client."
			);
		}

		Instant now = Instant.now(this.clock);
		upsertNonIdp(existingPassword, realmId, registeredClientId, ClientConnectionType.PASSWORD, passwordEnabled, now);
		upsertNonIdp(existingPasskey, realmId, registeredClientId, ClientConnectionType.PASSKEY, passkeyEnabled, now);

		for (ClientIdentityProviderSummary idp : allIdps) {
			boolean desired = Boolean.TRUE.equals(targetIdpEnabled.get(idp.id()));
			OAuth2ClientConnection existingRow = existingByIdp.get(idp.id());
			if (existingRow != null) {
				if (existingRow.enabled() != desired) {
					this.connectionRepository.save(existingRow.withEnabled(desired, now));
				}
			}
			else if (safeOverrides.containsKey(idp.id()) || !desired) {
				this.connectionRepository.save(
						OAuth2ClientConnection.forIdp(realmId, registeredClientId, idp.id(), desired, now));
			}
		}

		List<OAuth2ClientConnection> updatedRows =
				this.connectionRepository.findAllByRealmIdAndRegisteredClientId(realmId, registeredClientId);
		return buildView(realm, client, allIdps, updatedRows);
	}

	@Transactional(readOnly = true)
	public List<OAuth2ClientConnection> findAllByRealm(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		return this.connectionRepository.findAllByRealmId(realmId);
	}

	private void upsertNonIdp(
			OAuth2ClientConnection existing,
			UUID realmId,
			UUID registeredClientId,
			ClientConnectionType type,
			boolean desiredEnabled,
			Instant now
	) {
		if (existing != null) {
			if (existing.enabled() != desiredEnabled) {
				this.connectionRepository.save(existing.withEnabled(desiredEnabled, now));
			}
			return;
		}
		OAuth2ClientConnection created = switch (type) {
			case PASSWORD -> OAuth2ClientConnection.forPassword(realmId, registeredClientId, desiredEnabled, now);
			case PASSKEY -> OAuth2ClientConnection.forPasskey(realmId, registeredClientId, desiredEnabled, now);
			case IDP -> throw new IllegalArgumentException("IDP connection requires idpId");
		};
		this.connectionRepository.save(created);
	}

	private static ClientConnectionsView buildView(
			Realm realm,
			OAuth2Client client,
			List<ClientIdentityProviderSummary> allIdps,
			List<OAuth2ClientConnection> existingRows
	) {
		boolean passwordClientEnabled = true;
		boolean passkeyClientEnabled = true;
		Map<UUID, Boolean> idpEnabledMap = new HashMap<>();
		for (OAuth2ClientConnection row : existingRows) {
			switch (row.connectionType()) {
				case PASSWORD -> passwordClientEnabled = row.enabled();
				case PASSKEY -> passkeyClientEnabled = row.enabled();
				case IDP -> {
					if (row.idpId() != null) {
						idpEnabledMap.put(row.idpId(), row.enabled());
					}
				}
			}
		}

		List<ClientIdentityProviderConnectionView> idpViews = new ArrayList<>(allIdps.size());
		for (ClientIdentityProviderSummary idp : allIdps) {
			boolean clientEnabled = idpEnabledMap.getOrDefault(idp.id(), true);
			idpViews.add(new ClientIdentityProviderConnectionView(
					idp,
					idp.enabled(),
					clientEnabled,
					idp.enabled() && clientEnabled
			));
		}

		return new ClientConnectionsView(
				client,
				true,
				passwordClientEnabled,
				passwordClientEnabled,
				realm.passkeysEnabled(),
				passkeyClientEnabled,
				realm.passkeysEnabled() && passkeyClientEnabled,
				idpViews
		);
	}

	private static List<ClientIdentityProviderSummary> sortedIdps(List<ClientIdentityProviderSummary> providers) {
		return providers.stream()
				.sorted(Comparator.comparing(ClientIdentityProviderSummary::alias, String.CASE_INSENSITIVE_ORDER)
						.thenComparing(ClientIdentityProviderSummary::displayName, String.CASE_INSENSITIVE_ORDER))
				.toList();
	}

	private static void requireIds(UUID realmId, UUID registeredClientId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (registeredClientId == null) {
			throw new IllegalArgumentException("Client ID must not be null");
		}
	}

}
