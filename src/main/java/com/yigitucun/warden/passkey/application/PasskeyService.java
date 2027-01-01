package com.yigitucun.warden.passkey.application;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.credential.CredentialRecord;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.AuthenticationData;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.AuthenticatorTransport;
import com.webauthn4j.data.PublicKeyCredentialParameters;
import com.webauthn4j.data.PublicKeyCredentialType;
import com.webauthn4j.data.RegistrationData;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.attestation.authenticator.COSEKey;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.util.exception.WebAuthnException;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.PasskeyEnrollmentQueryPort;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;
import com.yigitucun.warden.passkey.domain.UserPasskey;
import com.yigitucun.warden.passkey.domain.UserPasskeyHandle;
import com.yigitucun.warden.passkey.infrastructure.UserPasskeyHandleRepository;
import com.yigitucun.warden.passkey.infrastructure.UserPasskeyRepository;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import com.yigitucun.warden.passkey.infrastructure.PasskeyRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(PasskeyRuntimeHints.class)
@Service
public class PasskeyService implements PasskeyEnrollmentQueryPort {

	public static final int MAX_PASSKEYS_PER_USER = 20;
	public static final int MAX_LABEL_LENGTH = 128;
	public static final long TIMEOUT_MS = PendingPasskeyChallenge.CHALLENGE_TTL_SECONDS * 1000L;

	private static final String ATTESTATION_NONE = "none";
	private static final String UV_PREFERRED = "preferred";
	private static final String UV_REQUIRED = "required";
	private static final String RESIDENT_KEY_PREFERRED = "preferred";

	private static final List<PublicKeyCredentialParameters> SUPPORTED_PUB_KEY_CRED_PARAMS = List.of(
			new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.ES256),
			new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.EdDSA),
			new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.RS256)
	);

	private final UserPasskeyRepository passkeyRepository;
	private final UserPasskeyHandleRepository handleRepository;
	private final PasskeySettings settings;
	private final UserService userService;
	private final TotpMfaService totpMfaService;
	private final @Nullable PasskeyMfaPolicyPort mfaPolicyPort;
	private final ObjectConverter objectConverter;
	private final WebAuthnManager webAuthnManager;
	private final SecureRandom secureRandom;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	@Autowired
	public PasskeyService(
			UserPasskeyRepository passkeyRepository,
			UserPasskeyHandleRepository handleRepository,
			PasskeySettings settings,
			UserService userService,
			TotpMfaService totpMfaService,
			PasskeyMfaPolicyPort mfaPolicyPort,
			PlatformTransactionManager transactionManager
	) {
		this(
				passkeyRepository,
				handleRepository,
				settings,
				userService,
				totpMfaService,
				mfaPolicyPort,
				new ObjectConverter(),
				new SecureRandom(),
				Clock.systemUTC(),
				transactionManager
		);
	}

	public PasskeyService(
			UserPasskeyRepository passkeyRepository,
			UserPasskeyHandleRepository handleRepository,
			PasskeySettings settings,
			UserService userService,
			TotpMfaService totpMfaService,
			PlatformTransactionManager transactionManager
	) {
		this(
				passkeyRepository,
				handleRepository,
				settings,
				userService,
				totpMfaService,
				null,
				new ObjectConverter(),
				new SecureRandom(),
				Clock.systemUTC(),
				transactionManager
		);
	}

	public PasskeyService(
			UserPasskeyRepository passkeyRepository,
			UserPasskeyHandleRepository handleRepository,
			PasskeySettings settings,
			UserService userService,
			TotpMfaService totpMfaService
	) {
		this(
				passkeyRepository,
				handleRepository,
				settings,
				userService,
				totpMfaService,
				null,
				new ObjectConverter(),
				new SecureRandom(),
				Clock.systemUTC(),
				null
		);
	}

	PasskeyService(
			UserPasskeyRepository passkeyRepository,
			UserPasskeyHandleRepository handleRepository,
			PasskeySettings settings,
			UserService userService,
			TotpMfaService totpMfaService,
			ObjectConverter objectConverter,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(
				passkeyRepository,
				handleRepository,
				settings,
				userService,
				totpMfaService,
				null,
				objectConverter,
				secureRandom,
				clock,
				null
		);
	}

	PasskeyService(
			UserPasskeyRepository passkeyRepository,
			UserPasskeyHandleRepository handleRepository,
			PasskeySettings settings,
			UserService userService,
			TotpMfaService totpMfaService,
			@Nullable PasskeyMfaPolicyPort mfaPolicyPort,
			ObjectConverter objectConverter,
			SecureRandom secureRandom,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.passkeyRepository = Objects.requireNonNull(passkeyRepository, "passkeyRepository must not be null");
		this.handleRepository = Objects.requireNonNull(handleRepository, "handleRepository must not be null");
		this.settings = Objects.requireNonNull(settings, "settings must not be null");
		this.userService = Objects.requireNonNull(userService, "userService must not be null");
		this.totpMfaService = Objects.requireNonNull(totpMfaService, "totpMfaService must not be null");
		this.mfaPolicyPort = mfaPolicyPort;
		this.objectConverter = Objects.requireNonNull(objectConverter, "objectConverter must not be null");
		this.webAuthnManager = WebAuthnManager.createNonStrictWebAuthnManager(this.objectConverter);
		this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
	}

	public List<UserPasskey> listPasskeys(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		return executeRead(() -> this.passkeyRepository.findAllByRealmIdAndUserId(realmId, userId));
	}

	@Override
	public boolean hasPasskeys(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		return executeRead(() -> this.passkeyRepository.countByRealmIdAndUserId(realmId, userId) > 0);
	}

	public PasskeyRegistrationStart beginRegistration(Realm realm, User user) {
		validateRealmPasskeysEnabled(realm);
		validateUserMatchesRealm(realm, user);
		return beginRegistrationForUserId(realm, user.id());
	}

	public PasskeyRegistrationStart beginRegistration(Realm realm, UUID userId) {
		validateRealmPasskeysEnabled(realm);
		if (userId == null) {
			throw new IllegalArgumentException("User ID must not be null");
		}
		return beginRegistrationForUserId(realm, userId);
	}

	private PasskeyRegistrationStart beginRegistrationForUserId(Realm realm, UUID userId) {
		Instant now = now();
		byte[] candidateHandle = randomBytes(UserPasskeyHandle.HANDLE_BYTE_LENGTH);
		RegistrationContext context = executeWrite(() -> {
			User persistedUser = this.userService.getById(realm.id(), userId);
			validateUserActive(persistedUser, now);

			List<UserPasskey> existing = this.passkeyRepository.findAllByRealmIdAndUserId(realm.id(), persistedUser.id());
			if (existing.size() >= MAX_PASSKEYS_PER_USER) {
				throw new PasskeyException("Maximum number of passkeys (" + MAX_PASSKEYS_PER_USER + ") reached for user");
			}

			UserPasskeyHandle handle = this.handleRepository.getOrCreate(
					realm.id(),
					persistedUser.id(),
					candidateHandle,
					now
			);
			return new RegistrationContext(persistedUser, existing, handle);
		});

		boolean uvRequired = realm.mfaRequired();
		String userVerification = uvRequired ? UV_REQUIRED : UV_PREFERRED;
		byte[] challengeBytes = randomBytes(PendingPasskeyChallenge.CHALLENGE_BYTE_LENGTH);
		PendingPasskeyChallenge pendingChallenge = PendingPasskeyChallenge.forRegistration(
				challengeBytes,
				realm.id(),
				context.user().id(),
				now,
				uvRequired
		);

		String rpName = (realm.displayName() != null && !realm.displayName().isBlank())
				? realm.displayName()
				: realm.name();
		String userHandleBase64Url = base64UrlEncode(context.handle().userHandle());
		List<String> excludeIds = new ArrayList<>(context.existing().size());
		List<Map<String, Object>> excludeDescriptors = new ArrayList<>(context.existing().size());
		for (UserPasskey pk : context.existing()) {
			String encodedId = base64UrlEncode(pk.credentialId());
			excludeIds.add(encodedId);
			Map<String, Object> descriptor = new LinkedHashMap<>();
			descriptor.put("type", PublicKeyCredentialType.PUBLIC_KEY.getValue());
			descriptor.put("id", encodedId);
			if (!pk.transports().isEmpty()) {
				descriptor.put("transports", pk.transports());
			}
			excludeDescriptors.add(descriptor);
		}

		Map<String, Object> options = new LinkedHashMap<>();
		options.put("challenge", pendingChallenge.challengeBase64Url());
		options.put("rp", Map.of("id", this.settings.rpId(), "name", rpName));
		options.put("user", Map.of(
				"id", userHandleBase64Url,
				"name", context.user().username(),
				"displayName", buildUserDisplayName(context.user())
		));
		options.put("pubKeyCredParams", List.of(
				Map.of("type", "public-key", "alg", COSEAlgorithmIdentifier.ES256.getValue()),
				Map.of("type", "public-key", "alg", COSEAlgorithmIdentifier.EdDSA.getValue()),
				Map.of("type", "public-key", "alg", COSEAlgorithmIdentifier.RS256.getValue())
		));
		options.put("timeout", TIMEOUT_MS);
		options.put("excludeCredentials", excludeDescriptors);
		options.put("authenticatorSelection", Map.of(
				"residentKey", RESIDENT_KEY_PREFERRED,
				"userVerification", userVerification
		));
		options.put("attestation", ATTESTATION_NONE);

		String optionsJson = writeJson(options);
		return new PasskeyRegistrationStart(
				pendingChallenge,
				optionsJson,
				this.settings.rpId(),
				rpName,
				pendingChallenge.challengeBase64Url(),
				userHandleBase64Url,
				excludeIds,
				userVerification,
				ATTESTATION_NONE
		);
	}

	public UserPasskey completeRegistration(
			Realm realm,
			User user,
			PendingPasskeyChallenge pendingChallenge,
			String registrationResponseJson,
			String label
	) {
		validateRealmPasskeysEnabled(realm);
		validateUserMatchesRealm(realm, user);
		return completeRegistrationForUserId(realm, user.id(), pendingChallenge, registrationResponseJson, label);
	}

	public UserPasskey completeRegistration(
			Realm realm,
			UUID userId,
			PendingPasskeyChallenge pendingChallenge,
			String registrationResponseJson,
			String label
	) {
		validateRealmPasskeysEnabled(realm);
		if (userId == null) {
			throw new IllegalArgumentException("User ID must not be null");
		}
		return completeRegistrationForUserId(realm, userId, pendingChallenge, registrationResponseJson, label);
	}

	private UserPasskey completeRegistrationForUserId(
			Realm realm,
			UUID userId,
			PendingPasskeyChallenge pendingChallenge,
			String registrationResponseJson,
			String label
	) {
		Instant now = now();

		if (pendingChallenge == null) {
			throw new PasskeyVerificationException("Missing passkey registration challenge");
		}
		if (!pendingChallenge.consume()) {
			throw new PasskeyVerificationException("Passkey registration challenge has already been used");
		}
		if (!pendingChallenge.isRegistration()) {
			throw new PasskeyVerificationException("Invalid challenge type for passkey registration");
		}
		if (!realm.id().equals(pendingChallenge.realmId())) {
			throw new PasskeyVerificationException("Passkey challenge does not match realm");
		}
		if (!userId.equals(pendingChallenge.userId())) {
			throw new PasskeyVerificationException("Passkey challenge does not match user");
		}
		if (pendingChallenge.isExpired(now)) {
			throw new PasskeyVerificationException("Passkey registration challenge has expired");
		}
		if (registrationResponseJson == null || registrationResponseJson.isBlank()) {
			throw new PasskeyVerificationException("Registration response must not be blank");
		}
		String normalizedLabel = normalizeLabel(label);

		// Short read-only pre-check before CBOR/WebAuthn crypto verification.
		User persistedUser = executeRead(() -> {
			User loaded = this.userService.getById(realm.id(), userId);
			validateUserActive(loaded, now);
			if (this.passkeyRepository.countByRealmIdAndUserId(realm.id(), loaded.id()) >= MAX_PASSKEYS_PER_USER) {
				throw new PasskeyException("Maximum number of passkeys (" + MAX_PASSKEYS_PER_USER + ") reached for user");
			}
			return loaded;
		});

		// Perform CBOR parsing, WebAuthn verification, and COSE serialization outside any DB transaction.
		ServerProperty serverProperty = ServerProperty.builder()
				.origins(this.settings.allowedOrigins())
				.rpId(this.settings.rpId())
				.challenge(new DefaultChallenge(pendingChallenge.challenge()))
				.build();
		RegistrationParameters parameters = new RegistrationParameters(
				serverProperty,
				SUPPORTED_PUB_KEY_CRED_PARAMS,
				pendingChallenge.userVerificationRequired(),
				true
		);

		RegistrationData registrationData;
		try {
			registrationData = this.webAuthnManager.verifyRegistrationResponseJSON(registrationResponseJson, parameters);
		}
		catch (WebAuthnException ex) {
			throw new PasskeyVerificationException("Passkey registration verification failed", ex);
		}

		if (registrationData.getAttestationObject() == null
				|| registrationData.getAttestationObject().getAuthenticatorData() == null
				|| registrationData.getAttestationObject().getAuthenticatorData().getAttestedCredentialData() == null) {
			throw new PasskeyVerificationException("Registration response is missing attested credential data");
		}

		AuthenticatorData<?> authData = registrationData.getAttestationObject().getAuthenticatorData();
		AttestedCredentialData attestedCredentialData = authData.getAttestedCredentialData();
		byte[] credentialId = attestedCredentialData.getCredentialId();
		COSEKey coseKey = attestedCredentialData.getCOSEKey();
		if (credentialId == null || credentialId.length == 0 || coseKey == null) {
			throw new PasskeyVerificationException("Registration response is missing credential ID or public key");
		}

		byte[] publicKeyCose = writeCbor(coseKey);
		AAGUID aaguid = attestedCredentialData.getAaguid();
		UUID aaguidUuid = (aaguid != null && !AAGUID.ZERO.equals(aaguid)) ? aaguid.getValue() : null;

		List<String> transports = extractTransports(registrationData.getTransports());
		UserPasskey toSave = new UserPasskey(
				null,
				realm.id(),
				persistedUser.id(),
				credentialId,
				publicKeyCose,
				authData.getSignCount(),
				aaguidUuid,
				transports,
				authData.isFlagBE(),
				authData.isFlagBS(),
				authData.isFlagUV(),
				normalizedLabel,
				now,
				null
		);

		return executeWrite(() -> {
			if (this.passkeyRepository.countByRealmIdAndUserId(realm.id(), persistedUser.id()) >= MAX_PASSKEYS_PER_USER) {
				throw new PasskeyException("Maximum number of passkeys (" + MAX_PASSKEYS_PER_USER + ") reached for user");
			}
			if (this.passkeyRepository.findByRealmIdAndCredentialId(realm.id(), credentialId).isPresent()) {
				throw new PasskeyVerificationException("Passkey credential is already registered in this realm");
			}
			try {
				return this.passkeyRepository.insert(toSave);
			}
			catch (DuplicateKeyException ex) {
				throw new PasskeyVerificationException("Passkey credential is already registered in this realm", ex);
			}
		});
	}

	public PasskeyAuthenticationStart beginAuthentication(Realm realm, User optionalUser) {
		return beginAuthentication(realm, optionalUser, false);
	}

	public PasskeyAuthenticationStart beginAuthentication(
			Realm realm,
			User optionalUser,
			boolean preventUserEnumeration
	) {
		User effectiveUser = preventUserEnumeration ? null : optionalUser;
		return beginAuthenticationInternal(
				realm,
				effectiveUser,
				realm != null && realm.mfaRequired(),
				preventUserEnumeration
		);
	}

	/**
	 * Starts a user-scoped WebAuthn second-factor challenge reusing the user's enrolled passkeys.
	 * Uses {@code userVerification=preferred} by default so hardware security keys without PIN/biometric UV
	 * can still satisfy possession-based 2FA after password authentication, while enforcing full
	 * rpId, origin, challenge, realm, user, and atomic {@code signCount} verification.
	 */
	public PasskeyAuthenticationStart beginSecondFactorAuthentication(Realm realm, User user) {
		return beginSecondFactorAuthentication(realm, user, false);
	}

	public PasskeyAuthenticationStart beginSecondFactorAuthentication(Realm realm, User user, boolean uvRequired) {
		validateRealmPasskeysEnabled(realm);
		if (!realm.webauthnMfaEnabled()) {
			throw new PasskeyVerificationException("WebAuthn 2FA is disabled for this realm");
		}
		validateUserMatchesRealm(realm, user);
		if (!hasPasskeys(realm.id(), user.id())) {
			throw new PasskeyVerificationException("No WebAuthn credentials enrolled for this user");
		}
		return beginAuthenticationInternal(realm, user, uvRequired, false);
	}

	private PasskeyAuthenticationStart beginAuthenticationInternal(
			Realm realm,
			User optionalUser,
			boolean uvRequired,
			boolean alwaysIncludeAllowCredentials
	) {
		validateRealmPasskeysEnabled(realm);
		Instant now = now();

		UUID scopedUserId = null;
		List<String> allowIds = new ArrayList<>();
		List<Map<String, Object>> allowDescriptors = new ArrayList<>();
		if (optionalUser != null) {
			validateUserMatchesRealm(realm, optionalUser);
			scopedUserId = optionalUser.id();
			List<UserPasskey> userPasskeys = executeRead(
					() -> this.passkeyRepository.findAllByRealmIdAndUserId(realm.id(), optionalUser.id()));
			for (UserPasskey pk : userPasskeys) {
				String encodedId = base64UrlEncode(pk.credentialId());
				allowIds.add(encodedId);
				Map<String, Object> descriptor = new LinkedHashMap<>();
				descriptor.put("type", PublicKeyCredentialType.PUBLIC_KEY.getValue());
				descriptor.put("id", encodedId);
				if (!pk.transports().isEmpty()) {
					descriptor.put("transports", pk.transports());
				}
				allowDescriptors.add(descriptor);
			}
		}

		String userVerification = uvRequired ? UV_REQUIRED : UV_PREFERRED;
		byte[] challengeBytes = randomBytes(PendingPasskeyChallenge.CHALLENGE_BYTE_LENGTH);
		PendingPasskeyChallenge pendingChallenge = PendingPasskeyChallenge.forAuthentication(
				challengeBytes,
				realm.id(),
				scopedUserId,
				now,
				uvRequired
		);

		Map<String, Object> options = new LinkedHashMap<>();
		options.put("challenge", pendingChallenge.challengeBase64Url());
		options.put("rpId", this.settings.rpId());
		options.put("timeout", TIMEOUT_MS);
		options.put("userVerification", userVerification);
		if (!allowDescriptors.isEmpty() || alwaysIncludeAllowCredentials) {
			options.put("allowCredentials", allowDescriptors);
		}

		String optionsJson = writeJson(options);
		return new PasskeyAuthenticationStart(
				pendingChallenge,
				optionsJson,
				this.settings.rpId(),
				pendingChallenge.challengeBase64Url(),
				allowIds,
				userVerification
		);
	}

	public PasskeyAuthenticationResult completeAuthentication(
			Realm realm,
			PendingPasskeyChallenge pendingChallenge,
			String authenticationResponseJson
	) {
		validateRealmPasskeysEnabled(realm);
		Instant now = now();

		if (pendingChallenge == null) {
			throw new PasskeyVerificationException("Missing passkey authentication challenge");
		}
		if (!pendingChallenge.consume()) {
			throw new PasskeyVerificationException("Passkey authentication challenge has already been used");
		}
		if (pendingChallenge.isRegistration()) {
			throw new PasskeyVerificationException("Invalid challenge type for passkey authentication");
		}
		if (!realm.id().equals(pendingChallenge.realmId())) {
			throw new PasskeyVerificationException("Passkey challenge does not match realm");
		}
		if (pendingChallenge.isExpired(now)) {
			throw new PasskeyVerificationException("Passkey authentication challenge has expired");
		}
		if (authenticationResponseJson == null || authenticationResponseJson.isBlank()) {
			throw new PasskeyVerificationException("Authentication response must not be blank");
		}

		// Parse WebAuthn assertion JSON/CBOR outside any DB transaction.
		AuthenticationData parsed;
		try {
			parsed = this.webAuthnManager.parseAuthenticationResponseJSON(authenticationResponseJson);
		}
		catch (WebAuthnException ex) {
			throw new PasskeyVerificationException("Malformed passkey authentication response", ex);
		}

		byte[] credentialId = parsed.getCredentialId();
		if (credentialId == null || credentialId.length == 0) {
			throw new PasskeyVerificationException("Authentication response is missing credential ID");
		}
		byte[] responseUserHandle = parsed.getUserHandle();

		// Short read-only transaction to load passkey, user handle, and user state.
		LoadedAuthenticationContext loaded = executeRead(() -> {
			UserPasskey passkey = this.passkeyRepository.findByRealmIdAndCredentialId(realm.id(), credentialId)
					.orElseThrow(() -> new PasskeyVerificationException("Unknown passkey credential"));

			if (pendingChallenge.userId() != null && !pendingChallenge.userId().equals(passkey.userId())) {
				throw new PasskeyVerificationException("Passkey credential does not match expected user");
			}

			if (responseUserHandle != null && responseUserHandle.length > 0) {
				UserPasskeyHandle storedHandle = this.handleRepository
						.findByRealmIdAndUserId(realm.id(), passkey.userId())
						.orElseThrow(() -> new PasskeyVerificationException("Passkey user handle not found"));
				if (!MessageDigest.isEqual(storedHandle.userHandle(), responseUserHandle)) {
					throw new PasskeyVerificationException("Passkey user handle does not match stored handle");
				}
			}

			User user = this.userService.findById(realm.id(), passkey.userId())
					.orElseThrow(() -> new PasskeyVerificationException("User account not found for passkey"));
			validateUserActive(user, now);
			return new LoadedAuthenticationContext(passkey, user);
		});

		// Perform COSE CBOR deserialization and WebAuthn signature verification outside any DB transaction.
		UserPasskey passkey = loaded.passkey();
		CredentialRecord credentialRecord = toCredentialRecord(passkey);
		ServerProperty serverProperty = ServerProperty.builder()
				.origins(this.settings.allowedOrigins())
				.rpId(this.settings.rpId())
				.challenge(new DefaultChallenge(pendingChallenge.challenge()))
				.build();
		AuthenticationParameters parameters = new AuthenticationParameters(
				serverProperty,
				credentialRecord,
				List.of(passkey.credentialId()),
				pendingChallenge.userVerificationRequired(),
				true
		);

		AuthenticationData verified;
		try {
			verified = this.webAuthnManager.verify(parsed, parameters);
		}
		catch (WebAuthnException ex) {
			throw new PasskeyVerificationException("Passkey authentication verification failed", ex);
		}

		AuthenticatorData<?> authData = verified.getAuthenticatorData();
		long newSignCount = authData.getSignCount();
		boolean uvVerified = authData.isFlagUV();
		boolean newBackupState = authData.isFlagBS();
		boolean newUvInitialized = passkey.uvInitialized() || uvVerified;

		// Short write transaction for atomic sign-count update.
		boolean updated = executeWrite(() -> this.passkeyRepository.updateUsageAtomically(
				realm.id(),
				passkey.id(),
				passkey.signCount(),
				newSignCount,
				newBackupState,
				newUvInitialized,
				now
		));
		if (!updated) {
			throw new PasskeyVerificationException(
					"Passkey sign count validation failed (possible cloned authenticator)");
		}

		UserPasskey updatedPasskey = passkey.withUsage(newSignCount, newBackupState, newUvInitialized, now);
		return new PasskeyAuthenticationResult(loaded.user(), updatedPasskey, uvVerified);
	}

	public void removePasskey(Realm realm, UUID userId, UUID passkeyId) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		requireIds(realm.id(), userId);
		if (passkeyId == null) {
			throw new IllegalArgumentException("Passkey ID must not be null");
		}

		executeWrite(() -> {
			UserPasskey existing = this.passkeyRepository.findByRealmIdAndId(realm.id(), passkeyId)
					.filter(pk -> userId.equals(pk.userId()))
					.orElseThrow(() -> new PasskeyNotFoundException("Passkey not found: " + passkeyId));

			if (isMfaMandatoryForUser(realm, userId)) {
				long count = this.passkeyRepository.countByRealmIdAndUserId(realm.id(), userId);
				if (count <= 1 && !hasOtherActiveMfaFactor(realm, userId)) {
					throw new IllegalStateException(
							"Cannot remove your last passkey while MFA is required and no other MFA factor is enabled");
				}
			}

			boolean deleted = this.passkeyRepository.deleteByRealmIdAndIdAndUserId(realm.id(), existing.id(), userId);
			if (!deleted) {
				throw new PasskeyNotFoundException("Passkey not found: " + passkeyId);
			}
			return null;
		});
	}

	public void removePasskeyByAdmin(UUID realmId, UUID userId, UUID passkeyId) {
		requireIds(realmId, userId);
		if (passkeyId == null) {
			throw new IllegalArgumentException("Passkey ID must not be null");
		}
		executeWrite(() -> {
			boolean deleted = this.passkeyRepository.deleteByRealmIdAndIdAndUserId(realmId, passkeyId, userId);
			if (!deleted) {
				throw new PasskeyNotFoundException("Passkey not found: " + passkeyId);
			}
			return null;
		});
	}

	public UserPasskey renamePasskey(UUID realmId, UUID userId, UUID passkeyId, String label) {
		requireIds(realmId, userId);
		if (passkeyId == null) {
			throw new IllegalArgumentException("Passkey ID must not be null");
		}
		String normalizedLabel = normalizeLabel(label);
		return executeWrite(() -> this.passkeyRepository
				.updateLabelReturning(realmId, passkeyId, userId, normalizedLabel)
				.orElseThrow(() -> new PasskeyNotFoundException("Passkey not found: " + passkeyId)));
	}

	private boolean isMfaMandatoryForUser(Realm realm, UUID userId) {
		if (this.mfaPolicyPort != null) {
			return this.mfaPolicyPort.isMfaRequiredForUser(realm, userId);
		}
		return realm.isMfaAlwaysRequired();
	}

	private boolean hasOtherActiveMfaFactor(Realm realm, UUID userId) {
		if (realm.totpMfaEnabled() && this.totpMfaService.isMfaEnabled(realm.id(), userId)) {
			return true;
		}
		if (realm.emailMfaEnabled()) {
			User user = this.userService.findById(realm.id(), userId).orElse(null);
			if (EmailMfaService.isUsableForUser(realm, user)) {
				return true;
			}
		}
		return false;
	}

	private <T> T executeRead(Supplier<T> action) {
		return this.readTx.execute(status -> action.get());
	}

	private <T> T executeWrite(Supplier<T> action) {
		return this.writeTx.execute(status -> action.get());
	}

	private static TransactionOperations createReadTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

	private static TransactionOperations createWriteTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		return new TransactionTemplate(transactionManager);
	}

	private record RegistrationContext(User user, List<UserPasskey> existing, UserPasskeyHandle handle) {
	}

	private record LoadedAuthenticationContext(UserPasskey passkey, User user) {
	}

	private CredentialRecord toCredentialRecord(UserPasskey passkey) {
		byte[] publicKeyCose = passkey.publicKeyCose();
		if (publicKeyCose == null || publicKeyCose.length == 0) {
			throw new PasskeyException("Passkey public key is missing");
		}
		COSEKey coseKey = readCborCoseKey(publicKeyCose);
		AAGUID aaguid = passkey.aaguid() != null ? new AAGUID(passkey.aaguid()) : AAGUID.ZERO;
		AttestedCredentialData attestedCredentialData = new AttestedCredentialData(
				aaguid,
				passkey.credentialId(),
				coseKey
		);
		Set<AuthenticatorTransport> transports = new LinkedHashSet<>();
		for (String value : passkey.transports()) {
			try {
				transports.add(AuthenticatorTransport.create(value));
			}
			catch (IllegalArgumentException ignored) {
			}
		}
		return new CredentialRecordImpl(
				new NoneAttestationStatement(),
				passkey.uvInitialized(),
				passkey.backupEligible(),
				passkey.backupState(),
				passkey.signCount(),
				attestedCredentialData,
				null,
				null,
				null,
				transports
		);
	}

	private byte[] writeCbor(COSEKey coseKey) {
		try {
			return this.objectConverter.getCborMapper().writeValueAsBytes(coseKey);
		}
		catch (RuntimeException ex) {
			throw new PasskeyException("Failed to serialize passkey COSE public key", ex);
		}
	}

	private COSEKey readCborCoseKey(byte[] cborBytes) {
		try {
			return this.objectConverter.getCborMapper().readValue(cborBytes, COSEKey.class);
		}
		catch (RuntimeException ex) {
			throw new PasskeyException("Failed to deserialize passkey COSE public key", ex);
		}
	}

	private String writeJson(Object value) {
		try {
			return this.objectConverter.getJsonMapper().writeValueAsString(value);
		}
		catch (RuntimeException ex) {
			throw new PasskeyException("Failed to serialize WebAuthn options to JSON", ex);
		}
	}

	private byte[] randomBytes(int length) {
		byte[] bytes = new byte[length];
		this.secureRandom.nextBytes(bytes);
		return bytes;
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static String base64UrlEncode(byte[] bytes) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private static List<String> extractTransports(Set<AuthenticatorTransport> transports) {
		if (transports == null || transports.isEmpty()) {
			return List.of();
		}
		Set<String> values = new LinkedHashSet<>();
		for (AuthenticatorTransport transport : transports) {
			if (transport != null && transport.getValue() != null && !transport.getValue().isBlank()) {
				values.add(transport.getValue());
			}
		}
		return List.copyOf(values);
	}

	private static String buildUserDisplayName(User user) {
		StringBuilder sb = new StringBuilder();
		if (user.firstName() != null && !user.firstName().isBlank()) {
			sb.append(user.firstName().trim());
		}
		if (user.lastName() != null && !user.lastName().isBlank()) {
			if (!sb.isEmpty()) {
				sb.append(' ');
			}
			sb.append(user.lastName().trim());
		}
		return sb.isEmpty() ? user.username() : sb.toString();
	}

	private static String normalizeLabel(String label) {
		if (label == null || label.isBlank()) {
			return null;
		}
		String trimmed = label.trim();
		if (trimmed.length() > MAX_LABEL_LENGTH) {
			throw new IllegalArgumentException("Passkey label must not exceed " + MAX_LABEL_LENGTH + " characters");
		}
		return trimmed;
	}

	private static void validateRealmPasskeysEnabled(Realm realm) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		if (!realm.enabled()) {
			throw new PasskeyVerificationException("Realm is disabled");
		}
		if (!realm.passkeysEnabled()) {
			throw new PasskeyVerificationException("Passkeys are disabled for this realm");
		}
	}

	private static void validateUserMatchesRealm(Realm realm, User user) {
		if (user == null || !realm.id().equals(user.realmId())) {
			throw new IllegalArgumentException("Valid user belonging to realm is required");
		}
	}

	private static void validateUserActive(User user, Instant now) {
		if (!user.enabled()) {
			throw new PasskeyVerificationException("User account is disabled");
		}
		if (user.isLocked(now)) {
			throw new PasskeyVerificationException("User account is locked");
		}
	}

	private static void requireIds(UUID realmId, UUID userId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (userId == null) {
			throw new IllegalArgumentException("User ID must not be null");
		}
	}

}
