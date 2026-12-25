package com.yigitucun.warden.client.application;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyType;
import com.nimbusds.jose.jwk.RSAKey;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.client.domain.OAuth2ClientCredentialType;
import com.yigitucun.warden.client.infrastructure.OAuth2ClientCredentialRepository;
import com.yigitucun.warden.credential.application.Sha256SecretPasswordEncoder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Service
public class OAuth2ClientCredentialService {

	public static final int MAX_ACTIVE_KEY_OR_CERT_CREDENTIALS = 4;
	public static final int MAX_LABEL_LENGTH = 100;
	public static final int MAX_KID_LENGTH = 128;
	public static final int MIN_RSA_KEY_BITS = 2048;

	private static final Set<String> FORBIDDEN_JWK_PRIVATE_FIELDS = Set.of(
			"d", "p", "q", "dp", "dq", "qi", "oth", "k"
	);
	private static final Set<Curve> SUPPORTED_EC_CURVES = Set.of(
			Curve.P_256, Curve.P_384, Curve.P_521
	);
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private final OAuth2ClientService clientService;
	private final OAuth2ClientCredentialRepository credentialRepository;
	private final Clock clock;

	@Autowired
	public OAuth2ClientCredentialService(
			OAuth2ClientService clientService,
			OAuth2ClientCredentialRepository credentialRepository
	) {
		this(clientService, credentialRepository, Clock.systemUTC());
	}

	public OAuth2ClientCredentialService(
			OAuth2ClientService clientService,
			OAuth2ClientCredentialRepository credentialRepository,
			Clock clock
	) {
		this.clientService = clientService;
		this.credentialRepository = credentialRepository;
		this.clock = clock;
	}

	@Transactional
	public CreatedClientSecret createSecret(
			UUID realmId,
			UUID clientId,
			String label,
			String ttlPreset,
			boolean keepExisting,
			String actorUsername
	) {
		OAuth2Client client = this.clientService.getById(realmId, clientId);
		if (client.isPublic()) {
			throw new IllegalArgumentException("Cannot rotate client secret for a public client");
		}
		if (!client.usesClientSecret()) {
			throw new IllegalArgumentException("Client does not use client_secret authentication");
		}

		Instant timestamp = now();
		Instant expiresAt = resolveExpiration(ttlPreset, timestamp);
		String normalizedLabel = normalizeLabel(label, "Client secret");
		String rawSecret = this.clientService.generateClientSecret();
		String secretHash = Sha256SecretPasswordEncoder.encodePrefixed(rawSecret);
		String secretPrefix = OAuth2ClientService.secretPrefixOf(rawSecret);

		if (!keepExisting) {
			List<OAuth2ClientCredential> existingSecrets = this.credentialRepository
					.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
							realmId, clientId, OAuth2ClientCredentialType.CLIENT_SECRET);
			for (OAuth2ClientCredential existing : existingSecrets) {
				if (!existing.isRevoked()) {
					this.credentialRepository.save(existing.withRevokedAt(timestamp));
				}
			}
		}

		OAuth2ClientCredential saved = this.credentialRepository.save(
				OAuth2ClientCredential.clientSecret(
						realmId,
						clientId,
						normalizedLabel,
						secretHash,
						secretPrefix,
						expiresAt,
						timestamp,
						actorUsername
				)
		);
		this.clientService.syncClientSecretHashAndEvict(realmId, clientId, secretHash);
		return new CreatedClientSecret(saved, rawSecret);
	}

	@Transactional
	public OAuth2ClientCredential addPublicJwk(
			UUID realmId,
			UUID clientId,
			String label,
			String rawJwkJson,
			String ttlPreset,
			String actorUsername
	) {
		OAuth2Client client = this.clientService.getById(realmId, clientId);
		Instant timestamp = now();
		ensureActiveKeyOrCertLimit(realmId, clientId, timestamp);

		if (rawJwkJson == null || rawJwkJson.isBlank()) {
			throw new IllegalArgumentException("Public JWK JSON is required");
		}
		String trimmed = rawJwkJson.trim();
		rejectPrivateJwkFields(trimmed);

		JWK parsed;
		try {
			parsed = JWK.parse(trimmed);
		}
		catch (ParseException ex) {
			throw new IllegalArgumentException("Public JWK JSON is invalid", ex);
		}
		if (parsed.isPrivate()) {
			throw new IllegalArgumentException("Private JWK parameters are forbidden; upload a public JWK only");
		}

		JWK publicJwk = validateAndNormalizePublicJwk(parsed);
		String kid = publicJwk.getKeyID();
		if (kid == null || kid.isBlank()) {
			try {
				kid = publicJwk.computeThumbprint().toString();
			}
			catch (JOSEException ex) {
				throw new IllegalArgumentException("Could not compute JWK thumbprint", ex);
			}
			publicJwk = withKeyId(publicJwk, kid);
		}
		else if (kid.length() > MAX_KID_LENGTH) {
			throw new IllegalArgumentException("JWK kid must not exceed " + MAX_KID_LENGTH + " characters");
		}

		final String finalKid = kid;
		boolean duplicateKid = this.credentialRepository
				.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
						realmId, clientId, OAuth2ClientCredentialType.PUBLIC_KEY_JWK)
				.stream()
				.anyMatch(c -> !c.isRevoked() && finalKid.equals(c.jwkKid()));
		if (duplicateKid) {
			throw new IllegalArgumentException("An active public JWK with kid '" + finalKid + "' already exists");
		}

		Instant expiresAt = resolveExpiration(ttlPreset, timestamp);
		String normalizedLabel = normalizeLabel(label, "Public JWK " + (finalKid.length() > 8 ? finalKid.substring(0, 8) : finalKid));

		try {
			OAuth2ClientCredential saved = this.credentialRepository.save(
					OAuth2ClientCredential.publicKeyJwk(
							realmId,
							clientId,
							normalizedLabel,
							publicJwk.toJSONString(),
							finalKid,
							expiresAt,
							timestamp,
							actorUsername
					)
			);
			this.clientService.evictClientCache(client);
			return saved;
		}
		catch (DuplicateKeyException ex) {
			throw new IllegalArgumentException("An active public JWK with kid '" + finalKid + "' already exists", ex);
		}
	}

	@Transactional
	public OAuth2ClientCredential addX509Certificate(
			UUID realmId,
			UUID clientId,
			String label,
			String rawCertPem,
			String actorUsername
	) {
		OAuth2Client client = this.clientService.getById(realmId, clientId);
		Instant timestamp = now();
		ensureActiveKeyOrCertLimit(realmId, clientId, timestamp);

		if (rawCertPem == null || rawCertPem.isBlank()) {
			throw new IllegalArgumentException("X.509 certificate PEM is required");
		}
		String trimmed = rawCertPem.trim();
		if (trimmed.toUpperCase(Locale.ROOT).contains("PRIVATE KEY")) {
			throw new IllegalArgumentException("Private keys are forbidden; upload a public X.509 certificate only");
		}

		X509Certificate certificate = parseCertificate(trimmed);
		Instant notAfter = certificate.getNotAfter().toInstant();
		if (!notAfter.isAfter(timestamp)) {
			throw new IllegalArgumentException("X.509 certificate is already expired");
		}

		String thumbprint = computeSha256Thumbprint(certificate);
		boolean duplicateThumbprint = this.credentialRepository
				.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
						realmId, clientId, OAuth2ClientCredentialType.X509_CERT)
				.stream()
				.anyMatch(c -> !c.isRevoked() && thumbprint.equals(c.certThumbprintSha256()));
		if (duplicateThumbprint) {
			throw new IllegalArgumentException("An active X.509 certificate with this thumbprint already exists");
		}

		String subjectDn = certificate.getSubjectX500Principal().getName();
		String normalizedPem = toNormalizedPem(certificate);
		String normalizedLabel = normalizeLabel(label, "X.509 Certificate");

		try {
			OAuth2ClientCredential saved = this.credentialRepository.save(
					OAuth2ClientCredential.x509Certificate(
							realmId,
							clientId,
							normalizedLabel,
							normalizedPem,
							thumbprint,
							subjectDn,
							notAfter.truncatedTo(ChronoUnit.MICROS),
							timestamp,
							actorUsername
					)
			);
			this.clientService.evictClientCache(client);
			return saved;
		}
		catch (DuplicateKeyException ex) {
			throw new IllegalArgumentException("An active X.509 certificate with this thumbprint already exists", ex);
		}
	}

	@Transactional
	public OAuth2ClientCredential revokeCredential(UUID realmId, UUID clientId, UUID credentialId) {
		OAuth2Client client = this.clientService.getById(realmId, clientId);
		OAuth2ClientCredential existing = this.credentialRepository
				.findByRealmIdAndRegisteredClientIdAndId(realmId, clientId, credentialId)
				.orElseThrow(() -> new IllegalArgumentException("Client credential not found: " + credentialId));
		if (existing.isRevoked()) {
			return existing;
		}
		Instant timestamp = now();
		OAuth2ClientCredential revoked = this.credentialRepository.save(existing.withRevokedAt(timestamp));
		if (existing.credentialType() == OAuth2ClientCredentialType.CLIENT_SECRET) {
			String newestActiveHash = this.credentialRepository
					.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
							realmId, clientId, OAuth2ClientCredentialType.CLIENT_SECRET)
					.stream()
					.filter(c -> c.isActive(timestamp) && c.secretHash() != null)
					.map(OAuth2ClientCredential::secretHash)
					.findFirst()
					.orElse(null);
			this.clientService.syncClientSecretHashAndEvict(realmId, clientId, newestActiveHash);
		}
		else {
			this.clientService.evictClientCache(client);
		}
		return revoked;
	}

	@Transactional(readOnly = true)
	public List<OAuth2ClientCredential> findAllForClient(UUID realmId, UUID clientId) {
		return this.credentialRepository.findAllByRealmIdAndRegisteredClientIdOrderByCreatedAtDesc(realmId, clientId);
	}

	@Transactional(readOnly = true)
	public List<OAuth2ClientCredential> findActiveSecrets(UUID realmId, UUID clientId) {
		Instant current = now();
		return this.credentialRepository
				.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
						realmId, clientId, OAuth2ClientCredentialType.CLIENT_SECRET)
				.stream()
				.filter(c -> c.isActive(current) && c.secretHash() != null)
				.toList();
	}

	@Transactional(readOnly = true)
	public boolean hasAnySecretCredentials(UUID realmId, UUID clientId) {
		return !this.credentialRepository
				.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
						realmId, clientId, OAuth2ClientCredentialType.CLIENT_SECRET)
				.isEmpty();
	}

	@Transactional(readOnly = true)
	public List<OAuth2ClientCredential> findActivePublicJwks(UUID realmId, UUID clientId) {
		Instant current = now();
		return this.credentialRepository
				.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
						realmId, clientId, OAuth2ClientCredentialType.PUBLIC_KEY_JWK)
				.stream()
				.filter(c -> c.isActive(current) && c.publicJwkJson() != null)
				.toList();
	}

	@Transactional(readOnly = true)
	public List<OAuth2ClientCredential> findActiveX509Certificates(UUID realmId, UUID clientId) {
		Instant current = now();
		return this.credentialRepository
				.findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
						realmId, clientId, OAuth2ClientCredentialType.X509_CERT)
				.stream()
				.filter(c -> c.isActive(current) && c.certThumbprintSha256() != null && c.certPem() != null)
				.toList();
	}

	@Transactional(readOnly = true)
	public long countActiveKeyOrCertCredentials(UUID realmId, UUID clientId) {
		return countActiveKeyOrCert(realmId, clientId, now());
	}

	private void ensureActiveKeyOrCertLimit(UUID realmId, UUID clientId, Instant current) {
		long active = countActiveKeyOrCert(realmId, clientId, current);
		if (active >= MAX_ACTIVE_KEY_OR_CERT_CREDENTIALS) {
			throw new IllegalArgumentException(
					"Maximum of " + MAX_ACTIVE_KEY_OR_CERT_CREDENTIALS
							+ " active public key or certificate credentials allowed per client");
		}
	}

	private long countActiveKeyOrCert(UUID realmId, UUID clientId, Instant current) {
		return this.credentialRepository
				.findAllByRealmIdAndRegisteredClientIdOrderByCreatedAtDesc(realmId, clientId)
				.stream()
				.filter(c -> (c.credentialType() == OAuth2ClientCredentialType.PUBLIC_KEY_JWK
						|| c.credentialType() == OAuth2ClientCredentialType.X509_CERT)
						&& c.isActive(current))
				.count();
	}

	private static void rejectPrivateJwkFields(String rawJwkJson) {
		JsonNode root;
		try {
			root = JSON_MAPPER.readTree(rawJwkJson);
		}
		catch (JacksonException ex) {
			throw new IllegalArgumentException("Public JWK JSON is malformed", ex);
		}
		if (root == null || !root.isObject()) {
			throw new IllegalArgumentException("Public JWK must be a single JSON object");
		}
		for (String field : FORBIDDEN_JWK_PRIVATE_FIELDS) {
			if (root.has(field)) {
				throw new IllegalArgumentException(
						"Private JWK parameter '" + field + "' is forbidden; upload a public JWK only");
			}
		}
	}

	private static JWK validateAndNormalizePublicJwk(JWK jwk) {
		KeyType keyType = jwk.getKeyType();
		if (KeyType.RSA.equals(keyType) && jwk instanceof RSAKey rsaKey) {
			try {
				RSAPublicKey publicKey = rsaKey.toRSAPublicKey();
				if (publicKey.getModulus().bitLength() < MIN_RSA_KEY_BITS) {
					throw new IllegalArgumentException(
							"RSA public key must be at least " + MIN_RSA_KEY_BITS + " bits");
				}
			}
			catch (JOSEException ex) {
				throw new IllegalArgumentException("Invalid RSA public JWK", ex);
			}
			return rsaKey.toPublicJWK();
		}
		if (KeyType.EC.equals(keyType) && jwk instanceof ECKey ecKey) {
			if (!SUPPORTED_EC_CURVES.contains(ecKey.getCurve())) {
				throw new IllegalArgumentException("Unsupported EC curve: " + ecKey.getCurve());
			}
			return ecKey.toPublicJWK();
		}
		throw new IllegalArgumentException("Only public RSA and EC JWKs are supported");
	}

	private static JWK withKeyId(JWK publicJwk, String kid) {
		if (publicJwk instanceof RSAKey rsaKey) {
			return new RSAKey.Builder(rsaKey).keyID(kid).build();
		}
		if (publicJwk instanceof ECKey ecKey) {
			return new ECKey.Builder(ecKey).keyID(kid).build();
		}
		return publicJwk;
	}

	public static X509Certificate parseCertificate(String rawPem) {
		try {
			CertificateFactory factory = CertificateFactory.getInstance("X.509");
			return (X509Certificate) factory.generateCertificate(
					new ByteArrayInputStream(rawPem.getBytes(StandardCharsets.UTF_8)));
		}
		catch (CertificateException ex) {
			throw new IllegalArgumentException("Invalid X.509 certificate PEM", ex);
		}
	}

	public static String computeSha256Thumbprint(X509Certificate certificate) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(certificate.getEncoded());
			return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
		}
		catch (NoSuchAlgorithmException | CertificateEncodingException ex) {
			throw new IllegalStateException("Failed to compute X.509 certificate SHA-256 thumbprint", ex);
		}
	}

	private static String toNormalizedPem(X509Certificate certificate) {
		try {
			String encoded = Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(certificate.getEncoded());
			return "-----BEGIN CERTIFICATE-----\n" + encoded + "\n-----END CERTIFICATE-----";
		}
		catch (CertificateEncodingException ex) {
			throw new IllegalArgumentException("Failed to encode X.509 certificate", ex);
		}
	}

	public static Instant resolveExpiration(String ttlPreset, Instant now) {
		if (ttlPreset == null || ttlPreset.isBlank() || "never".equalsIgnoreCase(ttlPreset.trim())) {
			return null;
		}
		return switch (ttlPreset.trim().toLowerCase(Locale.ROOT)) {
			case "24h" -> now.plus(Duration.ofHours(24));
			case "7d" -> now.plus(Duration.ofDays(7));
			case "30d" -> now.plus(Duration.ofDays(30));
			case "90d" -> now.plus(Duration.ofDays(90));
			default -> throw new IllegalArgumentException("Unsupported credential TTL preset: " + ttlPreset);
		};
	}

	private static String normalizeLabel(String rawLabel, String defaultLabel) {
		if (rawLabel == null || rawLabel.isBlank()) {
			return defaultLabel;
		}
		String trimmed = rawLabel.trim();
		if (trimmed.length() > MAX_LABEL_LENGTH) {
			throw new IllegalArgumentException("Credential label must not exceed " + MAX_LABEL_LENGTH + " characters");
		}
		return trimmed;
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	public record CreatedClientSecret(OAuth2ClientCredential credential, String rawSecret) {

		@Override
		public String toString() {
			return "CreatedClientSecret[credential=" + credential
					+ ", rawSecret=" + (rawSecret != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

}
