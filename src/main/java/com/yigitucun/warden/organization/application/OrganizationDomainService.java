package com.yigitucun.warden.organization.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationDomainStatus;
import com.yigitucun.warden.organization.infrastructure.OrganizationDomainRepository;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class OrganizationDomainService implements OrganizationDomainLookup {

	private static final Logger log = LoggerFactory.getLogger(OrganizationDomainService.class);
	private static final int VERIFICATION_TOKEN_BYTES = 32;
	private static final String TARGET_TYPE = "ORGANIZATION_DOMAIN";

	private final OrganizationDomainRepository repository;
	private final OrganizationLookup organizationLookup;
	private final DnsTxtResolver dnsTxtResolver;
	private final AuditLogService auditLogService;
	private final SecureRandom secureRandom;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	@Autowired
	public OrganizationDomainService(
			OrganizationDomainRepository repository,
			OrganizationLookup organizationLookup,
			DnsTxtResolver dnsTxtResolver,
			AuditLogService auditLogService,
			@Nullable PlatformTransactionManager transactionManager
	) {
		this(repository, organizationLookup, dnsTxtResolver, auditLogService, new SecureRandom(), Clock.systemUTC(), transactionManager);
	}

	public OrganizationDomainService(
			OrganizationDomainRepository repository,
			OrganizationLookup organizationLookup,
			DnsTxtResolver dnsTxtResolver,
			AuditLogService auditLogService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(repository, organizationLookup, dnsTxtResolver, auditLogService, secureRandom, clock, null);
	}

	public OrganizationDomainService(
			OrganizationDomainRepository repository,
			OrganizationLookup organizationLookup,
			DnsTxtResolver dnsTxtResolver,
			AuditLogService auditLogService,
			SecureRandom secureRandom,
			Clock clock,
			@Nullable PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.organizationLookup = organizationLookup;
		this.dnsTxtResolver = dnsTxtResolver;
		this.auditLogService = auditLogService;
		this.secureRandom = secureRandom;
		this.clock = clock;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
	}

	@Transactional(readOnly = true)
	public List<OrganizationDomain> findAllByOrganization(UUID realmId, UUID orgId) {
		requireIds(realmId, orgId);
		this.organizationLookup.getById(realmId, orgId);
		return this.repository.findAllByOrganization(realmId, orgId);
	}

	@Transactional(readOnly = true)
	public OrganizationDomain getById(UUID realmId, UUID orgId, UUID domainId) {
		requireIds(realmId, orgId);
		if (domainId == null) {
			throw new IllegalArgumentException("Domain ID must not be null");
		}
		this.organizationLookup.getById(realmId, orgId);
		return this.repository.findById(realmId, orgId, domainId)
				.orElseThrow(() -> new OrganizationDomainNotFoundException("Organization domain not found: " + domainId));
	}

	@Transactional
	public OrganizationDomain addDomain(
			UUID realmId,
			UUID orgId,
			String rawDomain,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent
	) {
		return addDomain(realmId, orgId, rawDomain, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	@Transactional
	public OrganizationDomain addDomain(
			UUID realmId,
			UUID orgId,
			String rawDomain,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		requireIds(realmId, orgId);
		Organization org = this.organizationLookup.getById(realmId, orgId);
		String normalizedDomain = OrganizationDomainValidator.normalize(rawDomain);
		if (this.repository.existsByOrganizationAndDomain(realmId, orgId, normalizedDomain)) {
			throw new OrganizationDomainConflictException("Domain is already registered for this organization");
		}

		Instant now = now();
		String token = generateVerificationToken();
		OrganizationDomain saved;
		try {
			saved = this.repository.insert(OrganizationDomain.create(realmId, orgId, normalizedDomain, token, now));
		}
		catch (DuplicateKeyException ex) {
			throw new OrganizationDomainConflictException("Domain is already registered for this organization", ex);
		}

		if (recordAudit) {
			this.auditLogService.record(
					realmId,
					actorUserId,
					trimToNull(actorUsername),
					AuditAction.ORGANIZATION_DOMAIN_ADDED,
					TARGET_TYPE,
					saved.id().toString(),
					ipAddress,
					userAgent,
					"org=" + org.publicId() + " domain=" + saved.domain()
			);
		}
		return saved;
	}

	public OrganizationDomain verifyDomain(
			UUID realmId,
			UUID orgId,
			UUID domainId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent
	) {
		return verifyDomain(realmId, orgId, domainId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	public OrganizationDomain verifyDomain(
			UUID realmId,
			UUID orgId,
			UUID domainId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		requireIds(realmId, orgId);
		if (domainId == null) {
			throw new IllegalArgumentException("Domain ID must not be null");
		}

		record VerificationTarget(Organization org, OrganizationDomain domain) {
		}
		VerificationTarget target = executeRead(() -> {
			Organization org = this.organizationLookup.getById(realmId, orgId);
			OrganizationDomain existing = this.repository.findById(realmId, orgId, domainId)
					.orElseThrow(() -> new OrganizationDomainNotFoundException("Organization domain not found: " + domainId));
			return new VerificationTarget(org, existing);
		});

		Organization org = target.org();
		OrganizationDomain loaded = target.domain();

		// Perform blocking DNS TXT lookup strictly outside any DB transaction.
		boolean matched = false;
		try {
			List<String> txtRecords = this.dnsTxtResolver.resolveTxtRecords(loaded.txtRecordName());
			byte[] expectedBytes = loaded.txtRecordValue().getBytes(StandardCharsets.UTF_8);
			if (txtRecords != null) {
				for (String record : txtRecords) {
					if (record != null) {
						byte[] actualBytes = record.trim().getBytes(StandardCharsets.UTF_8);
						if (MessageDigest.isEqual(expectedBytes, actualBytes)) {
							matched = true;
							break;
						}
					}
				}
			}
		}
		catch (RuntimeException ex) {
			// Do not crash or leak resolver internals; mark verification attempt as FAILED.
			log.debug("DNS TXT verification failed for org={} domain={}", org.publicId(), loaded.domain());
			matched = false;
		}

		final boolean verified = matched;
		return executeWrite(() -> {
			OrganizationDomain existing = this.repository.findById(realmId, orgId, domainId)
					.orElseThrow(() -> new OrganizationDomainNotFoundException("Organization domain not found: " + domainId));
			Instant now = now();
			if (!verified) {
				this.repository.updateVerificationResult(
						realmId,
						orgId,
						domainId,
						OrganizationDomainStatus.FAILED,
						false,
						now,
						null,
						now
				);
				return new OrganizationDomain(
						existing.id(),
						existing.realmId(),
						existing.organizationId(),
						existing.domain(),
						existing.verificationToken(),
						OrganizationDomainStatus.FAILED,
						false,
						now,
						null,
						existing.createdAt(),
						now
				);
			}

			Instant effectiveVerifiedAt = existing.verifiedAt() != null ? existing.verifiedAt() : now;
			try {
				this.repository.updateVerificationResult(
						realmId,
						orgId,
						domainId,
						OrganizationDomainStatus.VERIFIED,
						existing.discoveryEnabled(),
						now,
						effectiveVerifiedAt,
						now
				);
			}
			catch (DataIntegrityViolationException ex) {
				throw new OrganizationDomainConflictException(
						"Domain is already verified by another organization in this realm", ex);
			}

			if (recordAudit) {
				this.auditLogService.record(
						realmId,
						actorUserId,
						trimToNull(actorUsername),
						AuditAction.ORGANIZATION_DOMAIN_VERIFIED,
						TARGET_TYPE,
						existing.id().toString(),
						ipAddress,
						userAgent,
						"org=" + org.publicId() + " domain=" + existing.domain()
				);
			}

			return new OrganizationDomain(
					existing.id(),
					existing.realmId(),
					existing.organizationId(),
					existing.domain(),
					existing.verificationToken(),
					OrganizationDomainStatus.VERIFIED,
					existing.discoveryEnabled(),
					now,
					effectiveVerifiedAt,
					existing.createdAt(),
					now
			);
		});
	}

	@Transactional
	public OrganizationDomain setDiscoveryEnabled(
			UUID realmId,
			UUID orgId,
			UUID domainId,
			boolean enabled,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent
	) {
		return setDiscoveryEnabled(realmId, orgId, domainId, enabled, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	@Transactional
	public OrganizationDomain setDiscoveryEnabled(
			UUID realmId,
			UUID orgId,
			UUID domainId,
			boolean enabled,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		requireIds(realmId, orgId);
		if (domainId == null) {
			throw new IllegalArgumentException("Domain ID must not be null");
		}
		Organization org = this.organizationLookup.getById(realmId, orgId);
		OrganizationDomain existing = this.repository.findById(realmId, orgId, domainId)
				.orElseThrow(() -> new OrganizationDomainNotFoundException("Organization domain not found: " + domainId));

		if (enabled && !existing.isVerified()) {
			throw new OrganizationValidationException("Domain must be verified before enabling discovery");
		}

		Instant now = now();
		this.repository.updateDiscoveryEnabled(realmId, orgId, domainId, enabled, now);

		if (recordAudit) {
			this.auditLogService.record(
					realmId,
					actorUserId,
					trimToNull(actorUsername),
					AuditAction.ORGANIZATION_DOMAIN_UPDATED,
					TARGET_TYPE,
					existing.id().toString(),
					ipAddress,
					userAgent,
					"org=" + org.publicId() + " domain=" + existing.domain() + " discovery=" + enabled
			);
		}

		return new OrganizationDomain(
				existing.id(),
				existing.realmId(),
				existing.organizationId(),
				existing.domain(),
				existing.verificationToken(),
				existing.status(),
				enabled,
				existing.lastCheckedAt(),
				existing.verifiedAt(),
				existing.createdAt(),
				now
		);
	}

	@Transactional
	public void deleteDomain(
			UUID realmId,
			UUID orgId,
			UUID domainId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent
	) {
		deleteDomain(realmId, orgId, domainId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	@Transactional
	public void deleteDomain(
			UUID realmId,
			UUID orgId,
			UUID domainId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		requireIds(realmId, orgId);
		if (domainId == null) {
			throw new IllegalArgumentException("Domain ID must not be null");
		}
		Organization org = this.organizationLookup.getById(realmId, orgId);
		OrganizationDomain existing = this.repository.findById(realmId, orgId, domainId)
				.orElseThrow(() -> new OrganizationDomainNotFoundException("Organization domain not found: " + domainId));

		this.repository.delete(realmId, orgId, domainId);

		if (recordAudit) {
			this.auditLogService.record(
					realmId,
					actorUserId,
					trimToNull(actorUsername),
					AuditAction.ORGANIZATION_DOMAIN_DELETED,
					TARGET_TYPE,
					existing.id().toString(),
					ipAddress,
					userAgent,
					"org=" + org.publicId() + " domain=" + existing.domain()
			);
		}
	}

	@Override
	@Transactional(readOnly = true)
	public Optional<Organization> discoverByEmail(UUID realmId, String email) {
		if (realmId == null || email == null || email.isBlank()) {
			return Optional.empty();
		}
		return OrganizationDomainValidator.extractDomainFromEmail(email)
				.flatMap(domain -> this.repository.findVerifiedDiscoveryOrganization(realmId, domain));
	}

	private <T> T executeRead(Supplier<T> action) {
		return this.readTx.execute(status -> action.get());
	}

	private <T> T executeWrite(Supplier<T> action) {
		return this.writeTx.execute(status -> action.get());
	}

	private static TransactionOperations createReadTx(@Nullable PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

	private static TransactionOperations createWriteTx(@Nullable PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		return new TransactionTemplate(transactionManager);
	}

	private String generateVerificationToken() {
		byte[] bytes = new byte[VERIFICATION_TOKEN_BYTES];
		this.secureRandom.nextBytes(bytes);
		return OrganizationDomain.TOKEN_PREFIX + HexFormat.of().formatHex(bytes);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireIds(UUID realmId, UUID orgId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (orgId == null) {
			throw new IllegalArgumentException("Organization ID must not be null");
		}
	}

	private static String trimToNull(String value) {
		if (value == null || value.isBlank()) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.length() > 128 ? trimmed.substring(0, 128) : trimmed;
	}

}
