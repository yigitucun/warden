package com.yigitucun.warden.email.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.email.infrastructure.RealmSmtpSettingsRepository;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class RealmSmtpService {

	private static final int MAX_EMAIL_LENGTH = 254;
	private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@.]+(?:\\.[^\\s@.]+)+$");

	private final RealmSmtpSettingsRepository repository;
	private final RealmService realmService;
	private final KeyEncryptionService keyEncryptionService;
	private final Clock clock;

	@Autowired
	public RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService
	) {
		this(repository, realmService, keyEncryptionService, Clock.systemUTC());
	}

	RealmSmtpService(
			RealmSmtpSettingsRepository repository,
			RealmService realmService,
			KeyEncryptionService keyEncryptionService,
			Clock clock
	) {
		this.repository = repository;
		this.realmService = realmService;
		this.keyEncryptionService = keyEncryptionService;
		this.clock = clock;
	}

	public Optional<RealmSmtpSettings> findByRealmId(UUID realmId) {
		requireRealmId(realmId);
		return this.repository.findByRealmId(realmId);
	}

	public RealmSmtpSettings getOrDefaults(UUID realmId) {
		requireRealmId(realmId);
		return this.repository.findByRealmId(realmId)
				.orElseGet(() -> RealmSmtpSettings.defaults(realmId));
	}

	@Transactional
	public RealmSmtpSettings saveSettings(
			UUID realmId,
			boolean enabled,
			String host,
			int port,
			String username,
			String rawPassword,
			String fromAddress,
			String fromName,
			boolean starttlsEnabled,
			boolean sslEnabled
	) {
		requireRealmId(realmId);
		this.realmService.getById(realmId);

		String normalizedHost = trimToNull(host);
		String normalizedUsername = trimToNull(username);
		String normalizedFromAddress = trimToNull(fromAddress);
		String normalizedFromName = trimToNull(fromName);

		if (port < RealmSmtpSettings.MIN_PORT || port > RealmSmtpSettings.MAX_PORT) {
			throw new IllegalArgumentException(
					"SMTP port must be between " + RealmSmtpSettings.MIN_PORT + " and " + RealmSmtpSettings.MAX_PORT);
		}
		if (enabled) {
			if (normalizedHost == null) {
				throw new IllegalArgumentException("SMTP host is required when email is enabled");
			}
			if (normalizedFromAddress == null || !isValidEmail(normalizedFromAddress)) {
				throw new IllegalArgumentException("A valid from email address is required when email is enabled");
			}
		}
		else if (normalizedFromAddress != null && !isValidEmail(normalizedFromAddress)) {
			throw new IllegalArgumentException("From email address must be valid");
		}

		Optional<RealmSmtpSettings> existingOpt = this.repository.findByRealmId(realmId);
		String normalizedPassword = rawPassword != null ? rawPassword.trim() : null;
		String encryptedPassword;
		if (normalizedPassword != null && !normalizedPassword.isEmpty()) {
			encryptedPassword = this.keyEncryptionService.encrypt(normalizedPassword);
		}
		else {
			encryptedPassword = existingOpt.map(RealmSmtpSettings::encryptedPassword).orElse(null);
		}

		RealmSmtpSettings toSave = new RealmSmtpSettings(
				realmId,
				enabled,
				normalizedHost,
				port,
				normalizedUsername,
				encryptedPassword,
				normalizedFromAddress,
				normalizedFromName,
				starttlsEnabled,
				sslEnabled,
				now()
		);
		return this.repository.save(toSave);
	}

	public Optional<String> decryptPassword(RealmSmtpSettings settings) {
		if (settings == null || !settings.hasPassword()) {
			return Optional.empty();
		}
		return Optional.of(this.keyEncryptionService.decrypt(settings.encryptedPassword()));
	}

	public static boolean isValidEmail(String email) {
		if (email == null) {
			return false;
		}
		String trimmed = email.trim();
		return !trimmed.isEmpty()
				&& trimmed.length() <= MAX_EMAIL_LENGTH
				&& EMAIL_PATTERN.matcher(trimmed).matches();
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static String trimToNull(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

}
