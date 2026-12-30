package com.yigitucun.warden.credential.infrastructure;

import java.util.Map;

import com.yigitucun.warden.credential.application.ImportedPasswordHashValidator;
import com.yigitucun.warden.credential.application.Sha256SecretPasswordEncoder;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(WardenArgon2Properties.class)
public class PasswordEncoderConfiguration {

	public static final String ARGON2_ENCODING_ID = "argon2";
	private static final String ARGON2_PREFIX = "{" + ARGON2_ENCODING_ID + "}";

	@Bean
	Argon2Bulkhead argon2Bulkhead(
			WardenArgon2Properties properties,
			ObjectProvider<MeterRegistry> meterRegistryProvider
	) {
		return new Argon2Bulkhead(
				properties.resolveMaxConcurrency(),
				properties.getAcquireTimeoutMs(),
				meterRegistryProvider.getIfAvailable()
		);
	}

	@Bean
	PasswordEncoder passwordEncoder(Argon2Bulkhead argon2Bulkhead) {
		Argon2BulkheadPasswordEncoder argon2Encoder = new Argon2BulkheadPasswordEncoder(
				Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(),
				argon2Bulkhead
		);
		Map<String, PasswordEncoder> encoders = Map.of(
				ARGON2_ENCODING_ID, argon2Encoder,
				Sha256SecretPasswordEncoder.ENCODING_ID, new Sha256SecretPasswordEncoder()
		);
		ImportedPasswordHashFallbackEncoder fallbackEncoder = new ImportedPasswordHashFallbackEncoder(argon2Encoder);
		DelegatingPasswordEncoder delegating = new WardenDelegatingPasswordEncoder(ARGON2_ENCODING_ID, encoders, fallbackEncoder);
		// Backward compatibility for legacy unprefixed $argon2id$ hashes and imported BCrypt / PBKDF2 hashes.
		delegating.setDefaultPasswordEncoderForMatches(fallbackEncoder);
		return delegating;
	}

	private static final class WardenDelegatingPasswordEncoder extends DelegatingPasswordEncoder {

		private final ImportedPasswordHashFallbackEncoder fallbackEncoder;

		private WardenDelegatingPasswordEncoder(
				String idForEncode,
				Map<String, PasswordEncoder> idToPasswordEncoder,
				ImportedPasswordHashFallbackEncoder fallbackEncoder
		) {
			super(idForEncode, idToPasswordEncoder);
			this.fallbackEncoder = fallbackEncoder;
		}

		@Override
		protected boolean upgradeEncodingNonNull(String prefixEncodedPassword) {
			// Never trigger re-encoding on {sha256} high-entropy client secrets.
			if (prefixEncodedPassword.startsWith(Sha256SecretPasswordEncoder.PREFIX)) {
				return false;
			}
			// Check prefixed {argon2}$argon2id$... hashes for weaker parameters.
			if (prefixEncodedPassword.startsWith(ARGON2_PREFIX)) {
				String phc = prefixEncodedPassword.substring(ARGON2_PREFIX.length());
				ImportedPasswordHashValidator.ParsedHash parsed = ImportedPasswordHashValidator.parseOrNull(phc);
				return parsed != null && parsed.isWeakerThanNativeArgon2();
			}
			// Any other {...} prefix is unknown/unsupported; never trigger automatic upgrade.
			if (prefixEncodedPassword.startsWith("{")) {
				return false;
			}
			// Unprefixed BCrypt / PBKDF2 / weaker-param Argon2id hashes lazily upgrade to native Warden Argon2id.
			return this.fallbackEncoder.upgradeEncoding(prefixEncodedPassword);
		}

	}

}
