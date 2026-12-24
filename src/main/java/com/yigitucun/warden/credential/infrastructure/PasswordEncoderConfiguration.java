package com.yigitucun.warden.credential.infrastructure;

import java.util.Map;

import com.yigitucun.warden.credential.application.Sha256SecretPasswordEncoder;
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

	@Bean
	Argon2Bulkhead argon2Bulkhead(WardenArgon2Properties properties) {
		return new Argon2Bulkhead(properties.resolveMaxConcurrency(), properties.getAcquireTimeoutMs());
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
		DelegatingPasswordEncoder delegating = new WardenDelegatingPasswordEncoder(ARGON2_ENCODING_ID, encoders);
		// Backward compatibility for existing unprefixed $argon2id$ hashes created prior to v0.6.0.
		delegating.setDefaultPasswordEncoderForMatches(argon2Encoder);
		return delegating;
	}

	private static final class WardenDelegatingPasswordEncoder extends DelegatingPasswordEncoder {

		private WardenDelegatingPasswordEncoder(String idForEncode, Map<String, PasswordEncoder> idToPasswordEncoder) {
			super(idForEncode, idToPasswordEncoder);
		}

		@Override
		protected boolean upgradeEncodingNonNull(String prefixEncodedPassword) {
			// Do not trigger automatic re-encoding on {sha256} high-entropy client secrets
			// or legacy unprefixed $argon2id$ hashes.
			if (prefixEncodedPassword.startsWith(Sha256SecretPasswordEncoder.PREFIX)
					|| prefixEncodedPassword.startsWith("$argon2id$")) {
				return false;
			}
			return super.upgradeEncodingNonNull(prefixEncodedPassword);
		}

	}

}
