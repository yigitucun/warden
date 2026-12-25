package com.yigitucun.warden.oauth2.infrastructure;

import java.util.List;

import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * {@link PasswordEncoder} adapter used exclusively by
 * {@code ClientSecretAuthenticationProvider} to verify a presented client secret
 * against all active (non-revoked, non-expired) hashed secrets for a client during
 * zero-downtime secret rotation.
 */
public final class ClientSecretMultiHashPasswordEncoder implements PasswordEncoder {

	public static final String PREFIX = "{warden-multi}";

	private final PasswordEncoder delegate;

	public ClientSecretMultiHashPasswordEncoder(PasswordEncoder delegate) {
		this.delegate = delegate;
	}

	public static String encodeMulti(List<String> secretHashes) {
		if (secretHashes == null || secretHashes.isEmpty()) {
			return PREFIX;
		}
		return PREFIX + String.join("\n", secretHashes);
	}

	@Override
	public String encode(CharSequence rawPassword) {
		return this.delegate.encode(rawPassword);
	}

	@Override
	public boolean matches(CharSequence rawPassword, String encodedPassword) {
		if (rawPassword == null || rawPassword.isEmpty() || encodedPassword == null || encodedPassword.isEmpty()) {
			return false;
		}
		if (!encodedPassword.startsWith(PREFIX)) {
			return this.delegate.matches(rawPassword, encodedPassword);
		}
		String payload = encodedPassword.substring(PREFIX.length());
		if (payload.isEmpty()) {
			return false;
		}
		boolean matched = false;
		for (String candidateHash : payload.split("\n")) {
			if (!candidateHash.isBlank() && this.delegate.matches(rawPassword, candidateHash)) {
				matched = true;
			}
		}
		return matched;
	}

	@Override
	public boolean upgradeEncoding(String encodedPassword) {
		// Prevent Spring Authorization Server from calling RegisteredClientRepository.save().
		return false;
	}

}
