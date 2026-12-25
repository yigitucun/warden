package com.yigitucun.warden.client.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("oauth2_client_credentials")
public record OAuth2ClientCredential(
		@Id UUID id,
		UUID realmId,
		UUID registeredClientId,
		OAuth2ClientCredentialType credentialType,
		String label,
		String secretHash,
		String secretPrefix,
		String publicJwkJson,
		String jwkKid,
		String certPem,
		String certThumbprintSha256,
		String certSubjectDn,
		Instant expiresAt,
		Instant revokedAt,
		Instant createdAt,
		String createdBy
) {

	@PersistenceCreator
	public OAuth2ClientCredential {
	}

	public static OAuth2ClientCredential clientSecret(
			UUID realmId,
			UUID registeredClientId,
			String label,
			String secretHash,
			String secretPrefix,
			Instant expiresAt,
			Instant createdAt,
			String createdBy
	) {
		return new OAuth2ClientCredential(
				null,
				realmId,
				registeredClientId,
				OAuth2ClientCredentialType.CLIENT_SECRET,
				label,
				secretHash,
				secretPrefix,
				null,
				null,
				null,
				null,
				null,
				expiresAt,
				null,
				createdAt,
				createdBy
		);
	}

	public static OAuth2ClientCredential publicKeyJwk(
			UUID realmId,
			UUID registeredClientId,
			String label,
			String publicJwkJson,
			String jwkKid,
			Instant expiresAt,
			Instant createdAt,
			String createdBy
	) {
		return new OAuth2ClientCredential(
				null,
				realmId,
				registeredClientId,
				OAuth2ClientCredentialType.PUBLIC_KEY_JWK,
				label,
				null,
				null,
				publicJwkJson,
				jwkKid,
				null,
				null,
				null,
				expiresAt,
				null,
				createdAt,
				createdBy
		);
	}

	public static OAuth2ClientCredential x509Certificate(
			UUID realmId,
			UUID registeredClientId,
			String label,
			String certPem,
			String certThumbprintSha256,
			String certSubjectDn,
			Instant expiresAt,
			Instant createdAt,
			String createdBy
	) {
		return new OAuth2ClientCredential(
				null,
				realmId,
				registeredClientId,
				OAuth2ClientCredentialType.X509_CERT,
				label,
				null,
				null,
				null,
				null,
				certPem,
				certThumbprintSha256,
				certSubjectDn,
				expiresAt,
				null,
				createdAt,
				createdBy
		);
	}

	public boolean isRevoked() {
		return this.revokedAt != null;
	}

	public boolean isExpired(Instant now) {
		return this.expiresAt != null && !now.isBefore(this.expiresAt);
	}

	public boolean isActive(Instant now) {
		return !isRevoked() && !isExpired(now);
	}

	public OAuth2ClientCredential withRevokedAt(Instant revokedAt) {
		return new OAuth2ClientCredential(
				this.id,
				this.realmId,
				this.registeredClientId,
				this.credentialType,
				this.label,
				this.secretHash,
				this.secretPrefix,
				this.publicJwkJson,
				this.jwkKid,
				this.certPem,
				this.certThumbprintSha256,
				this.certSubjectDn,
				this.expiresAt,
				revokedAt,
				this.createdAt,
				this.createdBy
		);
	}

	@Override
	public String toString() {
		return "OAuth2ClientCredential[id=" + id
				+ ", realmId=" + realmId
				+ ", registeredClientId=" + registeredClientId
				+ ", credentialType=" + credentialType
				+ ", label=" + label
				+ ", secretHash=" + (secretHash != null ? "[REDACTED]" : "null")
				+ ", secretPrefix=" + secretPrefix
				+ ", jwkKid=" + jwkKid
				+ ", certThumbprintSha256=" + certThumbprintSha256
				+ ", expiresAt=" + expiresAt
				+ ", revokedAt=" + revokedAt
				+ ", createdAt=" + createdAt
				+ ", createdBy=" + createdBy
				+ "]";
	}

}
