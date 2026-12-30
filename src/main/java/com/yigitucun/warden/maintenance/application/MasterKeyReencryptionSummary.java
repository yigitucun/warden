package com.yigitucun.warden.maintenance.application;

import java.util.List;

/**
 * Structured summary of an idempotent master key re-encryption pass across all 6 long-lived
 * encrypted tables. Contains only aggregate counts and key identifiers (never secrets or ciphertexts).
 */
public record MasterKeyReencryptionSummary(
		String activeKeyId,
		TableReencryptionSummary jwkKeys,
		TableReencryptionSummary realmSmtpSettings,
		TableReencryptionSummary userTotpCredentials,
		TableReencryptionSummary realmIdentityProviders,
		TableReencryptionSummary realmWebhooks,
		TableReencryptionSummary realmAttackProtection
) {

	public List<TableReencryptionSummary> tables() {
		return List.of(
				this.jwkKeys,
				this.realmSmtpSettings,
				this.userTotpCredentials,
				this.realmIdentityProviders,
				this.realmWebhooks,
				this.realmAttackProtection
		);
	}

	public long totalScanned() {
		return tables().stream().mapToLong(TableReencryptionSummary::scanned).sum();
	}

	public long totalReencrypted() {
		return tables().stream().mapToLong(TableReencryptionSummary::reencrypted).sum();
	}

	public long totalAlreadyCurrent() {
		return tables().stream().mapToLong(TableReencryptionSummary::alreadyCurrent).sum();
	}

	public long totalSkippedConcurrent() {
		return tables().stream().mapToLong(TableReencryptionSummary::skippedConcurrent).sum();
	}

	public record TableReencryptionSummary(
			String tableName,
			long scanned,
			long reencrypted,
			long alreadyCurrent,
			long skippedConcurrent
	) {
	}

}
