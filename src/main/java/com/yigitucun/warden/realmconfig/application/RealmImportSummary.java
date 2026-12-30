package com.yigitucun.warden.realmconfig.application;

import java.util.UUID;

public record RealmImportSummary(
		UUID realmId,
		String realmSlug,
		RealmImportStrategy strategy,
		int createdCount,
		int updatedCount,
		int skippedCount
) {

	public int totalProcessed() {
		return this.createdCount + this.updatedCount + this.skippedCount;
	}

}
