package com.yigitucun.warden.userimport.application;

import java.util.List;

public record BulkUserImportResult(
		boolean dryRun,
		BulkImportFormat format,
		BulkImportConflictMode conflictMode,
		int total,
		int created,
		int updated,
		int skipped,
		int failed,
		List<BulkUserImportError> errors
) {

	public BulkUserImportResult {
		errors = errors == null ? List.of() : List.copyOf(errors);
	}

	public boolean hasChanges() {
		return !this.dryRun && (this.created > 0 || this.updated > 0);
	}

	public String auditDetails() {
		return "format=" + this.format
				+ ", conflictMode=" + this.conflictMode
				+ ", total=" + this.total
				+ ", created=" + this.created
				+ ", updated=" + this.updated
				+ ", skipped=" + this.skipped
				+ ", failed=" + this.failed;
	}

}
