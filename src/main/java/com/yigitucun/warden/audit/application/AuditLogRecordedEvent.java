package com.yigitucun.warden.audit.application;

import com.yigitucun.warden.audit.domain.AuditLog;

public record AuditLogRecordedEvent(AuditLog auditLog) {
}
