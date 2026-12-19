package com.yigitucun.warden.audit.infrastructure;

import java.util.UUID;

import com.yigitucun.warden.audit.domain.AuditLog;
import org.springframework.data.repository.CrudRepository;

public interface AuditLogRepository extends CrudRepository<AuditLog, UUID> {
}
