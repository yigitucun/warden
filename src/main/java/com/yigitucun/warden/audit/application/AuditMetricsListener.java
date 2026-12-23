package com.yigitucun.warden.audit.application;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

@Component
public class AuditMetricsListener {

	private final MeterRegistry meterRegistry;

	public AuditMetricsListener(MeterRegistry meterRegistry) {
		this.meterRegistry = meterRegistry;
	}

	@TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
	public void onAuditLogRecorded(AuditLogRecordedEvent event) {
		if (event == null || event.auditLog() == null || event.auditLog().action() == null) {
			return;
		}
		Counter.builder("warden.audit.events")
				.description("Total security and administrative audit events recorded by Warden")
				.tag("action", event.auditLog().action())
				.register(this.meterRegistry)
				.increment();
	}

}
