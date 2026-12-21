package com.yigitucun.warden.webhook.application;

import com.yigitucun.warden.audit.application.AuditLogRecordedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Listens synchronously inside the same database transaction as {@code AuditLogService.record}
 * so webhook outbox rows commit or roll back atomically with the originating domain operation.
 */
@Component
public class WebhookAuditEventListener {

	private final WebhookDeliveryService deliveryService;

	public WebhookAuditEventListener(WebhookDeliveryService deliveryService) {
		this.deliveryService = deliveryService;
	}

	@EventListener
	public void onAuditLogRecorded(AuditLogRecordedEvent event) {
		if (event != null && event.auditLog() != null) {
			this.deliveryService.enqueueForAuditLog(event.auditLog());
		}
	}

}
