package com.yigitucun.warden.webhook.application;

import com.yigitucun.warden.webhook.domain.RealmWebhook;

public record WebhookWithSecret(RealmWebhook webhook, String rawSecret) {
}
