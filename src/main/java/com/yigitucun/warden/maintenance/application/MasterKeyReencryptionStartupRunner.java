package com.yigitucun.warden.maintenance.application;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Opt-in startup runner that executes an idempotent master key re-encryption pass across
 * long-lived encrypted tables when {@code WARDEN_SECURITY_MASTER_KEY_REENCRYPT_ON_STARTUP=true}.
 */
@Component
@Order(Ordered.LOWEST_PRECEDENCE - 10)
public class MasterKeyReencryptionStartupRunner implements ApplicationRunner {

	private final MasterKeyReencryptionService reencryptionService;
	private final boolean enabled;

	@Autowired
	public MasterKeyReencryptionStartupRunner(
			MasterKeyReencryptionService reencryptionService,
			@Value("${warden.security.master-key-reencrypt-on-startup:false}") boolean enabled
	) {
		this.reencryptionService = reencryptionService;
		this.enabled = enabled;
	}

	@Override
	public void run(ApplicationArguments args) {
		if (!this.enabled) {
			return;
		}
		this.reencryptionService.reencryptAll();
	}

}
