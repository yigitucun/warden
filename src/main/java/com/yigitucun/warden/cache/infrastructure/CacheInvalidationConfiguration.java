package com.yigitucun.warden.cache.infrastructure;

import com.yigitucun.warden.cache.application.CacheInvalidationService;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.jdbc.autoconfigure.JdbcConnectionDetails;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(PgCacheInvalidationProperties.class)
public class CacheInvalidationConfiguration {

	@Bean
	public CacheInvalidationService cacheInvalidationService(
			JdbcClient jdbcClient,
			PgCacheInvalidationProperties properties
	) {
		return new CacheInvalidationService(jdbcClient, properties.isEnabled());
	}

	@Bean
	public PgCacheInvalidationListener pgCacheInvalidationListener(
			JdbcConnectionDetails connectionDetails,
			CacheInvalidationService cacheInvalidationService,
			PgCacheInvalidationProperties properties,
			ObjectProvider<MeterRegistry> meterRegistryProvider
	) {
		return new PgCacheInvalidationListener(
				connectionDetails.getJdbcUrl(),
				connectionDetails.getUsername(),
				connectionDetails.getPassword(),
				cacheInvalidationService,
				properties.isEnabled(),
				meterRegistryProvider.getIfAvailable()
		);
	}

	@Bean
	public PgCacheInvalidationHealthIndicator pgCacheInvalidationHealthIndicator(
			PgCacheInvalidationListener listener
	) {
		return new PgCacheInvalidationHealthIndicator(listener);
	}

}
