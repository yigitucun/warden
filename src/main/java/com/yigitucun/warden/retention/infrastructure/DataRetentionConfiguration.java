package com.yigitucun.warden.retention.infrastructure;

import com.yigitucun.warden.retention.application.DataRetentionProperties;
import com.yigitucun.warden.retention.application.DataRetentionService;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(DataRetentionProperties.class)
public class DataRetentionConfiguration {

	@Bean
	public DataRetentionWorker dataRetentionWorker(
			DataRetentionService retentionService,
			DataRetentionProperties properties
	) {
		return new DataRetentionWorker(retentionService, properties);
	}

}
