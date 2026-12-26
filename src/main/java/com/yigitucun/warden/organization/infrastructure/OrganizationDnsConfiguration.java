package com.yigitucun.warden.organization.infrastructure;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(WardenDnsProperties.class)
public class OrganizationDnsConfiguration {
}
