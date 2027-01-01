package com.yigitucun.warden.organization.infrastructure;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(OrganizationRuntimeHints.class)
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(WardenDnsProperties.class)
public class OrganizationDnsConfiguration {
}
