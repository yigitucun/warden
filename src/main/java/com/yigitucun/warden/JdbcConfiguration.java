package com.yigitucun.warden;

import java.util.Locale;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.jdbc.core.dialect.JdbcDialect;
import org.springframework.data.jdbc.core.dialect.JdbcPostgresDialect;
import org.springframework.data.relational.core.mapping.NamingStrategy;
import org.springframework.data.relational.core.mapping.RelationalPersistentProperty;
import org.springframework.data.util.ParsingUtils;

@Configuration(proxyBeanMethods = false)
class JdbcConfiguration {

	@Bean
	JdbcDialect jdbcDialect() {
		return JdbcPostgresDialect.INSTANCE;
	}

	@Bean
	NamingStrategy namingStrategy() {
		return new NamingStrategy() {

			@Override
			public String getTableName(Class<?> type) {
				return toSnakeCase(type.getSimpleName());
			}

			@Override
			public String getColumnName(RelationalPersistentProperty property) {
				return toSnakeCase(property.getName());
			}

		};
	}

	private static String toSnakeCase(String input) {
		return String.join("_", ParsingUtils.splitCamelCase(input)).toLowerCase(Locale.ROOT);
	}

}
