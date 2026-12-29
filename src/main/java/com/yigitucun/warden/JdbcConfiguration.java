package com.yigitucun.warden;

import java.util.List;
import java.util.Locale;

import org.postgresql.util.PGobject;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.data.convert.ReadingConverter;
import org.springframework.data.jdbc.core.convert.JdbcCustomConversions;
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
	JdbcCustomConversions jdbcCustomConversions() {
		return new JdbcCustomConversions(List.of(new PgObjectToStringConverter()));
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

	@ReadingConverter
	static final class PgObjectToStringConverter implements Converter<PGobject, String> {

		@Override
		public String convert(PGobject source) {
			return source.getValue();
		}

	}

}
