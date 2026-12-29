package com.yigitucun.warden.realm.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.SubFormat;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RealmQueryRepository {

	private final JdbcClient jdbcClient;

	public RealmQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<Realm> search(String searchQuery, int limit) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT id, name, display_name, enabled,
					       password_min_length, password_require_uppercase, password_require_lowercase,
					       password_require_digit, password_require_special,
					       brute_force_enabled, max_login_failures, lockout_duration_seconds,
					       registration_enabled, email_verification_required, password_reset_enabled,
					       mfa_required, passkeys_enabled, require_non_verifiable_callback_confirmation,
					       email_mfa_enabled, email_mfa_code_length, email_mfa_code_lifetime_minutes,
					       mfa_policy, sub_format, access_mode, allowlist_enabled,
					       created_at, updated_at
					FROM realms
					WHERE LOWER(name) LIKE :pattern ESCAPE '\\'
					   OR LOWER(COALESCE(display_name, '')) LIKE :pattern ESCAPE '\\'
					ORDER BY name ASC, id ASC
					LIMIT :limit
					""")
					.param("pattern", pattern)
					.param("limit", limit)
					.query(this::mapRealmRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, name, display_name, enabled,
				       password_min_length, password_require_uppercase, password_require_lowercase,
				       password_require_digit, password_require_special,
				       brute_force_enabled, max_login_failures, lockout_duration_seconds,
				       registration_enabled, email_verification_required, password_reset_enabled,
				       mfa_required, passkeys_enabled, require_non_verifiable_callback_confirmation,
				       email_mfa_enabled, email_mfa_code_length, email_mfa_code_lifetime_minutes,
				       mfa_policy, sub_format, access_mode, allowlist_enabled,
				       created_at, updated_at
				FROM realms
				ORDER BY name ASC, id ASC
				LIMIT :limit
				""")
				.param("limit", limit)
				.query(this::mapRealmRow)
				.list();
	}

	private Realm mapRealmRow(ResultSet rs, int rowNum) throws SQLException {
		return new Realm(
				rs.getObject("id", UUID.class),
				rs.getString("name"),
				rs.getString("display_name"),
				rs.getBoolean("enabled"),
				rs.getInt("password_min_length"),
				rs.getBoolean("password_require_uppercase"),
				rs.getBoolean("password_require_lowercase"),
				rs.getBoolean("password_require_digit"),
				rs.getBoolean("password_require_special"),
				rs.getBoolean("brute_force_enabled"),
				rs.getInt("max_login_failures"),
				rs.getInt("lockout_duration_seconds"),
				rs.getBoolean("registration_enabled"),
				rs.getBoolean("email_verification_required"),
				rs.getBoolean("password_reset_enabled"),
				rs.getBoolean("mfa_required"),
				rs.getBoolean("passkeys_enabled"),
				rs.getBoolean("require_non_verifiable_callback_confirmation"),
				rs.getBoolean("email_mfa_enabled"),
				rs.getInt("email_mfa_code_length"),
				rs.getInt("email_mfa_code_lifetime_minutes"),
				MfaPolicy.parse(rs.getString("mfa_policy")),
				SubFormat.parse(rs.getString("sub_format")),
				AccessMode.parse(rs.getString("access_mode")),
				rs.getBoolean("allowlist_enabled"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

	private static String toLikePattern(String searchQuery) {
		if (searchQuery == null || searchQuery.isBlank()) {
			return null;
		}
		String escaped = searchQuery.trim().toLowerCase(Locale.ROOT)
				.replace("\\", "\\\\")
				.replace("%", "\\%")
				.replace("_", "\\_");
		return "%" + escaped + "%";
	}

}
