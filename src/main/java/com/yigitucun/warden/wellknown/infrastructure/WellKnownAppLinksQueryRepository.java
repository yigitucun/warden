package com.yigitucun.warden.wellknown.infrastructure;

import java.util.List;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class WellKnownAppLinksQueryRepository {

	private final JdbcClient jdbcClient;

	public WellKnownAppLinksQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public record IosAppLinkRow(String iosTeamId, String iosBundleId) {
	}

	public record AndroidAppLinkRow(String androidPackageName, String androidSha256Fingerprints) {
	}

	public List<IosAppLinkRow> findEnabledIosAppLinks() {
		return this.jdbcClient.sql("""
				SELECT DISTINCT c.ios_team_id, c.ios_bundle_id
				FROM oauth2_clients c
				JOIN realms r ON r.id = c.realm_id
				WHERE r.enabled = TRUE
				  AND c.enabled = TRUE
				  AND c.ios_team_id IS NOT NULL
				  AND btrim(c.ios_team_id) <> ''
				  AND c.ios_bundle_id IS NOT NULL
				  AND btrim(c.ios_bundle_id) <> ''
				ORDER BY c.ios_team_id, c.ios_bundle_id
				""")
				.query((rs, rowNum) -> new IosAppLinkRow(
						rs.getString("ios_team_id"),
						rs.getString("ios_bundle_id")
				))
				.list();
	}

	public List<AndroidAppLinkRow> findEnabledAndroidAppLinks() {
		return this.jdbcClient.sql("""
				SELECT c.android_package_name, c.android_sha256_fingerprints
				FROM oauth2_clients c
				JOIN realms r ON r.id = c.realm_id
				WHERE r.enabled = TRUE
				  AND c.enabled = TRUE
				  AND c.android_package_name IS NOT NULL
				  AND btrim(c.android_package_name) <> ''
				  AND c.android_sha256_fingerprints IS NOT NULL
				  AND btrim(c.android_sha256_fingerprints) <> ''
				ORDER BY c.android_package_name
				""")
				.query((rs, rowNum) -> new AndroidAppLinkRow(
						rs.getString("android_package_name"),
						rs.getString("android_sha256_fingerprints")
				))
				.list();
	}

}
