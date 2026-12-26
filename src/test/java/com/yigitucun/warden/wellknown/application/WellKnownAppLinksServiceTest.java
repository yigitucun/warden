package com.yigitucun.warden.wellknown.application;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AndroidAssetLink;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AppleAppSiteAssociation;
import com.yigitucun.warden.wellknown.infrastructure.WellKnownAppLinksQueryRepository;
import com.yigitucun.warden.wellknown.infrastructure.WellKnownAppLinksQueryRepository.AndroidAppLinkRow;
import com.yigitucun.warden.wellknown.infrastructure.WellKnownAppLinksQueryRepository.IosAppLinkRow;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class WellKnownAppLinksServiceTest {

	private static final int MAX_PAYLOAD_BYTES = 128 * 1024;
	private static final Pattern UUID_PATTERN = Pattern.compile(
			"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

	private static final String FP_1_LOWER = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
	private static final String FP_1_UPPER = FP_1_LOWER.toUpperCase(Locale.ROOT);
	private static final String FP_2_LOWER = "11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00";
	private static final String FP_2_UPPER = FP_2_LOWER.toUpperCase(Locale.ROOT);
	private static final String FP_3_UPPER = "FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00";

	private WellKnownAppLinksQueryRepository queryRepository;
	private WellKnownAppLinksService service;
	private JsonMapper jsonMapper;

	@BeforeEach
	void setUp() {
		this.queryRepository = mock(WellKnownAppLinksQueryRepository.class);
		this.service = new WellKnownAppLinksService(this.queryRepository);
		this.jsonMapper = JsonMapper.builder().build();
	}

	@Test
	void buildAppleAppSiteAssociationOmitsWebcredentialsWhenEmpty() {
		when(this.queryRepository.findEnabledIosAppLinks()).thenReturn(List.of());

		AppleAppSiteAssociation result = this.service.buildAppleAppSiteAssociation();
		String json = this.jsonMapper.writeValueAsString(result);
		JsonNode node = this.jsonMapper.readTree(json);

		assertThat(json).isEqualTo("{\"applinks\":{\"details\":[]}}");
		assertThat(node.has("webcredentials")).isFalse();
		assertThat(node.get("applinks").get("details")).isEmpty();
	}

	@Test
	void buildAppleAppSiteAssociationDeduplicatesAndIncludesWebcredentials() {
		when(this.queryRepository.findEnabledIosAppLinks()).thenReturn(List.of(
				new IosAppLinkRow("TEAM111111", "com.example.alpha"),
				new IosAppLinkRow("TEAM222222", "com.example.beta"),
				new IosAppLinkRow(" TEAM111111 ", " com.example.alpha "),
				new IosAppLinkRow("   ", "com.example.ignored"),
				new IosAppLinkRow("TEAM333333", null)
		));

		AppleAppSiteAssociation result = this.service.buildAppleAppSiteAssociation();
		String json = this.jsonMapper.writeValueAsString(result);
		JsonNode node = this.jsonMapper.readTree(json);

		assertThat(json).isEqualTo(
				"{\"applinks\":{\"details\":[{\"appIDs\":[\"TEAM111111.com.example.alpha\",\"TEAM222222.com.example.beta\"],"
						+ "\"components\":[{\"/\":\"/realms/*\"}]}]},"
						+ "\"webcredentials\":{\"apps\":[\"TEAM111111.com.example.alpha\",\"TEAM222222.com.example.beta\"]}}"
		);
		assertThat(node.has("webcredentials")).isTrue();
		assertNoSecretsOrInternalIds(json);
		assertThat(json.getBytes(StandardCharsets.UTF_8).length).isLessThan(MAX_PAYLOAD_BYTES);
	}

	@Test
	void buildAndroidAssetLinksReturnsEmptyArrayWhenNoneConfigured() {
		when(this.queryRepository.findEnabledAndroidAppLinks()).thenReturn(List.of());

		List<AndroidAssetLink> result = this.service.buildAndroidAssetLinks();
		String json = this.jsonMapper.writeValueAsString(result);

		assertThat(result).isEmpty();
		assertThat(json).isEqualTo("[]");
	}

	@Test
	void buildAndroidAssetLinksNormalizesMergesAndDeduplicatesFingerprintsPerPackage() {
		when(this.queryRepository.findEnabledAndroidAppLinks()).thenReturn(List.of(
				new AndroidAppLinkRow("com.example.alpha", FP_1_LOWER + "\n" + FP_2_LOWER),
				new AndroidAppLinkRow("com.example.alpha", FP_1_UPPER + "\n" + FP_3_UPPER),
				new AndroidAppLinkRow("com.example.beta", " " + FP_2_LOWER + "\n\n"),
				new AndroidAppLinkRow("   ", FP_3_UPPER),
				new AndroidAppLinkRow("com.example.empty", "   \n  ")
		));

		List<AndroidAssetLink> result = this.service.buildAndroidAssetLinks();
		String json = this.jsonMapper.writeValueAsString(result);

		assertThat(result).hasSize(2);
		assertThat(json).isEqualTo(
				"[{\"relation\":[\"delegate_permission/common.handle_all_urls\"],"
						+ "\"target\":{\"namespace\":\"android_app\",\"package_name\":\"com.example.alpha\","
						+ "\"sha256_cert_fingerprints\":[\"" + FP_1_UPPER + "\",\"" + FP_2_UPPER + "\",\"" + FP_3_UPPER + "\"]}},"
						+ "{\"relation\":[\"delegate_permission/common.handle_all_urls\"],"
						+ "\"target\":{\"namespace\":\"android_app\",\"package_name\":\"com.example.beta\","
						+ "\"sha256_cert_fingerprints\":[\"" + FP_2_UPPER + "\"]}}]"
		);
		assertNoSecretsOrInternalIds(json);
		assertThat(json.getBytes(StandardCharsets.UTF_8).length).isLessThan(MAX_PAYLOAD_BYTES);
	}

	@Test
	void payloadsStayCompactUnder128KbForDozensOfClients() {
		List<IosAppLinkRow> iosRows = new ArrayList<>();
		List<AndroidAppLinkRow> androidRows = new ArrayList<>();
		for (int i = 0; i < 50; i++) {
			iosRows.add(new IosAppLinkRow("TEAM0000" + String.format("%02d", i), "com.example.mobile.app" + i));
			androidRows.add(new AndroidAppLinkRow("com.example.mobile.app" + i, FP_1_UPPER + "\n" + FP_2_UPPER));
		}
		when(this.queryRepository.findEnabledIosAppLinks()).thenReturn(iosRows);
		when(this.queryRepository.findEnabledAndroidAppLinks()).thenReturn(androidRows);

		String appleJson = this.jsonMapper.writeValueAsString(this.service.buildAppleAppSiteAssociation());
		String androidJson = this.jsonMapper.writeValueAsString(this.service.buildAndroidAssetLinks());

		assertThat(appleJson.getBytes(StandardCharsets.UTF_8).length).isLessThan(MAX_PAYLOAD_BYTES);
		assertThat(androidJson.getBytes(StandardCharsets.UTF_8).length).isLessThan(MAX_PAYLOAD_BYTES);
		assertNoSecretsOrInternalIds(appleJson);
		assertNoSecretsOrInternalIds(androidJson);
	}

	private static void assertNoSecretsOrInternalIds(String json) {
		assertThat(json)
				.doesNotContainIgnoringCase("secret")
				.doesNotContainIgnoringCase("password")
				.doesNotContainIgnoringCase("realmId")
				.doesNotContainIgnoringCase("realm_id")
				.doesNotContainIgnoringCase("clientId")
				.doesNotContainIgnoringCase("client_id");
		assertThat(UUID_PATTERN.matcher(json).find()).isFalse();
	}

}
