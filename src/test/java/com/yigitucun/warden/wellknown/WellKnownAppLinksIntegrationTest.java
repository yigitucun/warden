package com.yigitucun.warden.wellknown;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.wellknown.infrastructure.WellKnownAppLinksQueryRepository;
import com.yigitucun.warden.wellknown.infrastructure.WellKnownAppLinksQueryRepository.AndroidAppLinkRow;
import com.yigitucun.warden.wellknown.infrastructure.WellKnownAppLinksQueryRepository.IosAppLinkRow;
import com.yigitucun.warden.wellknown.web.WellKnownAppLinksController;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class WellKnownAppLinksIntegrationTest extends AbstractIntegrationTest {

	private static final int MAX_PAYLOAD_BYTES = 128 * 1024;
	private static final String FP_A = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
	private static final String FP_B = "11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00";
	private static final String FP_DISABLED_CLIENT = "de:ad:be:ef:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb";
	private static final String FP_DISABLED_REALM = "ca:fe:ba:be:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb";

	@Autowired
	private RealmService realmService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private WellKnownAppLinksQueryRepository queryRepository;

	@Autowired
	private WellKnownAppLinksController controller;

	private MockMvc mockMvc;

	private String suffix;
	private Realm enabledRealmOne;
	private Realm enabledRealmTwo;
	private Realm disabledRealm;
	private String sharedAndroidPackage;
	private String disabledClientPackage;
	private String disabledRealmPackage;
	private String iosBundleOne;
	private String iosBundleTwo;
	private String disabledClientBundle;
	private String disabledRealmBundle;

	@BeforeEach
	void setUp() {
		this.mockMvc = MockMvcBuilders.standaloneSetup(this.controller).build();
		this.suffix = UUID.randomUUID().toString().replace("-", "").substring(0, 8);
		this.enabledRealmOne = this.realmService.create("wk-one-" + this.suffix, "Well-Known One");
		this.enabledRealmTwo = this.realmService.create("wk-two-" + this.suffix, "Well-Known Two");
		this.disabledRealm = this.realmService.create("wk-off-" + this.suffix, "Well-Known Off");

		this.sharedAndroidPackage = "com.warden.wk" + this.suffix + ".shared";
		this.disabledClientPackage = "com.warden.wk" + this.suffix + ".clientoff";
		this.disabledRealmPackage = "com.warden.wk" + this.suffix + ".realmoff";
		this.iosBundleOne = "com.warden.wk" + this.suffix + ".one";
		this.iosBundleTwo = "com.warden.wk" + this.suffix + ".two";
		this.disabledClientBundle = "com.warden.wk" + this.suffix + ".clientoff";
		this.disabledRealmBundle = "com.warden.wk" + this.suffix + ".realmoff";

		this.clientService.create(
				this.enabledRealmOne.id(),
				"native-one-" + this.suffix,
				nativeSettings("Native One", "TEAM111111", this.iosBundleOne, this.sharedAndroidPackage, FP_A)
		);
		this.clientService.create(
				this.enabledRealmTwo.id(),
				"native-two-" + this.suffix,
				nativeSettings("Native Two", "TEAM222222", this.iosBundleTwo, this.sharedAndroidPackage, FP_A + "\n" + FP_B)
		);
		this.clientService.create(
				this.enabledRealmTwo.id(),
				"native-no-links-" + this.suffix,
				nativeSettings("Native No Links", null, null, null, null)
		);
		OAuth2Client disabledClient = this.clientService.create(
				this.enabledRealmOne.id(),
				"native-disabled-" + this.suffix,
				nativeSettings("Native Disabled", "TEAM333333", this.disabledClientBundle, this.disabledClientPackage, FP_DISABLED_CLIENT)
		).client();
		this.clientService.setEnabled(this.enabledRealmOne.id(), disabledClient.id(), false);

		this.clientService.create(
				this.disabledRealm.id(),
				"native-realm-disabled-" + this.suffix,
				nativeSettings("Native Realm Off", "TEAM444444", this.disabledRealmBundle, this.disabledRealmPackage, FP_DISABLED_REALM)
		);
		this.realmService.setEnabled(this.disabledRealm.id(), false);
	}

	@AfterEach
	void tearDown() {
		deleteAllClients(this.enabledRealmOne.id());
		deleteAllClients(this.enabledRealmTwo.id());
		deleteAllClients(this.disabledRealm.id());
		this.realmService.delete(this.enabledRealmOne.id());
		this.realmService.delete(this.enabledRealmTwo.id());
		this.realmService.delete(this.disabledRealm.id());
	}

	private void deleteAllClients(java.util.UUID realmId) {
		for (OAuth2Client client : this.clientService.findAllByRealm(realmId)) {
			this.clientService.delete(realmId, client.id());
		}
	}

	@Test
	void queryRepositoryReturnsOnlyEnabledClientsInEnabledRealms() {
		List<IosAppLinkRow> iosRows = this.queryRepository.findEnabledIosAppLinks();
		List<AndroidAppLinkRow> androidRows = this.queryRepository.findEnabledAndroidAppLinks();

		assertThat(iosRows)
				.extracting(IosAppLinkRow::iosBundleId)
				.contains(this.iosBundleOne, this.iosBundleTwo)
				.doesNotContain(this.disabledClientBundle, this.disabledRealmBundle);

		assertThat(androidRows)
				.extracting(AndroidAppLinkRow::androidPackageName)
				.contains(this.sharedAndroidPackage)
				.doesNotContain(this.disabledClientPackage, this.disabledRealmPackage);
	}

	@Test
	void appleAppSiteAssociationEndpointReturnsExpectedHeadersAndBody() throws Exception {
		MvcResult result = this.mockMvc.perform(get("/.well-known/apple-app-site-association"))
				.andExpect(status().isOk())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(header().string("Cache-Control", "public, max-age=300"))
				.andReturn();

		String body = result.getResponse().getContentAsString(StandardCharsets.UTF_8);
		assertThat(body.getBytes(StandardCharsets.UTF_8).length).isLessThan(MAX_PAYLOAD_BYTES);
		assertThat(body)
				.contains("TEAM111111." + this.iosBundleOne)
				.contains("TEAM222222." + this.iosBundleTwo)
				.contains("\"components\":[{\"/\":\"/realms/*\"}]")
				.contains("\"webcredentials\":{\"apps\":[")
				.doesNotContain(this.disabledClientBundle)
				.doesNotContain(this.disabledRealmBundle)
				.doesNotContain(this.enabledRealmOne.id().toString())
				.doesNotContain(this.enabledRealmTwo.id().toString());
	}

	@Test
	void androidAssetLinksEndpointReturnsExpectedHeadersAndMergedFingerprints() throws Exception {
		MvcResult result = this.mockMvc.perform(get("/.well-known/assetlinks.json"))
				.andExpect(status().isOk())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(header().string("Cache-Control", "public, max-age=300"))
				.andReturn();

		String body = result.getResponse().getContentAsString(StandardCharsets.UTF_8);
		assertThat(body.getBytes(StandardCharsets.UTF_8).length).isLessThan(MAX_PAYLOAD_BYTES);
		assertThat(body)
				.contains("\"relation\":[\"delegate_permission/common.handle_all_urls\"]")
				.contains("\"namespace\":\"android_app\"")
				.contains("\"package_name\":\"" + this.sharedAndroidPackage + "\"")
				.contains(FP_A.toUpperCase(Locale.ROOT))
				.contains(FP_B.toUpperCase(Locale.ROOT))
				.doesNotContain(this.disabledClientPackage)
				.doesNotContain(this.disabledRealmPackage)
				.doesNotContain(FP_DISABLED_CLIENT.toUpperCase(Locale.ROOT))
				.doesNotContain(FP_DISABLED_REALM.toUpperCase(Locale.ROOT))
				.doesNotContain(this.enabledRealmOne.id().toString());
	}

	private static OAuth2ClientSettings nativeSettings(
			String clientName,
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256Fingerprints
	) {
		return new OAuth2ClientSettings(
				clientName,
				List.of(OAuth2ClientService.AUTH_METHOD_NONE),
				List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
				List.of("https://app.example.test/callback"),
				List.of(),
				List.of("openid", "profile", "email"),
				true,
				false,
				false,
				OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
				OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
				OAuth2ApplicationType.NATIVE,
				true,
				null,
				List.of(),
				null,
				null,
				null,
				null,
				null,
				iosTeamId,
				iosBundleId,
				androidPackageName,
				androidSha256Fingerprints
		);
	}

}
