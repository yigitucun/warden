package com.yigitucun.warden.resourceserver;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.yigitucun.warden.oauth2.infrastructure.ResourceIndicatorSupport;
import com.yigitucun.warden.resourceserver.application.InvalidResourceTargetException;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ResourceServerValidationTest {

	@Test
	void validatesCanonicalIdentifiers() {
		assertThat(ResourceServerService.validateIdentifier("https://api.example.com"))
				.isEqualTo("https://api.example.com");
		assertThat(ResourceServerService.validateIdentifier("  https://api.example.com/v1/orders  "))
				.isEqualTo("https://api.example.com/v1/orders");
		assertThat(ResourceServerService.validateIdentifier("urn:acme:orders"))
				.isEqualTo("urn:acme:orders");
		assertThat(ResourceServerService.validateIdentifier("orders-api"))
				.isEqualTo("orders-api");

		assertThatThrownBy(() -> ResourceServerService.validateIdentifier(""))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateIdentifier("https://api.example.com#frag"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateIdentifier("https://api.example.com/has space"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateIdentifier("https://api.example.com/\nctrl"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateIdentifier("javascript:alert(1)"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateIdentifier("data:text/plain,hi"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateIdentifier("https:///no-host"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateIdentifier("warden:admin-api"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateIdentifier("urn:warden:admin-api"))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void validatesScopeNames() {
		assertThat(ResourceServerService.validateScopeName("orders:read")).isEqualTo("orders:read");
		assertThat(ResourceServerService.validateScopeName("billing.write_all-v2"))
				.isEqualTo("billing.write_all-v2");

		assertThatThrownBy(() -> ResourceServerService.validateScopeName(""))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateScopeName("bad scope"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateScopeName("orders/*"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateScopeName("openid"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateScopeName("warden:admin:read"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateScopeName("warden:admin:write"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateScopeName("warden:custom"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> ResourceServerService.validateScopeName("WARDEN:admin:write"))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void extractsAndValidatesResourceIndicatorsAndScopes() {
		assertThat(ResourceIndicatorSupport.extractResources(Map.of())).isEmpty();
		assertThat(ResourceIndicatorSupport.extractResources(Map.of("resource", "https://api.a.test")))
				.containsExactly("https://api.a.test");
		assertThat(ResourceIndicatorSupport.extractResources(
				Map.of("resource", new String[] {"https://api.a.test", "https://api.b.test", "https://api.a.test"})))
				.containsExactly("https://api.a.test", "https://api.b.test");

		Map<String, Object> withFragment = new HashMap<>();
		withFragment.put("resource", "https://api.a.test#bad");
		assertThatThrownBy(() -> ResourceIndicatorSupport.extractResources(withFragment))
				.isInstanceOf(InvalidResourceTargetException.class);

		Map<String, Object> withBlank = new HashMap<>();
		withBlank.put("resource", List.of("https://api.a.test", "  "));
		assertThatThrownBy(() -> ResourceIndicatorSupport.extractResources(withBlank))
				.isInstanceOf(InvalidResourceTargetException.class);

		Set<String> clientScopes = Set.of("openid", "profile", "offline_access");
		Set<String> apiScopes = Set.of("orders:read", "orders:write");

		// User-delegated flow allows OIDC scopes from client + API scopes from resource grants
		assertThat(ResourceIndicatorSupport.validateScopes(
				Set.of("openid", "profile", "orders:read"), clientScopes, apiScopes, true)).isTrue();
		assertThat(ResourceIndicatorSupport.validateScopes(
				Set.of("openid", "orders:delete"), clientScopes, apiScopes, true)).isFalse();
		assertThat(ResourceIndicatorSupport.validateScopes(
				Set.of("email"), clientScopes, apiScopes, true)).isFalse();

		// M2M flow only allows granted API scopes
		assertThat(ResourceIndicatorSupport.validateScopes(
				Set.of("orders:read"), clientScopes, apiScopes, false)).isTrue();
		assertThat(ResourceIndicatorSupport.validateScopes(
				Set.of("openid"), clientScopes, apiScopes, false)).isFalse();
		assertThat(ResourceIndicatorSupport.validateScopes(
				Set.of("orders:delete"), clientScopes, apiScopes, false)).isFalse();
	}

}
