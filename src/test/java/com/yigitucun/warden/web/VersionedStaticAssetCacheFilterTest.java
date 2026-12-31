package com.yigitucun.warden.web;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

class VersionedStaticAssetCacheFilterTest {

	private final FilterChain staticCacheableChain = (req, res) ->
			((MockHttpServletResponse) res).setHeader(HttpHeaders.CACHE_CONTROL, "max-age=31536000, public");

	private final FilterChain wrappedCacheableChain = (req, res) ->
			((jakarta.servlet.http.HttpServletResponse) res)
					.setHeader(HttpHeaders.CACHE_CONTROL, "max-age=31536000, public");

	@Test
	void addsImmutableForVersionedStaticAssetInProductionMode() throws Exception {
		VersionedStaticAssetCacheFilter filter = new VersionedStaticAssetCacheFilter(false);
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/admin.js");
		request.setParameter("v", "abcdef1234");
		MockHttpServletResponse response = new MockHttpServletResponse();

		filter.doFilter(request, response, wrappedCacheableChain);

		assertThat(response.getHeader(HttpHeaders.CACHE_CONTROL))
				.isEqualTo(VersionedStaticAssetCacheFilter.IMMUTABLE_CACHE_CONTROL);
	}

	@Test
	void leavesUnversionedStaticAssetWithoutImmutable() throws Exception {
		VersionedStaticAssetCacheFilter filter = new VersionedStaticAssetCacheFilter(false);
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/css/main.css");
		MockHttpServletResponse response = new MockHttpServletResponse();

		filter.doFilter(request, response, staticCacheableChain);

		assertThat(response.getHeader(HttpHeaders.CACHE_CONTROL)).isEqualTo("max-age=31536000, public");
	}

	@Test
	void addsImmutableForBundledWoff2FontsWithoutVersionParam() throws Exception {
		VersionedStaticAssetCacheFilter filter = new VersionedStaticAssetCacheFilter(false);
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/fonts/inter-latin.woff2");
		MockHttpServletResponse response = new MockHttpServletResponse();

		filter.doFilter(request, response, wrappedCacheableChain);

		assertThat(response.getHeader(HttpHeaders.CACHE_CONTROL))
				.isEqualTo(VersionedStaticAssetCacheFilter.IMMUTABLE_CACHE_CONTROL);
	}

	@Test
	void doesNotTouchDynamicBrandingCssEvenWithVersionParam() throws Exception {
		VersionedStaticAssetCacheFilter filter = new VersionedStaticAssetCacheFilter(false);
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/realms/master/branding.css");
		request.setParameter("v", "abcdef1234");
		MockHttpServletResponse response = new MockHttpServletResponse();

		filter.doFilter(request, response, (req, res) ->
				((jakarta.servlet.http.HttpServletResponse) res)
						.setHeader(HttpHeaders.CACHE_CONTROL, "max-age=60, must-revalidate, public"));

		assertThat(response.getHeader(HttpHeaders.CACHE_CONTROL)).isEqualTo("max-age=60, must-revalidate, public");
	}

	@Test
	void isNoOpWhenDevNoCacheModeIsEnabled() throws Exception {
		VersionedStaticAssetCacheFilter filter = new VersionedStaticAssetCacheFilter(true);
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/js/admin.js");
		request.setParameter("v", "abcdef1234");
		MockHttpServletResponse response = new MockHttpServletResponse();

		filter.doFilter(request, response, (req, res) ->
				((jakarta.servlet.http.HttpServletResponse) res)
						.setHeader(HttpHeaders.CACHE_CONTROL, "no-cache"));

		assertThat(response.getHeader(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-cache");
	}

}
