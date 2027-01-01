package com.yigitucun.warden.ratelimit.filter;

import java.time.Duration;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import com.yigitucun.warden.ratelimit.infrastructure.CaffeineRateLimiter;
import com.yigitucun.warden.ratelimit.infrastructure.WardenRateLimitProperties;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.web.WardenLocalizer;
import gg.jte.TemplateEngine;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.servlet.LocaleResolver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class RateLimitingFilterMetricsTest {

	@Test
	void recordsAllowedAndEveryRejectedDecisionAcrossAuthTokenAndAdminApiBuckets() throws Exception {
		WardenRateLimitProperties properties = new WardenRateLimitProperties();
		properties.setEnabled(true);
		properties.getAuth().setCapacity(2);
		properties.getAuth().setWindow(Duration.ofSeconds(60));
		properties.getToken().setCapacity(1);
		properties.getToken().setWindow(Duration.ofSeconds(60));
		properties.getAdminApi().setCapacity(1);
		properties.getAdminApi().setWindow(Duration.ofSeconds(60));

		RateLimiter rateLimiter = new CaffeineRateLimiter(properties);
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		RateLimitingFilter filter = new RateLimitingFilter(
				properties,
				rateLimiter,
				mock(AuditLogService.class),
				mock(RealmService.class),
				mock(TemplateEngine.class),
				mock(WardenLocalizer.class),
				mock(LocaleResolver.class),
				registry
		);

		// Auth bucket: 2 allowed + 3 rejected (proving subsequent rejections after firstRejection() are counted)
		for (int i = 0; i < 5; i++) {
			MockHttpServletRequest req = new MockHttpServletRequest("POST", "/realms/acme/login");
			req.setRemoteAddr("198.51.100.10");
			MockHttpServletResponse res = new MockHttpServletResponse();
			filter.doFilter(req, res, new MockFilterChain());
			assertThat(res.getStatus()).isEqualTo(i < 2 ? 200 : 429);
		}

		// Token bucket: 1 allowed + 2 rejected
		for (int i = 0; i < 3; i++) {
			MockHttpServletRequest req = new MockHttpServletRequest("POST", "/realms/acme/oauth2/token");
			req.setRemoteAddr("198.51.100.20");
			MockHttpServletResponse res = new MockHttpServletResponse();
			filter.doFilter(req, res, new MockFilterChain());
			assertThat(res.getStatus()).isEqualTo(i < 1 ? 200 : 429);
		}

		// Admin API bucket: 1 allowed + 2 rejected
		for (int i = 0; i < 3; i++) {
			MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/realms");
			req.setRemoteAddr("198.51.100.30");
			MockHttpServletResponse res = new MockHttpServletResponse();
			filter.doFilter(req, res, new MockFilterChain());
			assertThat(res.getStatus()).isEqualTo(i < 1 ? 200 : 429);
		}

		assertThat(registry.get(RateLimitingFilter.METRIC_REQUESTS)
				.tag("bucket", RateLimiter.BUCKET_AUTH).tag("outcome", "allowed").counter().count()).isEqualTo(2.0);
		assertThat(registry.get(RateLimitingFilter.METRIC_REQUESTS)
				.tag("bucket", RateLimiter.BUCKET_AUTH).tag("outcome", "rejected").counter().count()).isEqualTo(3.0);

		assertThat(registry.get(RateLimitingFilter.METRIC_REQUESTS)
				.tag("bucket", RateLimiter.BUCKET_TOKEN).tag("outcome", "allowed").counter().count()).isEqualTo(1.0);
		assertThat(registry.get(RateLimitingFilter.METRIC_REQUESTS)
				.tag("bucket", RateLimiter.BUCKET_TOKEN).tag("outcome", "rejected").counter().count()).isEqualTo(2.0);

		assertThat(registry.get(RateLimitingFilter.METRIC_REQUESTS)
				.tag("bucket", RateLimiter.BUCKET_ADMIN_API).tag("outcome", "allowed").counter().count()).isEqualTo(1.0);
		assertThat(registry.get(RateLimitingFilter.METRIC_REQUESTS)
				.tag("bucket", RateLimiter.BUCKET_ADMIN_API).tag("outcome", "rejected").counter().count()).isEqualTo(2.0);

		// Verify strict low-cardinality tags only (only 'bucket' and 'outcome')
		registry.find(RateLimitingFilter.METRIC_REQUESTS).counters().forEach(counter ->
				assertThat(counter.getId().getTags())
						.extracting(tag -> tag.getKey())
						.containsExactlyInAnyOrder("bucket", "outcome")
		);
	}

}
