package com.yigitucun.warden.attackprotection.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.HibpFlow;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

/**
 * Checks passwords against Have I Been Pwned Pwned Passwords using k-anonymity range queries.
 *
 * <p>Only the first 5 uppercase hex characters of the password's SHA-1 digest are sent to HIBP.
 * Plaintext passwords, full SHA-1 hashes, and 5-character prefixes are never logged or cached
 * (only prefix -> breached suffix sets are held in a small short-TTL Caffeine cache).
 */
@Service
public class BreachedPasswordService {

	public static final String HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}";
	public static final String TEST_PREFIX = "5BAA6";
	private static final String HEADER_ADD_PADDING = "Add-Padding";
	private static final String HEADER_USER_AGENT = "User-Agent";
	private static final String USER_AGENT_VALUE = "Warden";
	private static final long PREFIX_CACHE_MAX_SIZE = 500;
	private static final Duration PREFIX_CACHE_TTL = Duration.ofMinutes(10);

	private final AttackProtectionSettingsService settingsService;
	private final SecurityEventRecorder securityEventRecorder;
	private final EmailTemplateService emailTemplateService;
	private final RestClient customRestClient;
	private final Cache<String, Set<String>> prefixCache = Caffeine.newBuilder()
			.maximumSize(PREFIX_CACHE_MAX_SIZE)
			.expireAfterWrite(PREFIX_CACHE_TTL)
			.build();
	private final Cache<Integer, RestClient> clientByTimeoutMs = Caffeine.newBuilder()
			.maximumSize(16)
			.build();

	private static final Logger log = LoggerFactory.getLogger(BreachedPasswordService.class);

	@Autowired
	public BreachedPasswordService(
			AttackProtectionSettingsService settingsService,
			SecurityEventRecorder securityEventRecorder,
			EmailTemplateService emailTemplateService
	) {
		this(settingsService, securityEventRecorder, emailTemplateService, null);
	}

	BreachedPasswordService(
			AttackProtectionSettingsService settingsService,
			SecurityEventRecorder securityEventRecorder,
			RestClient restClient
	) {
		this(settingsService, securityEventRecorder, null, restClient);
	}

	BreachedPasswordService(
			AttackProtectionSettingsService settingsService,
			SecurityEventRecorder securityEventRecorder,
			EmailTemplateService emailTemplateService,
			RestClient restClient
	) {
		this.settingsService = settingsService;
		this.securityEventRecorder = securityEventRecorder;
		this.emailTemplateService = emailTemplateService;
		this.customRestClient = restClient;
	}

	public BreachedPasswordEvaluation evaluate(UUID realmId, String rawPassword, String connectionKey) {
		HibpFlow flow = HibpFlow.fromConnectionKey(connectionKey);
		if (flow == null) {
			return BreachedPasswordEvaluation.ALLOWED;
		}
		return evaluate(realmId, rawPassword, flow);
	}

	public BreachedPasswordEvaluation evaluate(UUID realmId, String rawPassword, HibpFlow flow) {
		return evaluate(realmId, rawPassword, flow, "", null);
	}

	public BreachedPasswordEvaluation evaluate(UUID realmId, String rawPassword, HibpFlow flow, String clientKey) {
		return evaluate(realmId, rawPassword, flow, clientKey, null);
	}

	public BreachedPasswordEvaluation evaluate(
			UUID realmId,
			String rawPassword,
			HibpFlow flow,
			String clientKey,
			EmailRecipient recipient
	) {
		if (realmId == null || rawPassword == null || rawPassword.isEmpty() || flow == null) {
			return BreachedPasswordEvaluation.ALLOWED;
		}
		String safeClientKey = clientKey != null ? clientKey.trim() : "";
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realmId);
		if (!settings.hibpEnabled() || !settings.isHibpProtected(flow)) {
			return BreachedPasswordEvaluation.ALLOWED;
		}
		HibpAction action = settings.hibpAction() != null ? settings.hibpAction() : HibpAction.WARN;

		String fullSha1 = sha1HexUpper(rawPassword);
		String prefix = fullSha1.substring(0, 5);
		String suffix = fullSha1.substring(5);

		Set<String> breachedSuffixes;
		try {
			breachedSuffixes = fetchBreachedSuffixes(prefix, settings.hibpTimeoutMs(), true);
		}
		catch (RuntimeException ex) {
			// Never log password, full hash, or prefix.
			log.warn("HIBP breached password lookup failed for realm {} (failOpen={}): {}",
					realmId, settings.hibpFailOpen(), ex.getClass().getSimpleName());
			return settings.hibpFailOpen()
					? BreachedPasswordEvaluation.ALLOWED
					: BreachedPasswordEvaluation.UNAVAILABLE_FAIL_CLOSED;
		}

		if (!breachedSuffixes.contains(suffix)) {
			return BreachedPasswordEvaluation.ALLOWED;
		}

		if (action == HibpAction.WARN) {
			this.securityEventRecorder.recordEvent(
					realmId, SecurityEventType.BREACHED_PASSWORD_WARN, safeClientKey, flow.connectionKey());
			notifyBreachAsync(realmId, flow, safeClientKey, recipient);
			return BreachedPasswordEvaluation.WARN;
		}
		this.securityEventRecorder.recordEvent(
				realmId, SecurityEventType.BREACHED_PASSWORD_BLOCK, safeClientKey, flow.connectionKey());
		notifyBreachAsync(realmId, flow, safeClientKey, recipient);
		return BreachedPasswordEvaluation.BLOCKED;
	}

	private void notifyBreachAsync(UUID realmId, HibpFlow flow, String clientKey, EmailRecipient recipient) {
		if (this.emailTemplateService == null || recipient == null) {
			return;
		}
		this.emailTemplateService.sendSecurityNotificationAsync(
				realmId,
				EmailTemplateKey.PASSWORD_BREACH_ALERT,
				recipient,
				clientKey,
				Map.of(
						"flow_name", flowDisplayName(flow),
						"occurred_at", EmailTemplateService.formatUtcTimestamp(Instant.now())
				)
		);
	}

	private static String flowDisplayName(HibpFlow flow) {
		return switch (flow) {
			case SIGNUP -> "Sign up";
			case PASSWORD_RESET -> "Password reset";
			case PASSWORD_CHANGE -> "Password change";
		};
	}

	public HibpConnectivityResult testConnection(int timeoutMs) {
		int boundedTimeout = Math.clamp(
				timeoutMs,
				RealmAttackProtection.MIN_HIBP_TIMEOUT_MS,
				RealmAttackProtection.MAX_HIBP_TIMEOUT_MS
		);
		long startNanos = System.nanoTime();
		try {
			Set<String> suffixes = fetchBreachedSuffixes(TEST_PREFIX, boundedTimeout, false);
			long latencyMs = Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
			return new HibpConnectivityResult(true, latencyMs, suffixes.size(), null);
		}
		catch (RuntimeException ex) {
			long latencyMs = Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
			log.warn("HIBP connectivity test failed ({}): {}", ex.getClass().getSimpleName(), ex.getMessage());
			return new HibpConnectivityResult(false, latencyMs, 0, ex.getClass().getSimpleName());
		}
	}

	public void clearCache() {
		this.prefixCache.invalidateAll();
	}

	private Set<String> fetchBreachedSuffixes(String prefix, int timeoutMs, boolean useCache) {
		if (useCache) {
			Set<String> cached = this.prefixCache.getIfPresent(prefix);
			if (cached != null) {
				return cached;
			}
		}

		RestClient client = resolveClient(timeoutMs);
		String body = client.get()
				.uri(HIBP_RANGE_URL, prefix)
				.header(HEADER_ADD_PADDING, "true")
				.header(HEADER_USER_AGENT, USER_AGENT_VALUE)
				.retrieve()
				.body(String.class);

		Set<String> parsed = parseRangeResponse(body);
		if (useCache) {
			this.prefixCache.put(prefix, parsed);
		}
		return parsed;
	}

	private RestClient resolveClient(int timeoutMs) {
		if (this.customRestClient != null) {
			return this.customRestClient;
		}
		int bounded = Math.clamp(
				timeoutMs,
				RealmAttackProtection.MIN_HIBP_TIMEOUT_MS,
				RealmAttackProtection.MAX_HIBP_TIMEOUT_MS
		);
		return this.clientByTimeoutMs.get(bounded, timeout -> {
			SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
			factory.setConnectTimeout(Duration.ofMillis(timeout));
			factory.setReadTimeout(Duration.ofMillis(timeout));
			return RestClient.builder()
					.requestFactory(factory)
					.build();
		});
	}

	static Set<String> parseRangeResponse(String body) {
		if (body == null || body.isBlank()) {
			return Set.of();
		}
		Set<String> breached = new HashSet<>();
		int start = 0;
		int len = body.length();
		while (start < len) {
			int end = body.indexOf('\n', start);
			if (end < 0) {
				end = len;
			}
			String line = body.substring(start, end).trim();
			start = end + 1;
			if (line.isEmpty()) {
				continue;
			}
			int colon = line.indexOf(':');
			if (colon <= 0 || colon >= line.length() - 1) {
				continue;
			}
			String suffix = line.substring(0, colon).trim().toUpperCase(Locale.ROOT);
			String countStr = line.substring(colon + 1).trim();
			try {
				long count = Long.parseLong(countStr);
				if (count > 0 && suffix.length() == 35) {
					breached.add(suffix);
				}
			}
			catch (NumberFormatException ignored) {
				// Ignore malformed line
			}
		}
		return breached.isEmpty() ? Set.of() : Collections.unmodifiableSet(breached);
	}

	static String sha1HexUpper(String input) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-1");
			byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().withUpperCase().formatHex(hash);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-1 algorithm unavailable", ex);
		}
	}

	public enum BreachedPasswordEvaluation {
		ALLOWED,
		WARN,
		BLOCKED,
		UNAVAILABLE_FAIL_CLOSED
	}

	public record HibpConnectivityResult(
			boolean reachable,
			long latencyMs,
			int matchCount,
			String errorCode
	) {
	}

}
