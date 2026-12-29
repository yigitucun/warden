package com.yigitucun.warden.mfa.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.mfa.domain.UserTrustedDevice;
import com.yigitucun.warden.mfa.infrastructure.UserTrustedDeviceRepository;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages realm-scoped "Remember this device" trusted-device MFA bypass tokens.
 * Raw 256-bit tokens live strictly in {@code HttpOnly; SameSite=Lax} realm-scoped cookies;
 * PostgreSQL stores only their SHA-256 hex digest.
 */
@Service
public class TrustedDeviceService {

	public static final String COOKIE_PREFIX = "warden_td_";
	private static final int TOKEN_BYTES = 32;
	private static final int MAX_USER_AGENT_LENGTH = 512;
	private static final int MAX_DEVICE_LABEL_LENGTH = 160;
	private static final int MAX_IP_LENGTH = 64;

	private final UserTrustedDeviceRepository repository;
	private final @Nullable AuditLogService auditLogService;
	private final @Nullable WardenPublicUrl publicUrl;
	private final SecureRandom secureRandom;
	private final Clock clock;

	@Autowired
	public TrustedDeviceService(
			UserTrustedDeviceRepository repository,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl
	) {
		this(repository, auditLogService, publicUrl, new SecureRandom(), Clock.systemUTC());
	}

	TrustedDeviceService(
			UserTrustedDeviceRepository repository,
			@Nullable AuditLogService auditLogService,
			@Nullable WardenPublicUrl publicUrl,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.repository = repository;
		this.auditLogService = auditLogService;
		this.publicUrl = publicUrl;
		this.secureRandom = secureRandom;
		this.clock = clock;
	}

	public static String cookieNameForRealm(String realmName) {
		return COOKIE_PREFIX + realmName;
	}

	public static String hashToken(String rawToken) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(hash);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 not available", ex);
		}
	}

	@Transactional
	public UserTrustedDevice issueTrustedDevice(
			Realm realm,
			User user,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		if (realm == null || user == null || !realm.id().equals(user.realmId())) {
			throw new IllegalArgumentException("Valid realm and user are required");
		}
		if (!realm.trustedDeviceEnabled()) {
			throw new IllegalStateException("Trusted devices are disabled for this realm");
		}

		byte[] tokenBytes = new byte[TOKEN_BYTES];
		this.secureRandom.nextBytes(tokenBytes);
		String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
		String tokenHash = hashToken(rawToken);

		Instant now = now();
		int ttlDays = Math.clamp(
				realm.trustedDeviceTtlDays(),
				Realm.MIN_TRUSTED_DEVICE_TTL_DAYS,
				Realm.MAX_TRUSTED_DEVICE_TTL_DAYS
		);
		Duration ttl = Duration.ofDays(ttlDays);
		Instant expiresAt = now.plus(ttl);

		String userAgent = truncate(request.getHeader("User-Agent"), MAX_USER_AGENT_LENGTH);
		String deviceLabel = summarizeUserAgent(userAgent);
		String ipAddress = truncate(request.getRemoteAddr(), MAX_IP_LENGTH);

		UserTrustedDevice saved = this.repository.insert(
				realm.id(),
				user.id(),
				tokenHash,
				deviceLabel,
				userAgent,
				ipAddress,
				now,
				expiresAt
		);

		ResponseCookie cookie = ResponseCookie.from(cookieNameForRealm(realm.name()), rawToken)
				.httpOnly(true)
				.sameSite("Lax")
				.secure(isSecureCookie(request))
				.path(cookiePath(realm, request))
				.maxAge(ttl)
				.build();
		response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());

		if (this.auditLogService != null) {
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.TRUSTED_DEVICE_CREATED,
					"TRUSTED_DEVICE",
					saved.id().toString(),
					ipAddress,
					userAgent,
					"device=" + deviceLabel + ",ttlDays=" + ttlDays
			);
		}
		return saved;
	}

	/**
	 * Validates the realm-scoped trusted device cookie for the exact {@code (realm.id(), userId)}.
	 * If a cookie is present but invalid, expired, revoked, or belongs to a different user, it is
	 * immediately cleared from the client browser.
	 */
	@Transactional
	public boolean tryConsumeTrustedDevice(
			Realm realm,
			UUID userId,
			HttpServletRequest request,
			HttpServletResponse response
	) {
		if (realm == null || userId == null || !realm.trustedDeviceEnabled()) {
			return false;
		}
		String rawToken = extractCookieValue(request, cookieNameForRealm(realm.name()));
		if (rawToken == null || rawToken.isBlank()) {
			return false;
		}

		Instant now = now();
		String tokenHash = hashToken(rawToken.trim());
		Optional<UserTrustedDevice> deviceOpt = this.repository
				.findActiveByRealmIdAndUserIdAndTokenHash(realm.id(), userId, tokenHash, now);
		if (deviceOpt.isEmpty()) {
			clearCookie(realm, request, response);
			return false;
		}

		UserTrustedDevice device = deviceOpt.get();
		if (!this.repository.touchLastUsed(realm.id(), userId, device.id(), now)) {
			clearCookie(realm, request, response);
			return false;
		}
		return true;
	}

	@Transactional(readOnly = true)
	public List<UserTrustedDevice> listActiveDevices(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		return this.repository.findActiveByRealmIdAndUserId(realmId, userId, now());
	}

	@Transactional
	public boolean revokeDevice(UUID realmId, UUID userId, UUID deviceId) {
		requireIds(realmId, userId);
		if (deviceId == null) {
			throw new IllegalArgumentException("Device ID must not be null");
		}
		return this.repository.revokeOne(realmId, userId, deviceId, now());
	}

	@Transactional
	public int revokeAllDevices(UUID realmId, UUID userId) {
		requireIds(realmId, userId);
		return this.repository.revokeAllForUser(realmId, userId, now());
	}

	public void clearCookie(Realm realm, HttpServletRequest request, HttpServletResponse response) {
		if (realm == null || response == null) {
			return;
		}
		ResponseCookie cookie = ResponseCookie.from(cookieNameForRealm(realm.name()), "")
				.httpOnly(true)
				.sameSite("Lax")
				.secure(isSecureCookie(request))
				.path(cookiePath(realm, request))
				.maxAge(Duration.ZERO)
				.build();
		response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
	}

	public static String summarizeUserAgent(@Nullable String userAgent) {
		if (userAgent == null || userAgent.isBlank()) {
			return "Unknown device";
		}
		String ua = userAgent.toLowerCase(Locale.ROOT);
		String browser = "Browser";
		if (ua.contains("edg/")) {
			browser = "Edge";
		}
		else if (ua.contains("opr/") || ua.contains("opera")) {
			browser = "Opera";
		}
		else if (ua.contains("chrome/") || ua.contains("crios/")) {
			browser = "Chrome";
		}
		else if (ua.contains("firefox/") || ua.contains("fxios/")) {
			browser = "Firefox";
		}
		else if (ua.contains("safari/") && !ua.contains("chrome/")) {
			browser = "Safari";
		}
		else if (ua.contains("curl/")) {
			browser = "curl";
		}

		String os = null;
		if (ua.contains("iphone") || ua.contains("ipad") || ua.contains("ipod")) {
			os = "iOS";
		}
		else if (ua.contains("android")) {
			os = "Android";
		}
		else if (ua.contains("windows")) {
			os = "Windows";
		}
		else if (ua.contains("mac os x") || ua.contains("macintosh")) {
			os = "macOS";
		}
		else if (ua.contains("linux")) {
			os = "Linux";
		}

		String summary = os != null ? browser + " on " + os : browser;
		return truncate(summary, MAX_DEVICE_LABEL_LENGTH);
	}

	private boolean isSecureCookie(@Nullable HttpServletRequest request) {
		if (request != null) {
			if (request.isSecure()) {
				return true;
			}
			String forwardedProto = request.getHeader("X-Forwarded-Proto");
			if ("https".equalsIgnoreCase(forwardedProto)) {
				return true;
			}
		}
		return this.publicUrl != null && this.publicUrl.baseUrl().startsWith("https://");
	}

	private static String cookiePath(Realm realm, @Nullable HttpServletRequest request) {
		String contextPath = (request != null && request.getContextPath() != null) ? request.getContextPath() : "";
		return contextPath + "/realms/" + realm.name();
	}

	private static @Nullable String extractCookieValue(@Nullable HttpServletRequest request, String cookieName) {
		if (request == null || request.getCookies() == null) {
			return null;
		}
		for (Cookie cookie : request.getCookies()) {
			if (cookieName.equals(cookie.getName())) {
				return cookie.getValue();
			}
		}
		return null;
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static @Nullable String truncate(@Nullable String value, int maxLength) {
		if (value == null || value.isBlank()) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.length() <= maxLength ? trimmed : trimmed.substring(0, maxLength);
	}

	private static void requireIds(UUID realmId, UUID userId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (userId == null) {
			throw new IllegalArgumentException("User ID must not be null");
		}
	}

}
