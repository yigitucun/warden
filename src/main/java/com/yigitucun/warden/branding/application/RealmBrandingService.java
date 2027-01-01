package com.yigitucun.warden.branding.application;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.branding.domain.BrandingTextOverrides;
import com.yigitucun.warden.branding.domain.BrandingThemeConfig;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.branding.infrastructure.RealmBrandingRepository;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.realm.application.RealmService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import com.yigitucun.warden.branding.infrastructure.BrandingRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(BrandingRuntimeHints.class)
@Service
public class RealmBrandingService {

	private static final long CACHE_MAX_SIZE = 500;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final String CACHE_NAME = "realm-branding";
	private static final Pattern MAILTO_ADDRESS_PATTERN = Pattern.compile("^[^\\s@?]+@[^\\s@?]+\\.[^\\s@?]+$");

	private final RealmBrandingRepository repository;
	private final RealmService realmService;
	private final Clock clock;
	private final CacheInvalidationService cacheInvalidationService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<UUID, RealmBranding> brandingByRealmIdCache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();

	@Autowired
	public RealmBrandingService(
			RealmBrandingRepository repository,
			RealmService realmService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(repository, realmService, Clock.systemUTC(), cacheInvalidationService, transactionManager);
	}

	public RealmBrandingService(
			RealmBrandingRepository repository,
			RealmService realmService,
			CacheInvalidationService cacheInvalidationService
	) {
		this(repository, realmService, Clock.systemUTC(), cacheInvalidationService, null);
	}

	public RealmBrandingService(RealmBrandingRepository repository, RealmService realmService) {
		this(repository, realmService, Clock.systemUTC(), CacheInvalidationService.noop(), null);
	}

	public RealmBrandingService(RealmBrandingRepository repository, RealmService realmService, Clock clock) {
		this(repository, realmService, clock, CacheInvalidationService.noop(), null);
	}

	public RealmBrandingService(
			RealmBrandingRepository repository,
			RealmService realmService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService
	) {
		this(repository, realmService, clock, cacheInvalidationService, null);
	}

	public RealmBrandingService(
			RealmBrandingRepository repository,
			RealmService realmService,
			Clock clock,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.realmService = realmService;
		this.clock = clock;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.cacheInvalidationService.register(CACHE_NAME, this::handleRemoteInvalidation);
	}

	public RealmBranding getOrDefaults(UUID realmId) {
		requireRealmId(realmId);
		if (CacheInvalidationService.isInWriteTransaction()) {
			return this.repository.findByRealmId(realmId)
					.orElseGet(() -> RealmBranding.defaults(realmId));
		}
		RealmBranding cached = this.brandingByRealmIdCache.getIfPresent(realmId);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		RealmBranding resolved = executeRead(() -> this.repository.findByRealmId(realmId)
				.orElseGet(() -> RealmBranding.defaults(realmId)));
		if (this.cacheVersion.get() == version) {
			this.brandingByRealmIdCache.put(realmId, resolved);
		}
		return resolved;
	}

	public Optional<RealmBranding> findByRealmId(UUID realmId) {
		RealmBranding branding = getOrDefaults(realmId);
		return branding.updatedAt() != null ? Optional.of(branding) : Optional.empty();
	}

	public RealmBranding save(UUID realmId, RealmBrandingUpdate update) {
		requireRealmId(realmId);
		if (update == null) {
			throw new IllegalArgumentException("Branding update must not be null");
		}

		String displayName = validatePlainText(update.displayName(), RealmBranding.MAX_DISPLAY_NAME_LENGTH, "Display name");
		String logoUrl = validateAssetUrl(update.logoUrl(), "Logo URL");
		String logoDarkUrl = validateAssetUrl(update.logoDarkUrl(), "Dark mode logo URL");
		String faviconUrl = validateAssetUrl(update.faviconUrl(), "Favicon URL");
		String primaryColorLight = validateHexColor(update.primaryColorLight(), "Light primary color");
		String primaryColorDark = validateHexColor(update.primaryColorDark(), "Dark primary color");
		String pageBgLight = validateHexColor(update.pageBgLight(), "Light page background color");
		String pageBgDark = validateHexColor(update.pageBgDark(), "Dark page background color");
		String cardBgLight = validateHexColor(update.cardBgLight(), "Light card background color");
		String cardBgDark = validateHexColor(update.cardBgDark(), "Dark card background color");
		String borderRadius = validateBorderRadius(update.borderRadius());
		String supportUrl = validateSupportUrl(update.supportUrl());
		String privacyUrl = validateHttpsUrl(update.privacyUrl(), "Privacy URL");
		String termsUrl = validateHttpsUrl(update.termsUrl(), "Terms URL");
		String footerText = validatePlainText(update.footerText(), RealmBranding.MAX_FOOTER_TEXT_LENGTH, "Footer text");

		BrandingThemeConfig validatedTheme = BrandingThemeConfig.validateAndNormalize(update.themeConfig());
		BrandingTextOverrides validatedTextOverrides = BrandingTextOverrides.validateAndNormalize(update.textOverrides());

		// Synchronize overlapping legacy columns when theme_config is updated so legacy callers remain consistent.
		String syncedLogoUrl = logoUrl;
		String syncedFaviconUrl = faviconUrl;
		String syncedPrimaryLight = primaryColorLight;
		String syncedPrimaryDark = primaryColorDark;
		String syncedPageBgLight = pageBgLight;
		String syncedPageBgDark = pageBgDark;
		String syncedCardBgLight = cardBgLight;
		String syncedCardBgDark = cardBgDark;
		String syncedBorderRadius = borderRadius;

		if (!validatedTheme.isEmpty()) {
			if (validatedTheme.colors() != null) {
				if (validatedTheme.colors().primaryButton() != null) {
					syncedPrimaryLight = validatedTheme.colors().primaryButton();
					syncedPrimaryDark = validatedTheme.colors().primaryButton();
				}
				if (validatedTheme.colors().widgetBackground() != null) {
					syncedCardBgLight = validatedTheme.colors().widgetBackground();
					syncedCardBgDark = validatedTheme.colors().widgetBackground();
				}
			}
			String effectivePageBg = validatedTheme.effectivePageBackground();
			if (effectivePageBg != null) {
				syncedPageBgLight = effectivePageBg;
				syncedPageBgDark = effectivePageBg;
			}
			if (validatedTheme.widget() != null && validatedTheme.widget().logoUrl() != null) {
				syncedLogoUrl = validatedTheme.widget().logoUrl();
			}
			if (validatedTheme.page() != null && validatedTheme.page().faviconUrl() != null) {
				syncedFaviconUrl = validatedTheme.page().faviconUrl();
			}
			if (validatedTheme.borders() != null && validatedTheme.borders().widgetCornerRadiusPx() != null) {
				syncedBorderRadius = BrandingThemeConfig.mapWidgetRadiusToLegacyBucket(
						validatedTheme.borders().widgetCornerRadiusPx());
			}
		}

		final String finalLogoUrl = syncedLogoUrl;
		final String finalFaviconUrl = syncedFaviconUrl;
		final String finalPrimaryLight = syncedPrimaryLight;
		final String finalPrimaryDark = syncedPrimaryDark;
		final String finalPageBgLight = syncedPageBgLight;
		final String finalPageBgDark = syncedPageBgDark;
		final String finalCardBgLight = syncedCardBgLight;
		final String finalCardBgDark = syncedCardBgDark;
		final String finalBorderRadius = syncedBorderRadius;

		return executeWrite(() -> {
			this.realmService.getById(realmId);
			RealmBranding toSave = new RealmBranding(
					realmId,
					displayName,
					finalLogoUrl,
					logoDarkUrl,
					finalFaviconUrl,
					finalPrimaryLight,
					finalPrimaryDark,
					finalPageBgLight,
					finalPageBgDark,
					finalCardBgLight,
					finalCardBgDark,
					finalBorderRadius,
					supportUrl,
					privacyUrl,
					termsUrl,
					footerText,
					validatedTheme,
					validatedTextOverrides,
					now()
			);
			RealmBranding saved = this.repository.save(toSave);
			evict(realmId);
			return saved;
		});
	}

	public void reset(UUID realmId) {
		requireRealmId(realmId);
		executeWrite(() -> {
			this.realmService.getById(realmId);
			this.repository.deleteByRealmId(realmId);
			evict(realmId);
			return null;
		});
	}

	public String renderCss(RealmBranding branding) {
		if (branding == null || !branding.hasCssOverrides()) {
			return "";
		}

		StringBuilder rootProps = new StringBuilder();
		String radiusCss = branding.borderRadiusCssValue();
		if (radiusCss != null) {
			rootProps.append("  --radius: ").append(radiusCss).append(";\n");
		}

		StringBuilder lightProps = new StringBuilder();
		if (isValidHexColor(branding.primaryColorLight())) {
			String primary = branding.primaryColorLight().toLowerCase(Locale.ROOT);
			lightProps.append("  --primary: ").append(primary).append(";\n");
			lightProps.append("  --primary-foreground: ")
					.append(RealmBranding.computePrimaryForeground(primary))
					.append(";\n");
		}
		if (isValidHexColor(branding.pageBgLight())) {
			lightProps.append("  --background: ")
					.append(branding.pageBgLight().toLowerCase(Locale.ROOT))
					.append(";\n");
		}
		if (isValidHexColor(branding.cardBgLight())) {
			lightProps.append("  --card: ")
					.append(branding.cardBgLight().toLowerCase(Locale.ROOT))
					.append(";\n");
		}

		StringBuilder darkProps = new StringBuilder();
		if (isValidHexColor(branding.primaryColorDark())) {
			String primary = branding.primaryColorDark().toLowerCase(Locale.ROOT);
			darkProps.append("  --primary: ").append(primary).append(";\n");
			darkProps.append("  --primary-foreground: ")
					.append(RealmBranding.computePrimaryForeground(primary))
					.append(";\n");
		}
		if (isValidHexColor(branding.pageBgDark())) {
			darkProps.append("  --background: ")
					.append(branding.pageBgDark().toLowerCase(Locale.ROOT))
					.append(";\n");
		}
		if (isValidHexColor(branding.cardBgDark())) {
			darkProps.append("  --card: ")
					.append(branding.cardBgDark().toLowerCase(Locale.ROOT))
					.append(";\n");
		}

		StringBuilder css = new StringBuilder();
		if (!rootProps.isEmpty()) {
			css.append(":root {\n").append(rootProps).append("}\n");
		}
		if (!lightProps.isEmpty()) {
			if (!css.isEmpty()) {
				css.append('\n');
			}
			css.append(":root:not(.dark) {\n").append(lightProps).append("}\n");
		}
		if (!darkProps.isEmpty()) {
			if (!css.isEmpty()) {
				css.append('\n');
			}
			css.append(".dark {\n").append(darkProps).append("}\n");
		}
		return css.toString();
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.brandingByRealmIdCache.invalidateAll();
	}

	private void evict(UUID realmId) {
		this.cacheInvalidationService.publish(CACHE_NAME, realmId.toString());
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			this.brandingByRealmIdCache.invalidate(realmId);
		});
	}

	private void handleRemoteInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearCache();
			return;
		}
		try {
			UUID realmId = UUID.fromString(key);
			this.cacheVersion.incrementAndGet();
			this.brandingByRealmIdCache.invalidate(realmId);
		}
		catch (IllegalArgumentException ignored) {
		}
	}

	private <T> T executeRead(Supplier<T> action) {
		return this.readTx.execute(status -> action.get());
	}

	private <T> T executeWrite(Supplier<T> action) {
		return this.writeTx.execute(status -> action.get());
	}

	private static TransactionOperations createReadTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

	private static TransactionOperations createWriteTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		return new TransactionTemplate(transactionManager);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static String validatePlainText(String value, int maxLength, String fieldName) {
		String normalized = trimToNull(value);
		if (normalized == null) {
			return null;
		}
		if (containsControlChars(normalized)) {
			throw new IllegalArgumentException(fieldName + " must not contain control characters");
		}
		if (normalized.length() > maxLength) {
			throw new IllegalArgumentException(fieldName + " must not exceed " + maxLength + " characters");
		}
		return normalized;
	}

	private static String validateHexColor(String value, String fieldName) {
		String normalized = trimToNull(value);
		if (normalized == null) {
			return null;
		}
		if (!isValidHexColor(normalized)) {
			throw new IllegalArgumentException(fieldName + " must be a valid 6-digit hex color (#RRGGBB)");
		}
		return normalized.toLowerCase(Locale.ROOT);
	}

	private static boolean isValidHexColor(String value) {
		return value != null && RealmBranding.HEX_COLOR_PATTERN.matcher(value).matches();
	}

	private static String validateBorderRadius(String value) {
		String normalized = trimToNull(value);
		if (normalized == null) {
			return null;
		}
		String lower = normalized.toLowerCase(Locale.ROOT);
		if (!RealmBranding.ALLOWED_BORDER_RADII.contains(lower)) {
			throw new IllegalArgumentException("Border radius must be one of: sharp, sm, md, lg, xl");
		}
		return lower;
	}

	private static String validateAssetUrl(String value, String fieldName) {
		return BrandingThemeConfig.validateAssetUrl(value, fieldName);
	}

	private static String validateHttpsUrl(String value, String fieldName) {
		String normalized = trimToNull(value);
		if (normalized == null) {
			return null;
		}
		rejectUnsafeUrlCharacters(normalized, fieldName);
		return validateHttpsUri(normalized, fieldName);
	}

	private static String validateSupportUrl(String value) {
		String normalized = trimToNull(value);
		if (normalized == null) {
			return null;
		}
		rejectUnsafeUrlCharacters(normalized, "Support URL");
		URI uri = parseStrictUri(normalized, "Support URL");
		String scheme = uri.getScheme();
		if (scheme != null && scheme.equalsIgnoreCase("mailto")) {
			String ssp = uri.getSchemeSpecificPart();
			if (ssp == null || ssp.isBlank()) {
				throw new IllegalArgumentException("Support URL must contain a valid mailto email address");
			}
			int queryIdx = ssp.indexOf('?');
			String address = queryIdx >= 0 ? ssp.substring(0, queryIdx) : ssp;
			if (!MAILTO_ADDRESS_PATTERN.matcher(address).matches()) {
				throw new IllegalArgumentException("Support URL must contain a valid mailto email address");
			}
			return normalized;
		}
		return validateHttpsUri(normalized, "Support URL");
	}

	private static String validateHttpsUri(String normalized, String fieldName) {
		URI uri = parseStrictUri(normalized, fieldName);
		String scheme = uri.getScheme();
		if (scheme == null || !scheme.equalsIgnoreCase("https")) {
			throw new IllegalArgumentException(fieldName + " must use https://");
		}
		if (uri.getHost() == null || uri.getHost().isBlank()) {
			throw new IllegalArgumentException(fieldName + " must include a valid host");
		}
		if (uri.getUserInfo() != null) {
			throw new IllegalArgumentException(fieldName + " must not contain user info");
		}
		return normalized;
	}

	private static URI parseStrictUri(String value, String fieldName) {
		try {
			return URI.create(value);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException(fieldName + " is not a valid URL");
		}
	}

	private static void rejectUnsafeUrlCharacters(String value, String fieldName) {
		if (value.length() > RealmBranding.MAX_URL_LENGTH) {
			throw new IllegalArgumentException(fieldName + " must not exceed " + RealmBranding.MAX_URL_LENGTH + " characters");
		}
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch < 0x20 || ch == 0x7F || Character.isWhitespace(ch) || ch == '\\') {
				throw new IllegalArgumentException(fieldName + " contains invalid characters");
			}
		}
	}

	private static boolean containsControlChars(String value) {
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch < 0x20 || ch == 0x7F) {
				return true;
			}
		}
		return false;
	}

	private static String trimToNull(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

}
