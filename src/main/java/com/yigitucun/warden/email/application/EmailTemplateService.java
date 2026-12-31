package com.yigitucun.warden.email.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.email.domain.DefaultEmailTemplates;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.EmailTemplateVariable;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.email.infrastructure.RealmEmailTemplateRepository;
import com.yigitucun.warden.realm.application.RealmCreatedEvent;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Realm-scoped email template management, SSTI-safe rendering, caching, and resilient dispatch.
 */
@Service
public class EmailTemplateService {

	private static final Logger log = LoggerFactory.getLogger(EmailTemplateService.class);
	private static final long CACHE_MAX_SIZE = 2_000;
	private static final Duration CACHE_TTL = Duration.ofMinutes(2);
	private static final int MAX_ASYNC_CONCURRENCY = 16;
	private static final DateTimeFormatter OCCURRED_AT_FORMATTER =
			DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC);

	private final RealmEmailTemplateRepository repository;
	private final RealmService realmService;
	private final RealmSmtpService realmSmtpService;
	private final RealmBrandingService realmBrandingService;
	private final OAuth2ClientService oauth2ClientService;
	private final EmailSender emailSender;
	private final WardenPublicUrl publicUrl;
	private final CacheInvalidationService cacheInvalidationService;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final AtomicLong cacheVersion = new AtomicLong();
	private final Cache<TemplateCacheKey, RealmEmailTemplate> cache = Caffeine.newBuilder()
			.maximumSize(CACHE_MAX_SIZE)
			.expireAfterWrite(CACHE_TTL)
			.build();
	private final ExecutorService asyncExecutor = Executors.newVirtualThreadPerTaskExecutor();
	private final Semaphore asyncPermits = new Semaphore(MAX_ASYNC_CONCURRENCY);

	@Autowired
	public EmailTemplateService(
			RealmEmailTemplateRepository repository,
			RealmService realmService,
			RealmSmtpService realmSmtpService,
			RealmBrandingService realmBrandingService,
			OAuth2ClientService oauth2ClientService,
			EmailSender emailSender,
			WardenPublicUrl publicUrl,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(
				repository,
				realmService,
				realmSmtpService,
				realmBrandingService,
				oauth2ClientService,
				emailSender,
				publicUrl,
				cacheInvalidationService,
				Clock.systemUTC(),
				transactionManager
		);
	}

	EmailTemplateService(
			RealmEmailTemplateRepository repository,
			RealmService realmService,
			RealmSmtpService realmSmtpService,
			RealmBrandingService realmBrandingService,
			OAuth2ClientService oauth2ClientService,
			EmailSender emailSender,
			WardenPublicUrl publicUrl,
			CacheInvalidationService cacheInvalidationService,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.realmService = realmService;
		this.realmSmtpService = realmSmtpService;
		this.realmBrandingService = realmBrandingService;
		this.oauth2ClientService = oauth2ClientService;
		this.emailSender = emailSender;
		this.publicUrl = publicUrl;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.clock = clock;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.cacheInvalidationService.register(
				CacheInvalidationService.CACHE_EMAIL_TEMPLATES,
				this::handleRemoteInvalidation
		);
	}

	@PreDestroy
	void shutdown() {
		this.asyncExecutor.shutdown();
		try {
			if (!this.asyncExecutor.awaitTermination(10, TimeUnit.SECONDS)) {
				this.asyncExecutor.shutdownNow();
			}
		}
		catch (InterruptedException ex) {
			this.asyncExecutor.shutdownNow();
			Thread.currentThread().interrupt();
		}
	}

	public List<RealmEmailTemplate> listByRealm(UUID realmId) {
		requireRealmId(realmId);
		List<RealmEmailTemplate> rows = executeRead(() -> this.repository.findAllByRealmId(realmId));
		Map<EmailTemplateKey, RealmEmailTemplate> byKey = new EnumMap<>(EmailTemplateKey.class);
		for (RealmEmailTemplate row : rows) {
			byKey.put(row.templateKey(), row);
		}
		List<RealmEmailTemplate> result = new ArrayList<>(EmailTemplateKey.values().length);
		for (EmailTemplateKey key : EmailTemplateKey.values()) {
			result.add(byKey.getOrDefault(key, DefaultEmailTemplates.defaultFor(realmId, key, null)));
		}
		return result;
	}

	public RealmEmailTemplate getOrDefault(UUID realmId, EmailTemplateKey templateKey) {
		requireRealmId(realmId);
		requireTemplateKey(templateKey);
		if (CacheInvalidationService.isInWriteTransaction()) {
			return this.repository.findByRealmIdAndTemplateKey(realmId, templateKey)
					.orElseGet(() -> DefaultEmailTemplates.defaultFor(realmId, templateKey, null));
		}
		TemplateCacheKey cacheKey = new TemplateCacheKey(realmId, templateKey);
		RealmEmailTemplate cached = this.cache.getIfPresent(cacheKey);
		if (cached != null) {
			return cached;
		}
		long version = this.cacheVersion.get();
		RealmEmailTemplate resolved = executeRead(() ->
				this.repository.findByRealmIdAndTemplateKey(realmId, templateKey)
						.orElseGet(() -> DefaultEmailTemplates.defaultFor(realmId, templateKey, null)));
		if (this.cacheVersion.get() == version) {
			this.cache.put(cacheKey, resolved);
		}
		return resolved;
	}

	public RealmEmailTemplate updateTemplate(
			UUID realmId,
			EmailTemplateKey templateKey,
			boolean enabled,
			String fromAddress,
			String subject,
			String bodyHtml,
			String bodyText,
			String redirectUrl,
			Integer urlLifetimeSeconds
	) {
		requireRealmId(realmId);
		requireTemplateKey(templateKey);

		String validatedFrom = EmailTemplateRenderer.validateFromTemplate(templateKey, fromAddress);
		String validatedSubject = EmailTemplateRenderer.validateSubjectTemplate(subject);
		String validatedBodyHtml = validateBodyHtml(bodyHtml);
		String validatedBodyText = validateBodyText(bodyText);

		String validatedRedirectUrl = null;
		Integer validatedLifetime = null;
		if (templateKey.supportsLinkSettings()) {
			Set<String> allowedOrigins = resolveAllowedRedirectOrigins(realmId);
			validatedRedirectUrl = EmailTemplateRenderer.validateRedirectUrl(redirectUrl, allowedOrigins);
			if (urlLifetimeSeconds != null) {
				if (urlLifetimeSeconds < RealmEmailTemplate.MIN_URL_LIFETIME_SECONDS
						|| urlLifetimeSeconds > RealmEmailTemplate.MAX_URL_LIFETIME_SECONDS) {
					throw new IllegalArgumentException(
							"URL lifetime must be between "
									+ RealmEmailTemplate.MIN_URL_LIFETIME_SECONDS
									+ " and "
									+ RealmEmailTemplate.MAX_URL_LIFETIME_SECONDS
									+ " seconds");
				}
				validatedLifetime = urlLifetimeSeconds;
			}
			else {
				validatedLifetime = templateKey.defaultUrlLifetimeSeconds();
			}
		}

		final String finalRedirectUrl = validatedRedirectUrl;
		final Integer finalLifetime = validatedLifetime;
		return executeWrite(() -> {
			this.realmService.getById(realmId);
			RealmEmailTemplate toSave = new RealmEmailTemplate(
					realmId,
					templateKey,
					enabled,
					validatedFrom,
					validatedSubject,
					validatedBodyHtml,
					validatedBodyText,
					finalRedirectUrl,
					finalLifetime,
					now()
			);
			RealmEmailTemplate saved = this.repository.save(toSave);
			evict(realmId, templateKey);
			return saved;
		});
	}

	public RealmEmailTemplate resetToDefault(UUID realmId, EmailTemplateKey templateKey) {
		requireRealmId(realmId);
		requireTemplateKey(templateKey);
		return executeWrite(() -> {
			this.realmService.getById(realmId);
			RealmEmailTemplate factory = DefaultEmailTemplates.defaultFor(realmId, templateKey, now());
			RealmEmailTemplate saved = this.repository.save(factory);
			evict(realmId, templateKey);
			return saved;
		});
	}

	public boolean isAllowedRedirectUrl(UUID realmId, String redirectUrl) {
		if (realmId == null || redirectUrl == null || redirectUrl.isBlank()) {
			return false;
		}
		try {
			EmailTemplateRenderer.validateRedirectUrl(redirectUrl, resolveAllowedRedirectOrigins(realmId));
			return true;
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
	}

	public RenderedTemplateResult renderPreview(
			Realm realm,
			EmailTemplateKey templateKey,
			String draftFrom,
			String draftSubject,
			String draftBodyHtml,
			String draftBodyText,
			Integer draftLifetimeSeconds
	) {
		requireTemplateKey(templateKey);
		RealmSmtpSettings smtp = this.realmSmtpService.getOrDefaults(realm.id());
		RealmBranding branding = this.realmBrandingService.getOrDefaults(realm.id());
		Map<String, String> variables = buildSampleVariables(realm, smtp, branding, templateKey, draftLifetimeSeconds);

		String resolvedFrom = resolveDisplayFromHeader(templateKey, draftFrom, smtp, variables);
		String resolvedSubject = EmailTemplateRenderer.renderHeader(templateKey, draftSubject, variables);
		String resolvedHtml = EmailTemplateRenderer.renderHtml(templateKey, draftBodyHtml, variables);
		String resolvedText = EmailTemplateRenderer.renderText(templateKey, draftBodyText, variables);
		return new RenderedTemplateResult(resolvedFrom, "", resolvedSubject, resolvedText, resolvedHtml);
	}

	public void sendTestEmail(Realm realm, EmailTemplateKey templateKey, String recipientEmail) {
		requireTemplateKey(templateKey);
		if (!RealmSmtpService.isValidEmail(recipientEmail)) {
			throw new IllegalArgumentException("Recipient email address must be valid");
		}
		RealmSmtpSettings smtp = this.realmSmtpService.getOrDefaults(realm.id());
		if (!smtp.enabled()) {
			throw new EmailDeliveryException("SMTP is not enabled for this realm");
		}
		RealmEmailTemplate template = getOrDefault(realm.id(), templateKey);
		RealmBranding branding = this.realmBrandingService.getOrDefaults(realm.id());
		Map<String, String> variables = buildSampleVariables(
				realm, smtp, branding, templateKey, template.effectiveUrlLifetimeSeconds());

		String fromOverride = resolveFromOverride(templateKey, template.fromAddress(), variables);
		String resolvedFrom = resolveDisplayFromHeader(templateKey, template.fromAddress(), smtp, variables);
		String subject = "[TEST] " + EmailTemplateRenderer.renderHeader(templateKey, template.subject(), variables);
		subject = EmailTemplateRenderer.sanitizeHeaderValue(subject);
		String htmlBody = EmailTemplateRenderer.renderHtml(templateKey, template.bodyHtml(), variables);
		String plainTextBody = EmailTemplateRenderer.renderText(templateKey, template.bodyText(), variables);

		RenderedTemplateResult rendered = new RenderedTemplateResult(
				resolvedFrom, fromOverride, subject, plainTextBody, htmlBody);
		dispatchRendered(realm.id(), recipientEmail.trim(), rendered);
	}

	public boolean sendTransactionalEmail(
			Realm realm,
			EmailTemplateKey templateKey,
			User user,
			String clientKey,
			Map<String, String> extraVariables
	) {
		if (realm == null || user == null) {
			return false;
		}
		return sendTransactionalEmail(realm, templateKey, EmailRecipient.fromUser(user), clientKey, extraVariables);
	}

	public boolean sendTransactionalEmail(
			Realm realm,
			EmailTemplateKey templateKey,
			EmailRecipient recipient,
			String clientKey,
			Map<String, String> extraVariables
	) {
		if (realm == null || templateKey == null || recipient == null
				|| !RealmSmtpService.isValidEmail(recipient.email())) {
			return false;
		}
		RealmEmailTemplate template = getOrDefault(realm.id(), templateKey);
		if (!template.enabled()) {
			return false;
		}
		RealmSmtpSettings smtp = this.realmSmtpService.getOrDefaults(realm.id());
		if (!smtp.enabled()) {
			return false;
		}
		RenderedTemplateResult rendered = renderForRecipient(realm, template, smtp, recipient, clientKey, extraVariables);
		try {
			dispatchRendered(realm.id(), recipient.email().trim(), rendered);
			return true;
		}
		catch (EmailDeliveryException ex) {
			log.warn("Failed to deliver {} email in realm {}", templateKey.name(), realm.id());
			return false;
		}
	}

	/**
	 * Synchronously renders and sends a transactional email, throwing {@link EmailDeliveryException}
	 * when the template or email provider is disabled, recipient is invalid, or delivery fails.
	 */
	public void sendTransactionalEmailOrThrow(
			Realm realm,
			EmailTemplateKey templateKey,
			EmailRecipient recipient,
			String clientKey,
			Map<String, String> extraVariables
	) {
		if (realm == null || templateKey == null || recipient == null
				|| !RealmSmtpService.isValidEmail(recipient.email())) {
			throw new EmailDeliveryException("A valid realm, template, and recipient email are required");
		}
		RealmEmailTemplate template = getOrDefault(realm.id(), templateKey);
		if (!template.enabled()) {
			throw new EmailDeliveryException("Email template " + templateKey.name() + " is disabled for this realm");
		}
		RealmSmtpSettings smtp = this.realmSmtpService.getOrDefaults(realm.id());
		if (!smtp.enabled()) {
			throw new EmailDeliveryException("Email provider is not enabled for this realm");
		}
		RenderedTemplateResult rendered = renderForRecipient(realm, template, smtp, recipient, clientKey, extraVariables);
		dispatchRendered(realm.id(), recipient.email().trim(), rendered);
	}

	/**
	 * Dispatches a notification email asynchronously after any enclosing transaction commits.
	 * Never throws and never stalls authentication, registration, or password flows.
	 */
	public void sendSecurityNotificationAsync(
			UUID realmId,
			EmailTemplateKey templateKey,
			EmailRecipient recipient,
			String clientKey,
			Map<String, String> extraVariables
	) {
		if (realmId == null || templateKey == null || recipient == null
				|| !RealmSmtpService.isValidEmail(recipient.email())) {
			return;
		}
		Map<String, String> copiedExtras = extraVariables != null ? Map.copyOf(extraVariables) : Map.of();
		CacheInvalidationService.runAfterCommit(() -> {
			try {
				RealmEmailTemplate template = getOrDefault(realmId, templateKey);
				if (!template.enabled()) {
					return;
				}
				RealmSmtpSettings smtp = this.realmSmtpService.getOrDefaults(realmId);
				if (!smtp.enabled()) {
					return;
				}
				if (!this.asyncPermits.tryAcquire()) {
					log.warn("Skipping async {} email for realm {}: dispatch queue full", templateKey.name(), realmId);
					return;
				}
				this.asyncExecutor.submit(() -> {
					try {
						Realm realm = this.realmService.findById(realmId).orElse(null);
						if (realm == null) {
							return;
						}
						RenderedTemplateResult rendered = renderForRecipient(
								realm, template, smtp, recipient, clientKey, copiedExtras);
						dispatchRendered(realmId, recipient.email().trim(), rendered);
					}
					catch (Throwable ex) {
						log.warn("Failed async {} email dispatch in realm {}: {}",
								templateKey.name(), realmId, ex.getClass().getSimpleName());
					}
					finally {
						this.asyncPermits.release();
					}
				});
			}
			catch (Throwable ex) {
				log.warn("Unable to schedule async {} email in realm {}: {}",
						templateKey.name(), realmId, ex.getClass().getSimpleName());
			}
		});
	}

	@EventListener
	public void onRealmCreated(RealmCreatedEvent event) {
		if (event == null || event.realmId() == null) {
			return;
		}
		List<RealmEmailTemplate> defaults = DefaultEmailTemplates.allDefaultsFor(event.realmId(), now());
		this.repository.insertDefaultsIfAbsent(event.realmId(), defaults);
		evictRealm(event.realmId());
	}

	public void clearCache() {
		this.cacheVersion.incrementAndGet();
		this.cache.invalidateAll();
	}

	public static String formatUtcTimestamp(Instant instant) {
		return OCCURRED_AT_FORMATTER.format(instant != null ? instant : Instant.now());
	}

	public Set<String> resolveAllowedRedirectOrigins(UUID realmId) {
		Set<String> origins = new LinkedHashSet<>();
		String publicOrigin = EmailTemplateRenderer.normalizeOrigin(this.publicUrl.baseUrl());
		if (publicOrigin != null) {
			origins.add(publicOrigin);
		}
		List<OAuth2Client> clients = executeRead(() -> this.oauth2ClientService.findAllByRealm(realmId));
		for (OAuth2Client client : clients) {
			if (client.redirectUris() != null) {
				for (String uri : client.redirectUris()) {
					String origin = EmailTemplateRenderer.normalizeOrigin(uri);
					if (origin != null) {
						origins.add(origin);
					}
				}
			}
			if (client.postLogoutRedirectUris() != null) {
				for (String uri : client.postLogoutRedirectUris()) {
					String origin = EmailTemplateRenderer.normalizeOrigin(uri);
					if (origin != null) {
						origins.add(origin);
					}
				}
			}
		}
		return origins;
	}

	private RenderedTemplateResult renderForRecipient(
			Realm realm,
			RealmEmailTemplate template,
			RealmSmtpSettings smtp,
			EmailRecipient recipient,
			String clientKey,
			Map<String, String> extraVariables
	) {
		RealmBranding branding = this.realmBrandingService.getOrDefaults(realm.id());
		Map<String, String> variables = buildRealVariables(
				realm, smtp, branding, recipient, clientKey, template, extraVariables);

		String fromOverride = resolveFromOverride(template.templateKey(), template.fromAddress(), variables);
		String displayFrom = resolveDisplayFromHeader(template.templateKey(), template.fromAddress(), smtp, variables);
		String subject = EmailTemplateRenderer.renderHeader(template.templateKey(), template.subject(), variables);
		String htmlBody = EmailTemplateRenderer.renderHtml(template.templateKey(), template.bodyHtml(), variables);
		String plainTextBody = EmailTemplateRenderer.renderText(template.templateKey(), template.bodyText(), variables);
		return new RenderedTemplateResult(displayFrom, fromOverride, subject, plainTextBody, htmlBody);
	}

	private Map<String, String> buildRealVariables(
			Realm realm,
			RealmSmtpSettings smtp,
			RealmBranding branding,
			EmailRecipient recipient,
			String clientKey,
			RealmEmailTemplate template,
			Map<String, String> extraVariables
	) {
		Map<String, String> vars = new LinkedHashMap<>();
		String realmDisplay = nonBlankOr(branding.displayName(), nonBlankOr(realm.displayName(), realm.name()));
		String supportUrl = branding.supportUrl() != null ? branding.supportUrl() : "";
		String supportEmail = resolveSupportEmail(branding, smtp);

		String appClientId = "";
		String appName = "";
		if (clientKey != null && !clientKey.isBlank()) {
			OAuth2Client client = this.oauth2ClientService.findByClientId(realm.id(), clientKey.trim()).orElse(null);
			if (client != null) {
				appClientId = client.clientId();
				appName = nonBlankOr(client.clientName(), client.clientId());
			}
		}

		vars.put("realm.name", realmDisplay);
		vars.put("support_email", supportEmail);
		vars.put("support_url", supportUrl);
		vars.put("application.name", appName);
		vars.put("application.client_id", appClientId);
		vars.put("user.email", nonNull(recipient.email()));
		vars.put("user.username", nonNull(recipient.username()));
		vars.put("user.name", recipient.fullName());
		vars.put("user.given_name", nonNull(recipient.firstName()));
		vars.put("user.family_name", nonNull(recipient.lastName()));

		if (template.templateKey() == EmailTemplateKey.WELCOME_EMAIL) {
			vars.put("login_url", this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/login");
		}
		if (template.templateKey().supportsLinkSettings()) {
			int minutes = Math.max(1, Math.round(template.effectiveUrlLifetimeSeconds() / 60.0f));
			vars.put("url_lifetime_minutes", Integer.toString(minutes));
		}
		if (extraVariables != null) {
			for (Map.Entry<String, String> entry : extraVariables.entrySet()) {
				if (entry.getKey() != null && template.templateKey().allowedVariableNames().contains(entry.getKey())) {
					vars.put(entry.getKey(), nonNull(entry.getValue()));
				}
			}
		}
		return vars;
	}

	private Map<String, String> buildSampleVariables(
			Realm realm,
			RealmSmtpSettings smtp,
			RealmBranding branding,
			EmailTemplateKey templateKey,
			Integer lifetimeSeconds
	) {
		Map<String, String> vars = new LinkedHashMap<>();
		for (EmailTemplateVariable variable : templateKey.allVariables()) {
			vars.put(variable.name(), variable.sampleValue());
		}
		String realmDisplay = nonBlankOr(branding.displayName(), nonBlankOr(realm.displayName(), realm.name()));
		vars.put("realm.name", realmDisplay);
		if (branding.supportUrl() != null && !branding.supportUrl().isBlank()) {
			vars.put("support_url", branding.supportUrl());
		}
		String supportEmail = resolveSupportEmail(branding, smtp);
		if (!supportEmail.isBlank()) {
			vars.put("support_email", supportEmail);
		}
		if (templateKey == EmailTemplateKey.VERIFICATION_EMAIL) {
			vars.put("url", this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/verify-email?token=sample-preview-token");
		}
		else if (templateKey == EmailTemplateKey.PASSWORD_RESET) {
			vars.put("url", this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/reset-password?token=sample-preview-token");
		}
		else if (templateKey == EmailTemplateKey.USER_INVITATION) {
			vars.put("url", this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/invitations/accept?token=sample-preview-token");
		}
		else if (templateKey == EmailTemplateKey.PASSWORDLESS_MAGIC_LINK) {
			vars.put("url", this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/login/magic?token=sample-preview-token");
		}
		else if (templateKey == EmailTemplateKey.WELCOME_EMAIL) {
			vars.put("login_url", this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/login");
		}
		if (templateKey.supportsLinkSettings()) {
			int seconds = lifetimeSeconds != null
					? Math.clamp(lifetimeSeconds, RealmEmailTemplate.MIN_URL_LIFETIME_SECONDS, RealmEmailTemplate.MAX_URL_LIFETIME_SECONDS)
					: (templateKey.defaultUrlLifetimeSeconds() != null ? templateKey.defaultUrlLifetimeSeconds() : 3_600);
			vars.put("url_lifetime_minutes", Integer.toString(Math.max(1, Math.round(seconds / 60.0f))));
		}
		vars.put("occurred_at", formatUtcTimestamp(Instant.now(this.clock)));
		return vars;
	}

	private void dispatchRendered(UUID realmId, String toAddress, RenderedTemplateResult rendered) {
		if (rendered.fromAddressOverride() != null && !rendered.fromAddressOverride().isBlank()) {
			this.emailSender.send(
					realmId,
					rendered.fromAddressOverride(),
					toAddress,
					rendered.subject(),
					rendered.plainTextBody(),
					rendered.htmlBody()
			);
		}
		else {
			this.emailSender.send(
					realmId,
					toAddress,
					rendered.subject(),
					rendered.plainTextBody(),
					rendered.htmlBody()
			);
		}
	}

	private static String resolveFromOverride(
			EmailTemplateKey templateKey,
			String rawFromTemplate,
			Map<String, String> variables
	) {
		if (rawFromTemplate == null || rawFromTemplate.isBlank()) {
			return "";
		}
		String rendered = EmailTemplateRenderer.renderHeader(templateKey, rawFromTemplate, variables);
		return EmailTemplateRenderer.parseFromHeader(rendered) != null ? rendered : "";
	}

	private static String resolveDisplayFromHeader(
			EmailTemplateKey templateKey,
			String rawFromTemplate,
			RealmSmtpSettings smtp,
			Map<String, String> variables
	) {
		String override = resolveFromOverride(templateKey, rawFromTemplate, variables);
		if (!override.isEmpty()) {
			return override;
		}
		if (smtp.fromAddress() != null && !smtp.fromAddress().isBlank()) {
			if (smtp.fromName() != null && !smtp.fromName().isBlank()) {
				return EmailTemplateRenderer.sanitizeHeaderValue(smtp.fromName())
						+ " <" + smtp.fromAddress().trim() + ">";
			}
			return smtp.fromAddress().trim();
		}
		return "no-reply@example.com";
	}

	private static String resolveSupportEmail(RealmBranding branding, RealmSmtpSettings smtp) {
		if (branding.supportUrl() != null && branding.supportUrl().toLowerCase(Locale.ROOT).startsWith("mailto:")) {
			String ssp = branding.supportUrl().substring("mailto:".length());
			int qIdx = ssp.indexOf('?');
			String addr = (qIdx >= 0 ? ssp.substring(0, qIdx) : ssp).trim();
			if (RealmSmtpService.isValidEmail(addr)) {
				return addr;
			}
		}
		if (smtp.fromAddress() != null && !smtp.fromAddress().isBlank()) {
			return smtp.fromAddress().trim();
		}
		return "";
	}

	private void evict(UUID realmId, EmailTemplateKey key) {
		this.cacheInvalidationService.publish(
				CacheInvalidationService.CACHE_EMAIL_TEMPLATES,
				realmId + "/" + key.name()
		);
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			this.cache.invalidate(new TemplateCacheKey(realmId, key));
		});
	}

	private void evictRealm(UUID realmId) {
		this.cacheInvalidationService.publish(
				CacheInvalidationService.CACHE_EMAIL_TEMPLATES,
				realmId.toString()
		);
		CacheInvalidationService.runAfterCommit(() -> {
			this.cacheVersion.incrementAndGet();
			for (EmailTemplateKey key : EmailTemplateKey.values()) {
				this.cache.invalidate(new TemplateCacheKey(realmId, key));
			}
		});
	}

	private void handleRemoteInvalidation(String key) {
		if (CacheInvalidationPayload.WILDCARD.equals(key)) {
			clearCache();
			return;
		}
		int slash = key.indexOf('/');
		if (slash > 0 && slash < key.length() - 1) {
			try {
				UUID realmId = UUID.fromString(key.substring(0, slash));
				EmailTemplateKey templateKey = EmailTemplateKey.parse(key.substring(slash + 1)).orElse(null);
				if (templateKey != null) {
					this.cacheVersion.incrementAndGet();
					this.cache.invalidate(new TemplateCacheKey(realmId, templateKey));
					return;
				}
			}
			catch (IllegalArgumentException ignored) {
				return;
			}
		}
		try {
			UUID realmId = UUID.fromString(key);
			this.cacheVersion.incrementAndGet();
			for (EmailTemplateKey templateKey : EmailTemplateKey.values()) {
				this.cache.invalidate(new TemplateCacheKey(realmId, templateKey));
			}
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

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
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

	private static String validateBodyHtml(String bodyHtml) {
		if (bodyHtml == null || bodyHtml.isBlank()) {
			throw new IllegalArgumentException("HTML body is required");
		}
		if (bodyHtml.length() > RealmEmailTemplate.MAX_BODY_HTML_LENGTH) {
			throw new IllegalArgumentException(
					"HTML body must not exceed " + RealmEmailTemplate.MAX_BODY_HTML_LENGTH + " characters");
		}
		return bodyHtml;
	}

	private static String validateBodyText(String bodyText) {
		if (bodyText == null) {
			return "";
		}
		if (bodyText.length() > RealmEmailTemplate.MAX_BODY_TEXT_LENGTH) {
			throw new IllegalArgumentException(
					"Plain text body must not exceed " + RealmEmailTemplate.MAX_BODY_TEXT_LENGTH + " characters");
		}
		return bodyText;
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static void requireTemplateKey(EmailTemplateKey key) {
		if (key == null) {
			throw new IllegalArgumentException("Template key must not be null");
		}
	}

	private static String nonNull(String value) {
		return value != null ? value : "";
	}

	private static String nonBlankOr(String preferred, String fallback) {
		if (preferred != null && !preferred.isBlank()) {
			return preferred.trim();
		}
		return fallback != null ? fallback.trim() : "";
	}

	private record TemplateCacheKey(UUID realmId, EmailTemplateKey templateKey) {
	}

	public record RenderedTemplateResult(
			String displayFrom,
			String fromAddressOverride,
			String subject,
			String plainTextBody,
			String htmlBody
	) {
	}

}
