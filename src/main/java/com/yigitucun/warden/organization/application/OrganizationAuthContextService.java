package com.yigitucun.warden.organization.application;

import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.web.ClientKeyResolver;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.oauth2.infrastructure.OrganizationParameterSupport;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.PendingOrganizationAuthContext;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Service;

@Service
public class OrganizationAuthContextService {

	private static final String SAVED_REQUEST_ATTRIBUTE = "SPRING_SECURITY_SAVED_REQUEST";
	private static final String REALMS_PREFIX = "/realms/";
	private static final String AUTHORIZE_SUFFIX = "/oauth2/authorize";

	private final OrganizationLookup organizationLookup;
	private final OAuth2ClientService clientService;
	private final Clock clock;

	@Autowired
	public OrganizationAuthContextService(
			OrganizationLookup organizationLookup,
			OAuth2ClientService clientService
	) {
		this(organizationLookup, clientService, Clock.systemUTC());
	}

	public OrganizationAuthContextService(
			OrganizationLookup organizationLookup,
			OAuth2ClientService clientService,
			Clock clock
	) {
		this.organizationLookup = organizationLookup;
		this.clientService = clientService;
		this.clock = clock;
	}

	public ResolvedOrganizationAuthContext resolve(Realm realm, HttpServletRequest request) {
		String pendingClientId = ClientKeyResolver.resolvePendingOAuth2ClientId(request, realm.name());
		return resolveForClient(realm, request, pendingClientId);
	}

	public ResolvedOrganizationAuthContext resolveForClient(
			Realm realm,
			HttpServletRequest request,
			@Nullable String pendingClientId
	) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		OAuth2Client client = (pendingClientId != null && !pendingClientId.isBlank())
				? this.clientService.findByClientId(realm.id(), pendingClientId.trim())
						.filter(OAuth2Client::enabled)
						.orElse(null)
				: null;

		SavedOrganizationParameter savedOrg = extractSavedRequestOrganization(request, realm.name());
		if (savedOrg.present()) {
			if (savedOrg.invalid() || savedOrg.value() == null) {
				return ResolvedOrganizationAuthContext.denied(client, pendingClientId, true);
			}
			if (client != null && client.loginExperience() == ClientLoginExperience.INDIVIDUALS) {
				return ResolvedOrganizationAuthContext.denied(client, pendingClientId, true);
			}
			Optional<Organization> orgOpt = this.organizationLookup.findByIdentifier(realm.id(), savedOrg.value());
			if (orgOpt.isEmpty()) {
				return ResolvedOrganizationAuthContext.denied(client, pendingClientId, true);
			}
			Organization org = orgOpt.get();
			if (client != null && !this.organizationLookup.isApplicationAllowed(realm.id(), org.id(), client)) {
				return ResolvedOrganizationAuthContext.denied(client, pendingClientId, true);
			}
			return ResolvedOrganizationAuthContext.resolved(org, client, pendingClientId, true);
		}

		PendingOrganizationAuthContext pending = getPendingContext(request, realm.id(), pendingClientId);
		if (pending != null) {
			if (client != null && client.loginExperience() == ClientLoginExperience.INDIVIDUALS) {
				return ResolvedOrganizationAuthContext.none(client, pendingClientId);
			}
			Optional<Organization> orgOpt = this.organizationLookup.findById(realm.id(), pending.organizationId());
			if (orgOpt.isEmpty()) {
				return ResolvedOrganizationAuthContext.denied(client, pendingClientId, false);
			}
			Organization org = orgOpt.get();
			if (client != null && !this.organizationLookup.isApplicationAllowed(realm.id(), org.id(), client)) {
				return ResolvedOrganizationAuthContext.denied(client, pendingClientId, false);
			}
			return ResolvedOrganizationAuthContext.resolved(org, client, pendingClientId, false);
		}

		if (client != null && client.loginExperience() == ClientLoginExperience.BUSINESS_USERS) {
			return ResolvedOrganizationAuthContext.discoveryRequired(client, pendingClientId);
		}
		return ResolvedOrganizationAuthContext.none(client, pendingClientId);
	}

	public boolean isMemberAllowed(Realm realm, ResolvedOrganizationAuthContext context, UUID userId) {
		if (context.status() == ResolvedOrganizationAuthContext.Status.NONE) {
			return true;
		}
		if (!context.isActive() || userId == null) {
			return false;
		}
		Organization org = context.organization();
		if (context.client() != null
				&& !this.organizationLookup.isApplicationAllowed(realm.id(), org.id(), context.client())) {
			return false;
		}
		return this.organizationLookup.isEffectiveMember(realm.id(), org.id(), userId);
	}

	public @Nullable PendingOrganizationAuthContext getPendingContext(
			HttpServletRequest request,
			UUID realmId,
			@Nullable String clientId
	) {
		if (request == null || realmId == null) {
			return null;
		}
		HttpSession session = request.getSession(false);
		if (session == null) {
			return null;
		}
		Object attr = session.getAttribute(PendingOrganizationAuthContext.SESSION_ATTRIBUTE);
		if (attr instanceof PendingOrganizationAuthContext pending && pending.matches(realmId, clientId)) {
			return pending;
		}
		return null;
	}

	public PendingOrganizationAuthContext setPendingContext(
			HttpServletRequest request,
			UUID realmId,
			@Nullable String clientId,
			Organization organization
	) {
		PendingOrganizationAuthContext context = new PendingOrganizationAuthContext(
				realmId,
				(clientId == null || clientId.isBlank()) ? null : clientId.trim(),
				organization.id(),
				organization.publicId(),
				organization.name(),
				organization.displayName(),
				Instant.now(this.clock)
		);
		HttpSession session = request.getSession(true);
		session.setAttribute(PendingOrganizationAuthContext.SESSION_ATTRIBUTE, context);
		return context;
	}

	public void clearPendingContext(HttpServletRequest request) {
		if (request == null) {
			return;
		}
		HttpSession session = request.getSession(false);
		if (session != null) {
			session.removeAttribute(PendingOrganizationAuthContext.SESSION_ATTRIBUTE);
		}
	}

	public static SavedOrganizationParameter extractSavedRequestOrganization(
			HttpServletRequest request,
			String realmName
	) {
		if (request == null || realmName == null || realmName.isBlank()) {
			return SavedOrganizationParameter.ABSENT;
		}
		HttpSession session = request.getSession(false);
		if (session == null) {
			return SavedOrganizationParameter.ABSENT;
		}
		Object attr = session.getAttribute(SAVED_REQUEST_ATTRIBUTE);
		if (!(attr instanceof SavedRequest savedRequest)) {
			return SavedOrganizationParameter.ABSENT;
		}
		String redirectUrl = savedRequest.getRedirectUrl();
		if (redirectUrl == null || redirectUrl.isBlank()) {
			return SavedOrganizationParameter.ABSENT;
		}
		String path;
		try {
			path = URI.create(redirectUrl).getRawPath();
		}
		catch (IllegalArgumentException ex) {
			return SavedOrganizationParameter.ABSENT;
		}
		if (path == null || path.isBlank()) {
			return SavedOrganizationParameter.ABSENT;
		}
		String contextPath = request.getContextPath();
		if (contextPath != null && !contextPath.isEmpty() && path.startsWith(contextPath)) {
			path = path.substring(contextPath.length());
		}
		String normalizedPath = ClientKeyResolver.normalizePathForMatching(path);
		if (!normalizedPath.startsWith(REALMS_PREFIX) || !normalizedPath.endsWith(AUTHORIZE_SUFFIX)) {
			return SavedOrganizationParameter.ABSENT;
		}
		String realmSegment = normalizedPath.substring(
				REALMS_PREFIX.length(), normalizedPath.length() - AUTHORIZE_SUFFIX.length());
		if (realmSegment.isEmpty() || realmSegment.indexOf('/') >= 0
				|| !realmSegment.equalsIgnoreCase(realmName.trim())) {
			return SavedOrganizationParameter.ABSENT;
		}
		String[] values = savedRequest.getParameterValues(OrganizationParameterSupport.ORGANIZATION_PARAMETER);
		if (values == null || values.length == 0) {
			return SavedOrganizationParameter.ABSENT;
		}
		try {
			Optional<String> extracted = OrganizationParameterSupport.extractOrganizationValues(values);
			return extracted
					.map(value -> new SavedOrganizationParameter(true, value, false))
					.orElse(new SavedOrganizationParameter(true, null, true));
		}
		catch (OrganizationParameterSupport.InvalidOrganizationParameterException ex) {
			return new SavedOrganizationParameter(true, null, true);
		}
	}

	public record SavedOrganizationParameter(boolean present, @Nullable String value, boolean invalid) {

		public static final SavedOrganizationParameter ABSENT = new SavedOrganizationParameter(false, null, false);

	}

	public record ResolvedOrganizationAuthContext(
			Status status,
			@Nullable Organization organization,
			@Nullable OAuth2Client client,
			@Nullable String pendingClientId,
			boolean explicitParameter
	) {

		public enum Status {
			NONE,
			RESOLVED,
			ORG_DISCOVERY_REQUIRED,
			DENIED
		}

		public static ResolvedOrganizationAuthContext none(
				@Nullable OAuth2Client client,
				@Nullable String pendingClientId
		) {
			return new ResolvedOrganizationAuthContext(Status.NONE, null, client, pendingClientId, false);
		}

		public static ResolvedOrganizationAuthContext resolved(
				Organization organization,
				@Nullable OAuth2Client client,
				@Nullable String pendingClientId,
				boolean explicitParameter
		) {
			return new ResolvedOrganizationAuthContext(
					Status.RESOLVED, organization, client, pendingClientId, explicitParameter);
		}

		public static ResolvedOrganizationAuthContext discoveryRequired(
				@Nullable OAuth2Client client,
				@Nullable String pendingClientId
		) {
			return new ResolvedOrganizationAuthContext(
					Status.ORG_DISCOVERY_REQUIRED, null, client, pendingClientId, false);
		}

		public static ResolvedOrganizationAuthContext denied(
				@Nullable OAuth2Client client,
				@Nullable String pendingClientId,
				boolean explicitParameter
		) {
			return new ResolvedOrganizationAuthContext(
					Status.DENIED, null, client, pendingClientId, explicitParameter);
		}

		public boolean isActive() {
			return this.status == Status.RESOLVED && this.organization != null;
		}

		public boolean isDenied() {
			return this.status == Status.DENIED;
		}

		public boolean requiresDiscovery() {
			return this.status == Status.ORG_DISCOVERY_REQUIRED;
		}

	}

}
