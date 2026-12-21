package com.yigitucun.warden.forwardauth.web;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.domain.RealmForwardAuth;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.util.MimeTypeUtils;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ForwardAuthController {

	public static final String HEADER_USER = "X-Warden-User";
	public static final String HEADER_SUBJECT = "X-Warden-Subject";
	public static final String HEADER_EMAIL = "X-Warden-Email";
	public static final String HEADER_ROLES = "X-Warden-Roles";
	public static final String HEADER_GROUPS = "X-Warden-Groups";
	public static final String HEADER_REALM = "X-Warden-Realm";

	public static final String REDIRECT_PARAM = "rd";

	private final RealmForwardAuthService forwardAuthService;
	private final UserService userService;
	private final GroupService groupService;

	public ForwardAuthController(
			RealmForwardAuthService forwardAuthService,
			UserService userService,
			GroupService groupService
	) {
		this.forwardAuthService = forwardAuthService;
		this.userService = userService;
		this.groupService = groupService;
	}

	@RequestMapping(value = "/realms/{realm}/outpost/auth", method = { RequestMethod.GET, RequestMethod.HEAD })
	public ResponseEntity<Void> authenticate(
			@RequestParam(name = "mode", required = false) @Nullable String mode,
			@RequestParam(name = "role", required = false) @Nullable List<String> requiredRolesParam,
			@RequestParam(name = "group", required = false) @Nullable List<String> requiredGroupsParam,
			@Nullable Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = RealmContext.current();
		RealmForwardAuth config = this.forwardAuthService.getOrDefaults(realm.id());
		if (!config.enabled()) {
			return noStore(HttpStatus.FORBIDDEN);
		}

		// Never read or trust X-Forwarded-Prefix.
		String forwardedProto = resolveForwardedProto(request);
		String forwardedHost = resolveForwardedHost(request);
		String forwardedUri = request.getHeader("X-Forwarded-Uri");

		Optional<String> validatedReturnUrl = this.forwardAuthService.buildValidatedReturnUrl(
				config,
				forwardedProto,
				forwardedHost,
				forwardedUri
		);
		if (validatedReturnUrl.isEmpty()) {
			return noStore(HttpStatus.BAD_REQUEST);
		}

		WardenUserDetails userDetails = resolveAuthenticatedUserInRealm(authentication, realm);
		if (userDetails == null) {
			return unauthenticatedResponse(request, realm, mode, validatedReturnUrl.get());
		}

		User user = this.userService.findById(realm.id(), userDetails.getUserId())
				.filter(User::enabled)
				.orElse(null);
		if (user == null) {
			return unauthenticatedResponse(request, realm, mode, validatedReturnUrl.get());
		}

		List<String> effectiveRoles = new ArrayList<>(
				this.groupService.findEffectiveRoleNamesByUser(realm.id(), user.id()));
		Collections.sort(effectiveRoles);

		List<String> groups = new ArrayList<>(
				this.groupService.findGroupNamesByUser(realm.id(), user.id()));
		Collections.sort(groups);

		Set<String> requiredRoles = parseFilterValues(requiredRolesParam);
		if (!requiredRoles.isEmpty() && !effectiveRoles.containsAll(requiredRoles)) {
			return noStore(HttpStatus.FORBIDDEN);
		}

		Set<String> requiredGroups = parseFilterValues(requiredGroupsParam);
		if (!requiredGroups.isEmpty() && !groups.containsAll(requiredGroups)) {
			return noStore(HttpStatus.FORBIDDEN);
		}

		HttpHeaders headers = new HttpHeaders();
		headers.setCacheControl(CacheControl.noStore());
		headers.set(HEADER_USER, RealmForwardAuthService.sanitizeHeaderValue(user.username()));
		headers.set(HEADER_SUBJECT, RealmForwardAuthService.sanitizeHeaderValue(user.id().toString()));
		if (user.email() != null && !user.email().isBlank()) {
			headers.set(HEADER_EMAIL, RealmForwardAuthService.sanitizeHeaderValue(user.email()));
		}
		headers.set(HEADER_ROLES, RealmForwardAuthService.sanitizeHeaderValue(String.join(",", effectiveRoles)));
		headers.set(HEADER_GROUPS, RealmForwardAuthService.sanitizeHeaderValue(String.join(",", groups)));
		headers.set(HEADER_REALM, RealmForwardAuthService.sanitizeHeaderValue(realm.name()));
		return new ResponseEntity<>(headers, HttpStatus.OK);
	}

	private static ResponseEntity<Void> unauthenticatedResponse(
			HttpServletRequest request,
			Realm realm,
			@Nullable String mode,
			String returnUrl
	) {
		if ("401".equals(mode) || !prefersHtml(request)) {
			return noStore(HttpStatus.UNAUTHORIZED);
		}
		String encodedReturnUrl = URLEncoder.encode(returnUrl, StandardCharsets.UTF_8);
		String loginUrl = "/realms/" + realm.name() + "/login?"
				+ REDIRECT_PARAM + "=" + encodedReturnUrl;
		HttpHeaders headers = new HttpHeaders();
		headers.setCacheControl(CacheControl.noStore());
		headers.set(HttpHeaders.LOCATION, loginUrl);
		return new ResponseEntity<>(headers, HttpStatus.FOUND);
	}

	private static ResponseEntity<Void> noStore(HttpStatus status) {
		HttpHeaders headers = new HttpHeaders();
		headers.setCacheControl(CacheControl.noStore());
		return new ResponseEntity<>(headers, status);
	}

	private static @Nullable WardenUserDetails resolveAuthenticatedUserInRealm(
			@Nullable Authentication authentication,
			Realm realm
	) {
		if (authentication == null || !authentication.isAuthenticated()) {
			return null;
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return null;
		}
		return realm.id().equals(userDetails.getRealmId()) ? userDetails : null;
	}

	private static @Nullable String resolveForwardedHost(HttpServletRequest request) {
		String header = request.getHeader("X-Forwarded-Host");
		if (header != null) {
			return header;
		}
		// Fallback when Spring's ForwardedHeaderFilter has already consumed X-Forwarded-Host into request serverName/port
		String serverName = request.getServerName();
		if (serverName == null || serverName.isBlank()) {
			return null;
		}
		int port = request.getServerPort();
		String scheme = request.getScheme();
		boolean defaultPort = ("http".equalsIgnoreCase(scheme) && port == 80)
				|| ("https".equalsIgnoreCase(scheme) && port == 443)
				|| port <= 0;
		return defaultPort ? serverName : serverName + ":" + port;
	}

	private static @Nullable String resolveForwardedProto(HttpServletRequest request) {
		String header = request.getHeader("X-Forwarded-Proto");
		if (header != null) {
			return header;
		}
		return request.getScheme();
	}

	private static Set<String> parseFilterValues(@Nullable List<String> rawValues) {
		if (rawValues == null || rawValues.isEmpty()) {
			return Set.of();
		}
		Set<String> result = new LinkedHashSet<>();
		for (String entry : rawValues) {
			if (entry == null || entry.isBlank()) {
				continue;
			}
			for (String token : entry.split(",")) {
				String trimmed = token.trim();
				if (!trimmed.isEmpty()) {
					result.add(trimmed);
				}
			}
		}
		return result;
	}

	private static boolean prefersHtml(HttpServletRequest request) {
		String acceptHeader = request.getHeader(HttpHeaders.ACCEPT);
		if (acceptHeader == null || acceptHeader.isBlank()) {
			return false;
		}
		try {
			List<MediaType> mediaTypes = MediaType.parseMediaTypes(acceptHeader);
			MimeTypeUtils.sortBySpecificity(mediaTypes);
			for (MediaType mediaType : mediaTypes) {
				if (mediaType.isWildcardType()) {
					continue;
				}
				if (MediaType.TEXT_HTML.isCompatibleWith(mediaType)
						|| MediaType.APPLICATION_XHTML_XML.isCompatibleWith(mediaType)) {
					return mediaType.getQualityValue() > 0;
				}
				if (MediaType.APPLICATION_JSON.isCompatibleWith(mediaType)
						|| MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(mediaType)) {
					return false;
				}
			}
		}
		catch (InvalidMediaTypeException ignored) {
			return false;
		}
		return false;
	}

}
