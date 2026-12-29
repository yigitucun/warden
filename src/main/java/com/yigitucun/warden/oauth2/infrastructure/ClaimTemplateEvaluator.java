package com.yigitucun.warden.oauth2.infrastructure;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.BiConsumer;

import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.user.application.UserMetadataValidator;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;

final class ClaimTemplateEvaluator {

	private ClaimTemplateEvaluator() {
	}

	static boolean needsUser(List<ClaimTemplateRule> rules, boolean accessToken, boolean idToken) {
		for (ClaimTemplateRule rule : rules) {
			if (!matchesTokenType(rule, accessToken, idToken)) {
				continue;
			}
			ClaimTemplateSource source = rule.source();
			if (source == ClaimTemplateSource.USER_PUBLIC_METADATA
					|| source == ClaimTemplateSource.USER_PRIVATE_METADATA
					|| source == ClaimTemplateSource.USER_EMAIL
					|| source == ClaimTemplateSource.USER_USERNAME) {
				return true;
			}
		}
		return false;
	}

	static boolean needsGroups(List<ClaimTemplateRule> rules, boolean accessToken, boolean idToken) {
		for (ClaimTemplateRule rule : rules) {
			if (!matchesTokenType(rule, accessToken, idToken)) {
				continue;
			}
			if (rule.source() == ClaimTemplateSource.USER_GROUPS) {
				return true;
			}
		}
		return false;
	}

	static boolean needsPermissions(List<ClaimTemplateRule> rules, boolean accessToken, boolean idToken) {
		for (ClaimTemplateRule rule : rules) {
			if (!matchesTokenType(rule, accessToken, idToken)) {
				continue;
			}
			if (rule.source() == ClaimTemplateSource.USER_PERMISSIONS) {
				return true;
			}
		}
		return false;
	}

	static void applyRules(
			List<ClaimTemplateRule> rules,
			boolean accessToken,
			boolean idToken,
			ClaimResolutionContext context,
			BiConsumer<String, Object> target
	) {
		if (rules == null || rules.isEmpty()) {
			return;
		}
		for (ClaimTemplateRule rule : rules) {
			if (rule == null || rule.source() == null || rule.target() == null) {
				continue;
			}
			if (!matchesTokenType(rule, accessToken, idToken)) {
				continue;
			}
			if (ClaimTemplateRule.isReservedClaim(rule.claimName())) {
				continue;
			}
			resolveValue(rule, context).ifPresent(value -> target.accept(rule.claimName(), value));
		}
	}

	private static boolean matchesTokenType(ClaimTemplateRule rule, boolean accessToken, boolean idToken) {
		if (rule.target() == null) {
			return false;
		}
		return (accessToken && rule.target().appliesToAccessToken())
				|| (idToken && rule.target().appliesToIdToken());
	}

	private static Optional<Object> resolveValue(ClaimTemplateRule rule, ClaimResolutionContext context) {
		ClaimTemplateSource source = rule.source();
		if (source.isUserSourced() && !context.hasUserPrincipal()) {
			return Optional.empty();
		}
		return switch (source) {
			case USER_PUBLIC_METADATA -> context.user() != null
					? UserMetadataValidator.resolveDottedPath(context.user().publicMetadata(), rule.path())
					: Optional.empty();
			case USER_PRIVATE_METADATA -> context.user() != null
					? UserMetadataValidator.resolveDottedPath(context.user().privateMetadata(), rule.path())
					: Optional.empty();
			case USER_ROLES -> Optional.of(new ArrayList<>(context.roles()));
			case USER_PERMISSIONS -> context.permissions() != null
					? Optional.of(new ArrayList<>(context.permissions()))
					: Optional.empty();
			case USER_GROUPS -> context.groups() != null
					? Optional.of(new ArrayList<>(context.groups()))
					: Optional.empty();
			case USER_EMAIL -> context.user() != null
					&& context.user().email() != null
					&& !context.user().email().isBlank()
					? Optional.of(context.user().email())
					: Optional.empty();
			case USER_USERNAME -> context.user() != null
					&& context.user().username() != null
					&& !context.user().username().isBlank()
					? Optional.of(context.user().username())
					: Optional.empty();
			case ORGANIZATION_ID -> context.orgGrant() != null && context.orgGrant().orgPublicId() != null
					? Optional.of(context.orgGrant().orgPublicId())
					: Optional.empty();
			case ORGANIZATION_SLUG -> context.orgGrant() != null && context.orgGrant().orgName() != null
					? Optional.of(context.orgGrant().orgName())
					: Optional.empty();
			case ORGANIZATION_ROLE -> context.orgGrant() != null
					? Optional.of(new ArrayList<>(context.orgGrant().orgRoles()))
					: Optional.empty();
			case STATIC -> Optional.ofNullable(rule.staticValue());
		};
	}

	record ClaimResolutionContext(
			boolean hasUserPrincipal,
			@Nullable User user,
			List<String> roles,
			@Nullable List<String> groups,
			@Nullable List<String> permissions,
			OrganizationGrantContext.@Nullable ResolvedOrganizationGrant orgGrant
	) {

		ClaimResolutionContext {
			roles = roles == null ? List.of() : List.copyOf(roles);
		}

		ClaimResolutionContext(
				boolean hasUserPrincipal,
				@Nullable User user,
				List<String> roles,
				@Nullable List<String> groups,
				OrganizationGrantContext.@Nullable ResolvedOrganizationGrant orgGrant
		) {
			this(hasUserPrincipal, user, roles, groups, null, orgGrant);
		}

		static ClaimResolutionContext forClientCredentials(
				OrganizationGrantContext.@Nullable ResolvedOrganizationGrant orgGrant
		) {
			return new ClaimResolutionContext(false, null, List.of(), null, null, orgGrant);
		}

	}

}
