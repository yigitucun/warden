package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.accesscontrol.application.WaitlistPage;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule;
import com.yigitucun.warden.accesscontrol.domain.WaitlistEntry;
import com.yigitucun.warden.accesscontrol.domain.WaitlistStatus;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;

public final class AccessControlApiDtos {

	private AccessControlApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record WaitlistEntryResponse(
			UUID id,
			UUID realmId,
			String email,
			String displayName,
			String note,
			WaitlistStatus status,
			UUID reviewedBy,
			String reviewedByName,
			Instant reviewedAt,
			UUID invitationId,
			Instant createdAt,
			Instant updatedAt
	) {

		public static WaitlistEntryResponse from(WaitlistEntry entry) {
			return new WaitlistEntryResponse(
					entry.id(),
					entry.realmId(),
					entry.email(),
					entry.displayName(),
					entry.note(),
					entry.status(),
					entry.reviewedBy(),
					entry.reviewedByName(),
					entry.reviewedAt(),
					entry.invitationId(),
					entry.createdAt(),
					entry.updatedAt()
			);
		}

	}

	public record WaitlistPageResponse(
			List<WaitlistEntryResponse> items,
			int page,
			int pageSize,
			long totalItems,
			int totalPages
	) {

		public WaitlistPageResponse {
			items = items == null ? List.of() : List.copyOf(items);
		}

		public static WaitlistPageResponse from(WaitlistPage page) {
			return new WaitlistPageResponse(
					page.items().stream().map(WaitlistEntryResponse::from).toList(),
					page.page(),
					page.pageSize(),
					page.totalItems(),
					page.totalPages()
			);
		}

	}

	public record ApproveWaitlistRequest(
			List<UUID> roleIds,
			String clientId
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record AccessRuleResponse(
			UUID id,
			UUID realmId,
			AccessRuleType ruleType,
			AccessRuleMatchType matchType,
			String value,
			String reason,
			Instant createdAt
	) {

		public static AccessRuleResponse from(RealmAccessRule rule) {
			return new AccessRuleResponse(
					rule.id(),
					rule.realmId(),
					rule.ruleType(),
					rule.matchType(),
					rule.value(),
					rule.reason(),
					rule.createdAt()
			);
		}

	}

	public record CreateAccessRuleRequest(
			AccessRuleType ruleType,
			AccessRuleMatchType matchType,
			String value,
			String reason
	) {
	}

	public record SignupProtectionResponse(
			boolean blockDisposableEmails,
			boolean blockEmailSubaddresses,
			boolean preventUserEnumeration,
			int disposableDomainCount
	) {

		public static SignupProtectionResponse from(RealmAttackProtection settings, int disposableDomainCount) {
			return new SignupProtectionResponse(
					settings.blockDisposableEmails(),
					settings.blockEmailSubaddresses(),
					settings.preventUserEnumeration(),
					disposableDomainCount
			);
		}

	}

	public record UpdateSignupProtectionRequest(
			Boolean blockDisposableEmails,
			Boolean blockEmailSubaddresses,
			Boolean preventUserEnumeration
	) {
	}

}
