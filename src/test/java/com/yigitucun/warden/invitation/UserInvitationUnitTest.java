package com.yigitucun.warden.invitation;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.UserInvitationApiDtos.InvitationResponse;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.invitation.domain.InvitationStatus;
import com.yigitucun.warden.invitation.domain.UserInvitation;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

class UserInvitationUnitTest {

	@Test
	void suggestUsernameSanitizesEmailPrefix() {
		assertThat(UserInvitationService.suggestUsername("Jane.Doe+invite@example.com")).isEqualTo("jane.doe");
		assertThat(UserInvitationService.suggestUsername("___Alice__Smith___@example.com")).isEqualTo("alice.smith");
		assertThat(UserInvitationService.suggestUsername("bob!#$@example.com")).isEqualTo("bob");
		assertThat(UserInvitationService.suggestUsername("...@example.com")).isEqualTo("user");
		assertThat(UserInvitationService.suggestUsername("   ")).isEqualTo("");
	}

	@Test
	void sha256HexProduces64LowercaseHexCharsDeterministically() {
		String hash1 = UserInvitationService.sha256Hex("sample-raw-token");
		String hash2 = UserInvitationService.sha256Hex("sample-raw-token");
		String hash3 = UserInvitationService.sha256Hex("different-raw-token");

		assertThat(hash1).hasSize(64).matches("^[0-9a-f]{64}$");
		assertThat(hash1).isEqualTo(hash2);
		assertThat(hash1).isNotEqualTo(hash3);
	}

	@Test
	void statusTransitionsReflectAcceptedRevokedExpiredAndPending() {
		Instant now = Instant.parse("2026-12-26T12:00:00Z");
		UserInvitation pending = new UserInvitation(
				UUID.randomUUID(), UUID.randomUUID(), "alice@example.com", "a".repeat(64),
				null, null, "admin", now.plusSeconds(3600), null, null, now, now, now);
		assertThat(pending.status(now)).isEqualTo(InvitationStatus.PENDING);

		UserInvitation expired = new UserInvitation(
				pending.id(), pending.realmId(), pending.email(), pending.tokenHash(),
				null, null, "admin", now.minusSeconds(1), null, null, now, now, now);
		assertThat(expired.status(now)).isEqualTo(InvitationStatus.EXPIRED);

		UserInvitation revoked = new UserInvitation(
				pending.id(), pending.realmId(), pending.email(), pending.tokenHash(),
				null, null, "admin", now.plusSeconds(3600), null, now, now, now, now);
		assertThat(revoked.status(now)).isEqualTo(InvitationStatus.REVOKED);

		UserInvitation accepted = new UserInvitation(
				pending.id(), pending.realmId(), pending.email(), pending.tokenHash(),
				null, null, "admin", now.minusSeconds(10), now, null, now, now, now);
		assertThat(accepted.status(now)).isEqualTo(InvitationStatus.ACCEPTED);
	}

	@Test
	void toStringAndApiDtosNeverExposeTokenMaterial() {
		Instant now = Instant.parse("2026-12-26T12:00:00Z");
		String secretHash = "deadbeef".repeat(8);
		String rawToken = "super-secret-raw-token-value";
		UserInvitation invitation = new UserInvitation(
				UUID.randomUUID(), UUID.randomUUID(), "alice@example.com", secretHash,
				"web-app", UUID.randomUUID(), "admin", now.plusSeconds(3600), null, null, now, now, now);
		UserInvitationView view = UserInvitationView.from(invitation, List.of(), List.of("member"), now);
		IssuedUserInvitation issued = new IssuedUserInvitation(view, rawToken);

		assertThat(invitation.toString()).doesNotContain(secretHash).contains("[REDACTED]");
		assertThat(issued.toString()).doesNotContain(rawToken).doesNotContain(secretHash).contains("[REDACTED]");

		JsonMapper mapper = JsonMapper.builder().build();
		String json = mapper.writeValueAsString(InvitationResponse.from(view));
		assertThat(json)
				.contains("\"email\":\"alice@example.com\"")
				.contains("\"status\":\"PENDING\"")
				.doesNotContain("tokenHash")
				.doesNotContain("rawToken")
				.doesNotContain("token");
	}

}
