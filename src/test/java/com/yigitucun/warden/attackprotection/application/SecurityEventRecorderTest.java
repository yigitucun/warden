package com.yigitucun.warden.attackprotection.application;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.attackprotection.domain.SecurityAlert;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.SecurityMetricBucket;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityAlertRepository;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityMetricBucketRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityEventRecorderTest extends AbstractIntegrationTest {

	@Autowired
	private RealmService realmService;

	@Autowired
	private SecurityEventRecorder recorder;

	@Autowired
	private SecurityMetricBucketRepository bucketRepository;

	@Autowired
	private SecurityAlertRepository alertRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm realm;

	@BeforeEach
	void setUp() {
		this.realm = this.realmService.create("sec-evt-" + UUID.randomUUID().toString().substring(0, 8), "Sec Events");
	}

	@AfterEach
	void tearDown() {
		this.realmService.findById(this.realm.id()).ifPresent(r -> this.realmService.delete(r.id()));
	}

	@Test
	void hourlyUtcBucketUpsertIncrementsEventCountAtomically() {
		this.recorder.recordEvent(this.realm.id(), SecurityEventType.LOGIN_FAILURE, null, "local");
		this.recorder.recordEvent(this.realm.id(), SecurityEventType.LOGIN_FAILURE, "", "local");
		this.recorder.recordEvent(this.realm.id(), SecurityEventType.LOGIN_FAILURE, "spa", "local");

		List<SecurityMetricBucket> buckets = this.bucketRepository.findByRealm(this.realm.id());
		assertThat(buckets).hasSize(2);
		assertThat(buckets)
				.anySatisfy(b -> {
					assertThat(b.clientKey()).isEmpty();
					assertThat(b.connectionKey()).isEqualTo("local");
					assertThat(b.eventCount()).isEqualTo(2L);
					assertThat(b.bucketHour()).isEqualTo(b.bucketHour().truncatedTo(ChronoUnit.HOURS));
				})
				.anySatisfy(b -> {
					assertThat(b.clientKey()).isEqualTo("spa");
					assertThat(b.eventCount()).isEqualTo(1L);
				});
	}

	@Test
	void alertDeduplicationBumpsOpenAlertWithin24hAndCreatesNewWhenResolved() {
		this.recorder.recordOrBumpAlert(
				this.realm.id(),
				"IP_THROTTLE_BLOCK",
				SecurityAlertSeverity.HIGH,
				"Suspicious IP",
				"First hit",
				null,
				"203.0.113.99",
				null,
				"{\"n\":1}"
		);
		this.recorder.recordOrBumpAlert(
				this.realm.id(),
				"IP_THROTTLE_BLOCK",
				SecurityAlertSeverity.HIGH,
				"Suspicious IP",
				"Second hit",
				null,
				"203.0.113.99",
				null,
				"{\"n\":2}"
		);

		List<SecurityAlert> alerts = this.alertRepository.findByRealm(this.realm.id());
		assertThat(alerts).hasSize(1);
		assertThat(alerts.getFirst().occurrenceCount()).isEqualTo(2L);
		assertThat(alerts.getFirst().summary()).isEqualTo("Second hit");

		// Resolve the alert; next event creates a new OPEN alert row
		this.jdbcClient.sql("UPDATE security_alerts SET status = 'RESOLVED', resolved_at = :now WHERE id = :id")
				.param("now", Timestamp.from(Instant.now()))
				.param("id", alerts.getFirst().id())
				.update();

		this.recorder.recordOrBumpAlert(
				this.realm.id(),
				"IP_THROTTLE_BLOCK",
				SecurityAlertSeverity.HIGH,
				"Suspicious IP",
				"Third hit",
				null,
				"203.0.113.99",
				null,
				"{\"n\":3}"
		);

		assertThat(this.alertRepository.findByRealm(this.realm.id())).hasSize(2);

		// Cross-realm bumpOccurrence must NOT mutate another realm's alert
		UUID foreignRealmId = UUID.randomUUID();
		int crossRealmUpdated = this.alertRepository.bumpOccurrence(
				foreignRealmId, alerts.getFirst().id(), Instant.now(), "Hijacked", "Wrong realm", "{}");
		assertThat(crossRealmUpdated).isZero();
		SecurityAlert unchanged = this.alertRepository.findByRealmIdAndId(this.realm.id(), alerts.getFirst().id())
				.orElseThrow();
		assertThat(unchanged.occurrenceCount()).isEqualTo(2L);
		assertThat(unchanged.title()).isEqualTo("Suspicious IP");
	}

}
