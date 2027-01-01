package com.yigitucun.warden.realm.infrastructure;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.RealmSearchSummary;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RealmRepositoryTest extends AbstractIntegrationTest {

	@Autowired
	private RealmRepository realmRepository;

	@Autowired
	private RealmQueryRepository realmQueryRepository;

	@AfterEach
	void tearDown() {
		realmRepository.deleteAll();
	}

	@Test
	void savesAndFindsRealmByName() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		Realm saved = realmRepository.save(Realm.create("acme", "Acme Corp", now));

		assertThat(saved.id()).isNotNull();
		assertThat(saved.name()).isEqualTo("acme");
		assertThat(saved.displayName()).isEqualTo("Acme Corp");
		assertThat(saved.enabled()).isTrue();
		assertThat(saved.createdAt()).isEqualTo(now);
		assertThat(saved.updatedAt()).isEqualTo(now);

		assertThat(realmRepository.findByName("acme")).contains(saved);
		assertThat(realmRepository.findByName("unknown")).isEmpty();
	}

	@Test
	void rejectsDuplicateRealmName() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		realmRepository.save(Realm.create("acme", "Acme Corp", now));

		assertThatThrownBy(() -> realmRepository.save(Realm.create("acme", "Acme Duplicate", now)))
				.isInstanceOf(DuplicateKeyException.class);
	}

	@Test
	void searchReturnsLightweightRealmSearchSummariesOrderedAndFiltered() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		Realm alpha = realmRepository.save(Realm.create("alpha-org", "Alpha % Corp", now));
		Realm beta = realmRepository.save(Realm.create("beta-org", "Beta Labs", now).withEnabled(false, now));
		Realm gamma = realmRepository.save(Realm.create("gamma-org", "Acme Division", now));

		List<RealmSearchSummary> all = realmQueryRepository.search(null, 10);
		assertThat(all).containsExactly(
				new RealmSearchSummary(alpha.id(), "alpha-org", "Alpha % Corp", true),
				new RealmSearchSummary(beta.id(), "beta-org", "Beta Labs", false),
				new RealmSearchSummary(gamma.id(), "gamma-org", "Acme Division", true)
		);

		List<RealmSearchSummary> byDisplayName = realmQueryRepository.search("acme", 10);
		assertThat(byDisplayName).containsExactly(
				new RealmSearchSummary(gamma.id(), "gamma-org", "Acme Division", true)
		);

		// LIKE wildcards must be escaped literally
		List<RealmSearchSummary> byPercent = realmQueryRepository.search("%", 10);
		assertThat(byPercent).containsExactly(
				new RealmSearchSummary(alpha.id(), "alpha-org", "Alpha % Corp", true)
		);

		List<RealmSearchSummary> limited = realmQueryRepository.search(null, 2);
		assertThat(limited).hasSize(2);
		assertThat(limited).extracting(RealmSearchSummary::name).containsExactly("alpha-org", "beta-org");
	}

}
