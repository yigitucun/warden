package com.yigitucun.warden.realm.infrastructure;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RealmRepositoryTest extends AbstractIntegrationTest {

	@Autowired
	private RealmRepository realmRepository;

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

}
