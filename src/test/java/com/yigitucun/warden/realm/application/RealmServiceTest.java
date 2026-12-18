package com.yigitucun.warden.realm.application;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.infrastructure.RealmRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DuplicateKeyException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RealmServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-01-15T10:00:00Z");
	private static final Instant LATER = Instant.parse("2026-01-15T12:00:00Z");

	@Mock
	private RealmRepository realmRepository;

	private RealmService realmService;

	@BeforeEach
	void setUp() {
		realmService = new RealmService(realmRepository, Clock.fixed(FIXED_NOW, ZoneOffset.UTC));
	}

	@Test
	void createsRealmWithValidSlug() {
		UUID id = UUID.randomUUID();
		when(realmRepository.existsByName("acme-corp")).thenReturn(false);
		when(realmRepository.save(any(Realm.class))).thenAnswer(inv -> {
			Realm r = inv.getArgument(0);
			return new Realm(id, r.name(), r.displayName(), r.enabled(), r.createdAt(), r.updatedAt());
		});

		Realm created = realmService.create("acme-corp", "  Acme Corp  ");

		assertThat(created.id()).isEqualTo(id);
		assertThat(created.name()).isEqualTo("acme-corp");
		assertThat(created.displayName()).isEqualTo("Acme Corp");
		assertThat(created.enabled()).isTrue();
		assertThat(created.createdAt()).isEqualTo(FIXED_NOW);
		assertThat(created.updatedAt()).isEqualTo(FIXED_NOW);
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = { " ", "Acme", "-acme", "acme-", "acme--corp", "acme_corp", "acme corp", "acme/corp", ".." })
	void rejectsInvalidSlugs(String invalidSlug) {
		assertThatThrownBy(() -> realmService.create(invalidSlug, "Valid"))
				.isInstanceOf(IllegalArgumentException.class);
		verify(realmRepository, never()).save(any());
	}

	@Test
	void rejectsSlugExceedingMaxLength() {
		String tooLong = "a".repeat(65);
		assertThatThrownBy(() -> realmService.create(tooLong, "Too Long"))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = { "   " })
	void rejectsBlankDisplayName(String displayName) {
		assertThatThrownBy(() -> realmService.create("acme", displayName))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void rejectsDuplicateSlug() {
		when(realmRepository.existsByName("acme")).thenReturn(true);

		assertThatThrownBy(() -> realmService.create("acme", "Acme"))
				.isInstanceOf(RealmAlreadyExistsException.class);
		verify(realmRepository, never()).save(any());
	}

	@Test
	void mapsDuplicateKeyExceptionOnSaveToAlreadyExists() {
		when(realmRepository.existsByName("acme")).thenReturn(false);
		when(realmRepository.save(any())).thenThrow(new DuplicateKeyException("duplicate"));

		assertThatThrownBy(() -> realmService.create("acme", "Acme"))
				.isInstanceOf(RealmAlreadyExistsException.class);
	}

	@Test
	void updatesDisplayName() {
		RealmService laterService = new RealmService(realmRepository, Clock.fixed(LATER, ZoneOffset.UTC));
		UUID id = UUID.randomUUID();
		Realm existing = new Realm(id, "acme", "Old Name", true, FIXED_NOW, FIXED_NOW);
		when(realmRepository.findById(id)).thenReturn(Optional.of(existing));
		when(realmRepository.save(any(Realm.class))).thenAnswer(inv -> inv.getArgument(0));

		Realm updated = laterService.update(id, "  New Name ");

		assertThat(updated.displayName()).isEqualTo("New Name");
		assertThat(updated.createdAt()).isEqualTo(FIXED_NOW);
		assertThat(updated.updatedAt()).isEqualTo(LATER);
	}

	@Test
	void enablesAndDisablesRegularRealm() {
		UUID id = UUID.randomUUID();
		Realm existing = new Realm(id, "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		when(realmRepository.findById(id)).thenReturn(Optional.of(existing));
		when(realmRepository.save(any(Realm.class))).thenAnswer(inv -> inv.getArgument(0));

		Realm disabled = realmService.setEnabled(id, false);
		assertThat(disabled.enabled()).isFalse();

		when(realmRepository.findById(id)).thenReturn(Optional.of(disabled));
		Realm enabled = realmService.setEnabled(id, true);
		assertThat(enabled.enabled()).isTrue();
	}

	@Test
	void skipsSaveWhenEnabledStateUnchanged() {
		UUID id = UUID.randomUUID();
		Realm existing = new Realm(id, "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		when(realmRepository.findById(id)).thenReturn(Optional.of(existing));

		Realm result = realmService.setEnabled(id, true);

		assertThat(result).isSameAs(existing);
		verify(realmRepository, never()).save(any());
	}

	@Test
	void preventsDisablingMasterRealm() {
		UUID id = UUID.randomUUID();
		Realm master = new Realm(id, Realm.MASTER_NAME, "Master", true, FIXED_NOW, FIXED_NOW);
		when(realmRepository.findById(id)).thenReturn(Optional.of(master));

		assertThatThrownBy(() -> realmService.setEnabled(id, false))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Master realm");
		verify(realmRepository, never()).save(any());
	}

	@Test
	void preventsDeletingMasterRealm() {
		UUID id = UUID.randomUUID();
		Realm master = new Realm(id, Realm.MASTER_NAME, "Master", true, FIXED_NOW, FIXED_NOW);
		when(realmRepository.findById(id)).thenReturn(Optional.of(master));

		assertThatThrownBy(() -> realmService.delete(id))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Master realm");
		verify(realmRepository, never()).deleteById(any());
	}

	@Test
	void deletesRegularRealm() {
		UUID id = UUID.randomUUID();
		Realm existing = new Realm(id, "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		when(realmRepository.findById(id)).thenReturn(Optional.of(existing));

		realmService.delete(id);

		verify(realmRepository).deleteById(id);
	}

	@Test
	void throwsNotFoundForMissingRealm() {
		UUID id = UUID.randomUUID();
		when(realmRepository.findById(id)).thenReturn(Optional.empty());

		assertThatThrownBy(() -> realmService.getById(id))
				.isInstanceOf(RealmNotFoundException.class);
		assertThatThrownBy(() -> realmService.getByName("missing"))
				.isInstanceOf(RealmNotFoundException.class);
	}

	@Test
	void returnsEmptyForNullOrBlankNameLookup() {
		assertThat(realmService.findByName(null)).isEmpty();
		assertThat(realmService.findByName("  ")).isEmpty();
		verify(realmRepository, never()).findByName(any());
	}

	@Test
	void listsRealmsOrderedByName() {
		Realm acme = new Realm(UUID.randomUUID(), "acme", "Acme", true, FIXED_NOW, FIXED_NOW);
		Realm master = new Realm(UUID.randomUUID(), "master", "Master", true, FIXED_NOW, FIXED_NOW);
		when(realmRepository.findAllByOrderByNameAsc()).thenReturn(List.of(acme, master));

		assertThat(realmService.findAll()).containsExactly(acme, master);
	}

}
