package com.yigitucun.warden.realm.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.data.repository.CrudRepository;

public interface RealmRepository extends CrudRepository<Realm, UUID> {

	Optional<Realm> findByName(String name);

	boolean existsByName(String name);

	List<Realm> findAllByOrderByNameAsc();

}
