package com.yigitucun.warden.realm.application;

import java.util.Objects;
import java.util.Optional;

import com.yigitucun.warden.realm.domain.Realm;

public final class RealmContext {

	private static final ScopedValue<Realm> CURRENT = ScopedValue.newInstance();

	private RealmContext() {
	}

	public static Realm current() {
		return CURRENT.orElseThrow(() -> new IllegalStateException("No realm bound to current context"));
	}

	public static Optional<Realm> currentOptional() {
		return CURRENT.isBound() ? Optional.of(CURRENT.get()) : Optional.empty();
	}

	public static boolean isBound() {
		return CURRENT.isBound();
	}

	public static <T, X extends Throwable> T callWith(Realm realm, ScopedValue.CallableOp<? extends T, X> action) throws X {
		Objects.requireNonNull(realm, "realm must not be null");
		Objects.requireNonNull(action, "action must not be null");
		return ScopedValue.where(CURRENT, realm).call(action);
	}

}
