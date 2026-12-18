package com.yigitucun.warden.realm.application;

public class RealmAlreadyExistsException extends RuntimeException {

	public RealmAlreadyExistsException(String name) {
		super("Realm already exists: " + name);
	}

}
