package com.yigitucun.warden.realmconfig.application;

/**
 * Thrown when a non-Super-Admin caller attempts to change a realm's {@code enabled} status
 * through configuration import.
 */
public class RealmStatusChangeForbiddenException extends RealmConfigException {

	public RealmStatusChangeForbiddenException(String message) {
		super(message);
	}

}
