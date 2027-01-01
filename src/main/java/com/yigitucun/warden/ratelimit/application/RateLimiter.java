package com.yigitucun.warden.ratelimit.application;

public interface RateLimiter {

	String BUCKET_AUTH = "auth";
	String BUCKET_TOKEN = "token";
	String BUCKET_ADMIN_API = "admin_api";

	RateLimitResult tryAcquire(String bucketName, String clientIp);

	default boolean isEnabled() {
		return true;
	}

	void clear();

}
