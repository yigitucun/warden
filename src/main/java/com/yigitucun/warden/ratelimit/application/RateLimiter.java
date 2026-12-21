package com.yigitucun.warden.ratelimit.application;

public interface RateLimiter {

	String BUCKET_AUTH = "auth";
	String BUCKET_TOKEN = "token";

	RateLimitResult tryAcquire(String bucketName, String clientIp);

	void clear();

}
