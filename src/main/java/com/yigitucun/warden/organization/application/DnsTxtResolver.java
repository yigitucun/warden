package com.yigitucun.warden.organization.application;

import java.util.List;

/**
 * Native-safe DNS TXT record resolver contract.
 * Implementations must avoid JNDI/{@code javax.naming} so GraalVM Native Image builds cleanly.
 */
public interface DnsTxtResolver {

	List<String> resolveTxtRecords(String hostname);

}
