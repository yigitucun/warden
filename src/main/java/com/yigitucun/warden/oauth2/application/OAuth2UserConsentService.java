package com.yigitucun.warden.oauth2.application;

import java.util.List;
import java.util.UUID;

/**
 * Public application interface for viewing and revoking a user's granted OAuth2 consents
 * within a realm.
 */
public interface OAuth2UserConsentService {

	List<UserConsentSummary> findConsentsByRealmAndPrincipal(UUID realmId, String principalName);

	boolean revokeConsent(UUID realmId, UUID registeredClientId, String principalName);

}
