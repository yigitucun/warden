package com.yigitucun.warden.wellknown.application;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.yigitucun.warden.client.application.ClientApplicationIdsValidator;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AndroidAssetLink;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AndroidAssetLinkTarget;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AppleAppLinkComponent;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AppleAppLinkDetail;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AppleAppLinks;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AppleAppSiteAssociation;
import com.yigitucun.warden.wellknown.application.WellKnownAppLinksDtos.AppleWebCredentials;
import com.yigitucun.warden.wellknown.infrastructure.WellKnownAppLinksQueryRepository;
import com.yigitucun.warden.wellknown.infrastructure.WellKnownAppLinksQueryRepository.AndroidAppLinkRow;
import com.yigitucun.warden.wellknown.infrastructure.WellKnownAppLinksQueryRepository.IosAppLinkRow;
import org.springframework.stereotype.Service;
import org.springframework.aot.hint.annotation.RegisterReflectionForBinding;

@RegisterReflectionForBinding({
		AppleAppSiteAssociation.class,
		AppleAppLinks.class,
		AppleAppLinkDetail.class,
		AppleAppLinkComponent.class,
		AppleWebCredentials.class,
		AndroidAssetLink.class,
		AndroidAssetLinkTarget.class
})
@Service
public class WellKnownAppLinksService {

	private static final String APPLE_REALMS_PATH_PATTERN = "/realms/*";
	private static final List<String> ANDROID_RELATIONS = List.of("delegate_permission/common.handle_all_urls");
	private static final String ANDROID_NAMESPACE = "android_app";

	private final WellKnownAppLinksQueryRepository queryRepository;

	public WellKnownAppLinksService(WellKnownAppLinksQueryRepository queryRepository) {
		this.queryRepository = queryRepository;
	}

	public AppleAppSiteAssociation buildAppleAppSiteAssociation() {
		Set<String> appIds = new LinkedHashSet<>();
		for (IosAppLinkRow row : this.queryRepository.findEnabledIosAppLinks()) {
			if (row == null || isBlank(row.iosTeamId()) || isBlank(row.iosBundleId())) {
				continue;
			}
			appIds.add(row.iosTeamId().trim() + "." + row.iosBundleId().trim());
		}
		if (appIds.isEmpty()) {
			return new AppleAppSiteAssociation(new AppleAppLinks(List.of()), null);
		}
		List<String> orderedAppIds = List.copyOf(appIds);
		return new AppleAppSiteAssociation(
				new AppleAppLinks(List.of(
						new AppleAppLinkDetail(
								orderedAppIds,
								List.of(new AppleAppLinkComponent(APPLE_REALMS_PATH_PATTERN))
						)
				)),
				new AppleWebCredentials(orderedAppIds)
		);
	}

	public List<AndroidAssetLink> buildAndroidAssetLinks() {
		Map<String, Set<String>> fingerprintsByPackage = new LinkedHashMap<>();
		for (AndroidAppLinkRow row : this.queryRepository.findEnabledAndroidAppLinks()) {
			if (row == null || isBlank(row.androidPackageName()) || isBlank(row.androidSha256Fingerprints())) {
				continue;
			}
			List<String> rawFingerprints = ClientApplicationIdsValidator.toFingerprintList(row.androidSha256Fingerprints());
			if (rawFingerprints.isEmpty()) {
				continue;
			}
			String packageName = row.androidPackageName().trim();
			for (String fingerprint : rawFingerprints) {
				if (isBlank(fingerprint)) {
					continue;
				}
				fingerprintsByPackage
						.computeIfAbsent(packageName, ignored -> new LinkedHashSet<>())
						.add(fingerprint.trim().toUpperCase(Locale.ROOT));
			}
		}
		if (fingerprintsByPackage.isEmpty()) {
			return List.of();
		}
		List<AndroidAssetLink> statements = new ArrayList<>(fingerprintsByPackage.size());
		for (Map.Entry<String, Set<String>> entry : fingerprintsByPackage.entrySet()) {
			statements.add(new AndroidAssetLink(
					ANDROID_RELATIONS,
					new AndroidAssetLinkTarget(
							ANDROID_NAMESPACE,
							entry.getKey(),
							List.copyOf(entry.getValue())
					)
			));
		}
		return List.copyOf(statements);
	}

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}

}
