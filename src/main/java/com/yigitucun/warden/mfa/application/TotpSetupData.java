package com.yigitucun.warden.mfa.application;

public record TotpSetupData(
		String base32Secret,
		String otpAuthUri,
		String qrCodeDataUri
) {

	@Override
	public String toString() {
		return "TotpSetupData[base32Secret=[REDACTED], otpAuthUri=[REDACTED], qrCodeDataUri=[REDACTED]]";
	}

}
