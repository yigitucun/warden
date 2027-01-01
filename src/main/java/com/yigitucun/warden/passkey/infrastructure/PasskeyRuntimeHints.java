package com.yigitucun.warden.passkey.infrastructure;

import com.webauthn4j.converter.jackson.WebAuthnCBORModule;
import com.webauthn4j.converter.jackson.WebAuthnJSONModule;
import com.webauthn4j.converter.jackson.deserializer.cbor.AuthenticationExtensionsAuthenticatorOutputsEnvelope;
import com.webauthn4j.converter.jackson.deserializer.cbor.COSEKeyEnvelope;
import com.webauthn4j.data.AuthenticatorAssertionResponse;
import com.webauthn4j.data.AuthenticatorAttestationResponse;
import com.webauthn4j.data.AuthenticatorResponse;
import com.webauthn4j.data.AuthenticatorTransport;
import com.webauthn4j.data.PublicKeyCredential;
import com.webauthn4j.data.PublicKeyCredentialDescriptor;
import com.webauthn4j.data.PublicKeyCredentialParameters;
import com.webauthn4j.data.PublicKeyCredentialType;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AKPCOSEKey;
import com.webauthn4j.data.attestation.authenticator.AbstractCOSEKey;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.attestation.authenticator.COSEKey;
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey;
import com.webauthn4j.data.attestation.authenticator.EdDSACOSEKey;
import com.webauthn4j.data.attestation.authenticator.RSACOSEKey;
import com.webauthn4j.data.attestation.statement.AndroidKeyAttestationStatement;
import com.webauthn4j.data.attestation.statement.AndroidSafetyNetAttestationStatement;
import com.webauthn4j.data.attestation.statement.AppleAnonymousAttestationStatement;
import com.webauthn4j.data.attestation.statement.AttestationStatement;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.attestation.statement.COSEKeyOperation;
import com.webauthn4j.data.attestation.statement.COSEKeyType;
import com.webauthn4j.data.attestation.statement.FIDOU2FAttestationStatement;
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement;
import com.webauthn4j.data.attestation.statement.PackedAttestationStatement;
import com.webauthn4j.data.attestation.statement.TPMAttestationStatement;
import com.webauthn4j.data.client.ClientDataType;
import com.webauthn4j.data.client.CollectedClientData;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.TokenBinding;
import com.webauthn4j.data.client.TokenBindingStatus;
import com.webauthn4j.data.extension.authenticator.AuthenticationExtensionsAuthenticatorOutputs;
import com.webauthn4j.data.extension.client.AuthenticationExtensionsClientOutputs;
import com.yigitucun.warden.passkey.application.PasskeyWebDtos;
import com.yigitucun.warden.passkey.domain.PendingPasskeyChallenge;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;

public class PasskeyRuntimeHints implements RuntimeHintsRegistrar {

	private static final MemberCategory[] REFLECTION_CATEGORIES = {
			MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
			MemberCategory.INVOKE_DECLARED_METHODS,
			MemberCategory.ACCESS_DECLARED_FIELDS
	};

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		hints.reflection().registerType(PendingPasskeyChallenge.class, builder -> builder
				.withJavaSerialization(true)
				.withMembers(REFLECTION_CATEGORIES));

		for (Class<?> type : new Class<?>[] {
				PasskeyWebDtos.PasskeyLoginOptionsRequest.class,
				PasskeyWebDtos.PasskeyLoginVerifyResponse.class,
				PasskeyWebDtos.PasskeyRenameRequest.class,
				PasskeyWebDtos.PasskeySummaryResponse.class,
				PasskeyWebDtos.PasskeyErrorResponse.class,
				PublicKeyCredential.class,
				AuthenticatorResponse.class,
				AuthenticatorAttestationResponse.class,
				AuthenticatorAssertionResponse.class,
				CollectedClientData.class,
				ClientDataType.class,
				Origin.class,
				TokenBinding.class,
				TokenBindingStatus.class,
				AttestationObject.class,
				AuthenticatorData.class,
				AttestedCredentialData.class,
				COSEKey.class,
				AbstractCOSEKey.class,
				EC2COSEKey.class,
				RSACOSEKey.class,
				EdDSACOSEKey.class,
				AKPCOSEKey.class,
				COSEKeyEnvelope.class,
				COSEAlgorithmIdentifier.class,
				COSEKeyType.class,
				COSEKeyOperation.class,
				AttestationStatement.class,
				NoneAttestationStatement.class,
				PackedAttestationStatement.class,
				FIDOU2FAttestationStatement.class,
				AndroidKeyAttestationStatement.class,
				AndroidSafetyNetAttestationStatement.class,
				TPMAttestationStatement.class,
				AppleAnonymousAttestationStatement.class,
				AuthenticationExtensionsClientOutputs.class,
				AuthenticationExtensionsAuthenticatorOutputs.class,
				AuthenticationExtensionsAuthenticatorOutputsEnvelope.class,
				AuthenticatorTransport.class,
				PublicKeyCredentialType.class,
				PublicKeyCredentialDescriptor.class,
				PublicKeyCredentialParameters.class,
				WebAuthnJSONModule.class,
				WebAuthnCBORModule.class
		}) {
			hints.reflection().registerType(type, builder -> builder
					.withMembers(REFLECTION_CATEGORIES));
		}
	}

}
