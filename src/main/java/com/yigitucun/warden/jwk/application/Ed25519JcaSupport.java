package com.yigitucun.warden.jwk.application;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.util.Objects;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.util.Base64URL;

/**
 * Standard Java 25 JCA adapter for Ed25519 ({@code EdDSA} / {@code OKP}) JWK generation,
 * signing, and verification without requiring optional external dependencies (such as Tink).
 */
public final class Ed25519JcaSupport {

	private static final String ALGORITHM_ED25519 = "Ed25519";
	private static final int KEY_LENGTH_BYTES = 32;

	private Ed25519JcaSupport() {
	}

	public static OctetKeyPair generateOctetKeyPair(String kid) {
		Objects.requireNonNull(kid, "kid must not be null");
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM_ED25519);
			KeyPair keyPair = generator.generateKeyPair();
			EdECPublicKey publicKey = (EdECPublicKey) keyPair.getPublic();
			EdECPrivateKey privateKey = (EdECPrivateKey) keyPair.getPrivate();

			byte[] x = encodePublicPoint(publicKey.getPoint());
			byte[] d = privateKey.getBytes()
					.orElseThrow(() -> new IllegalStateException("Ed25519 private key bytes are unavailable"));
			if (d.length != KEY_LENGTH_BYTES) {
				throw new IllegalStateException("Unexpected Ed25519 private key length: " + d.length);
			}

			return new OctetKeyPair.Builder(Curve.Ed25519, Base64URL.encode(x))
					.d(Base64URL.encode(d))
					.keyUse(KeyUse.SIGNATURE)
					.algorithm(JWSAlgorithm.EdDSA)
					.keyID(kid)
					.build();
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Ed25519 key pair generation failed", ex);
		}
	}

	public static EdECPublicKey toPublicKey(OctetKeyPair okp) {
		requireEd25519Curve(okp);
		byte[] x = okp.getDecodedX();
		if (x == null || x.length != KEY_LENGTH_BYTES) {
			throw new IllegalArgumentException("Invalid Ed25519 public key length");
		}
		boolean xOdd = (x[KEY_LENGTH_BYTES - 1] & 0x80) != 0;
		byte[] yBigEndian = new byte[KEY_LENGTH_BYTES];
		for (int i = 0; i < KEY_LENGTH_BYTES; i++) {
			yBigEndian[i] = x[KEY_LENGTH_BYTES - 1 - i];
		}
		yBigEndian[0] &= 0x7F;
		BigInteger y = new BigInteger(1, yBigEndian);
		try {
			KeyFactory keyFactory = KeyFactory.getInstance(ALGORITHM_ED25519);
			return (EdECPublicKey) keyFactory.generatePublic(
					new EdECPublicKeySpec(NamedParameterSpec.ED25519, new EdECPoint(xOdd, y)));
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to convert Ed25519 JWK to JCA public key", ex);
		}
	}

	public static EdECPrivateKey toPrivateKey(OctetKeyPair okp) {
		requireEd25519Curve(okp);
		if (!okp.isPrivate()) {
			throw new IllegalArgumentException("Ed25519 JWK does not contain private key material");
		}
		byte[] d = okp.getDecodedD();
		if (d == null || d.length != KEY_LENGTH_BYTES) {
			throw new IllegalArgumentException("Invalid Ed25519 private key length");
		}
		try {
			KeyFactory keyFactory = KeyFactory.getInstance(ALGORITHM_ED25519);
			return (EdECPrivateKey) keyFactory.generatePrivate(
					new EdECPrivateKeySpec(NamedParameterSpec.ED25519, d));
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to convert Ed25519 JWK to JCA private key", ex);
		}
	}

	public static byte[] sign(OctetKeyPair okp, byte[] signingInput) {
		Objects.requireNonNull(signingInput, "signingInput must not be null");
		try {
			Signature signature = Signature.getInstance(ALGORITHM_ED25519);
			signature.initSign(toPrivateKey(okp));
			signature.update(signingInput);
			return signature.sign();
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Ed25519 signing failed", ex);
		}
	}

	public static boolean verify(OctetKeyPair okp, byte[] signingInput, byte[] signatureBytes) {
		Objects.requireNonNull(signingInput, "signingInput must not be null");
		if (signatureBytes == null || signatureBytes.length != 64) {
			return false;
		}
		try {
			Signature signature = Signature.getInstance(ALGORITHM_ED25519);
			signature.initVerify(toPublicKey(okp));
			signature.update(signingInput);
			return signature.verify(signatureBytes);
		}
		catch (SignatureException ex) {
			return false;
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Ed25519 verification failed", ex);
		}
	}

	private static byte[] encodePublicPoint(EdECPoint point) {
		byte[] yBigEndian = point.getY().toByteArray();
		byte[] xLittleEndian = new byte[KEY_LENGTH_BYTES];
		int copyLen = Math.min(KEY_LENGTH_BYTES, yBigEndian.length);
		for (int i = 0; i < copyLen; i++) {
			xLittleEndian[i] = yBigEndian[yBigEndian.length - 1 - i];
		}
		if (point.isXOdd()) {
			xLittleEndian[KEY_LENGTH_BYTES - 1] |= (byte) 0x80;
		}
		else {
			xLittleEndian[KEY_LENGTH_BYTES - 1] &= 0x7F;
		}
		return xLittleEndian;
	}

	private static void requireEd25519Curve(OctetKeyPair okp) {
		Objects.requireNonNull(okp, "okp must not be null");
		if (!Curve.Ed25519.equals(okp.getCurve())) {
			throw new IllegalArgumentException("Unsupported OKP curve: " + okp.getCurve());
		}
	}

}
