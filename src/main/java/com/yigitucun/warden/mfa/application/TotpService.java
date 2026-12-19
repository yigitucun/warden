package com.yigitucun.warden.mfa.application;

import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.OptionalLong;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import io.nayuki.qrcodegen.QrCode;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class TotpService {

	public static final int DIGITS = 6;
	public static final long TIME_STEP_SECONDS = 30L;
	public static final int ALLOWED_STEP_SKEW = 1;

	private static final int SECRET_LENGTH_BYTES = 20;
	private static final String HMAC_ALGORITHM = "HmacSHA1";
	private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	private static final int DIGITS_MODULO = 1_000_000;

	private final SecureRandom secureRandom;

	@Autowired
	public TotpService() {
		this(new SecureRandom());
	}

	TotpService(SecureRandom secureRandom) {
		this.secureRandom = secureRandom;
	}

	public String generateBase32Secret() {
		byte[] bytes = new byte[SECRET_LENGTH_BYTES];
		this.secureRandom.nextBytes(bytes);
		return encodeBase32(bytes);
	}

	public long timeStep(Instant instant) {
		return Math.floorDiv(instant.getEpochSecond(), TIME_STEP_SECONDS);
	}

	public String generateCurrentCode(String base32Secret, Instant instant) {
		return generateCodeAtStep(base32Secret, timeStep(instant));
	}

	public String generateCodeAtStep(String base32Secret, long timeStep) {
		byte[] secretBytes = decodeBase32(base32Secret);
		byte[] counter = ByteBuffer.allocate(8).putLong(timeStep).array();
		try {
			Mac mac = Mac.getInstance(HMAC_ALGORITHM);
			mac.init(new SecretKeySpec(secretBytes, HMAC_ALGORITHM));
			byte[] hash = mac.doFinal(counter);
			int offset = hash[hash.length - 1] & 0x0F;
			int binary = ((hash[offset] & 0x7F) << 24)
					| ((hash[offset + 1] & 0xFF) << 16)
					| ((hash[offset + 2] & 0xFF) << 8)
					| (hash[offset + 3] & 0xFF);
			int otp = binary % DIGITS_MODULO;
			return String.format(Locale.ROOT, "%06d", otp);
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to compute HMAC-SHA1 TOTP", ex);
		}
	}

	public OptionalLong verifyCode(
			String base32Secret,
			String candidateCode,
			Instant now,
			Long lastUsedTimeStep
	) {
		String normalizedCode = normalizeSixDigitCode(candidateCode);
		if (normalizedCode == null || base32Secret == null || base32Secret.isBlank()) {
			return OptionalLong.empty();
		}
		byte[] candidateBytes = normalizedCode.getBytes(StandardCharsets.US_ASCII);
		long currentStep = timeStep(now);

		for (long offset = -ALLOWED_STEP_SKEW; offset <= ALLOWED_STEP_SKEW; offset++) {
			long step = currentStep + offset;
			if (lastUsedTimeStep != null && step <= lastUsedTimeStep) {
				continue;
			}
			byte[] expectedBytes = generateCodeAtStep(base32Secret, step).getBytes(StandardCharsets.US_ASCII);
			if (MessageDigest.isEqual(expectedBytes, candidateBytes)) {
				return OptionalLong.of(step);
			}
		}
		return OptionalLong.empty();
	}

	public String buildOtpAuthUri(String issuer, String accountName, String base32Secret) {
		String safeIssuer = (issuer == null || issuer.isBlank()) ? "Warden" : issuer.trim().replace(":", "");
		String safeAccount = (accountName == null || accountName.isBlank()) ? "user" : accountName.trim();
		String label = urlEncodePathComponent(safeIssuer) + ":" + urlEncodePathComponent(safeAccount);
		return "otpauth://totp/" + label
				+ "?secret=" + urlEncodePathComponent(base32Secret)
				+ "&issuer=" + urlEncodePathComponent(safeIssuer)
				+ "&algorithm=SHA1&digits=" + DIGITS
				+ "&period=" + TIME_STEP_SECONDS;
	}

	public String generateQrCodeDataUri(String otpAuthUri) {
		QrCode qr = QrCode.encodeText(otpAuthUri, QrCode.Ecc.MEDIUM);
		int border = 2;
		int totalSize = qr.size + border * 2;
		StringBuilder svg = new StringBuilder(4096);
		svg.append("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ")
				.append(totalSize).append(' ').append(totalSize)
				.append("\" shape-rendering=\"crispEdges\">")
				.append("<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>")
				.append("<path d=\"");
		for (int y = 0; y < qr.size; y++) {
			for (int x = 0; x < qr.size; x++) {
				if (qr.getModule(x, y)) {
					svg.append('M').append(x + border).append(',').append(y + border).append("h1v1h-1z");
				}
			}
		}
		svg.append("\" fill=\"#000000\"/></svg>");
		String base64 = Base64.getEncoder().encodeToString(svg.toString().getBytes(StandardCharsets.UTF_8));
		return "data:image/svg+xml;base64," + base64;
	}

	static String encodeBase32(byte[] data) {
		if (data == null || data.length == 0) {
			return "";
		}
		StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
		int buffer = 0;
		int bitsLeft = 0;
		for (byte b : data) {
			buffer = (buffer << 8) | (b & 0xFF);
			bitsLeft += 8;
			while (bitsLeft >= 5) {
				int index = (buffer >> (bitsLeft - 5)) & 0x1F;
				out.append(BASE32_ALPHABET.charAt(index));
				bitsLeft -= 5;
			}
		}
		if (bitsLeft > 0) {
			int index = (buffer << (5 - bitsLeft)) & 0x1F;
			out.append(BASE32_ALPHABET.charAt(index));
		}
		return out.toString();
	}

	static byte[] decodeBase32(String encoded) {
		if (encoded == null || encoded.isBlank()) {
			throw new IllegalArgumentException("Base32 secret must not be blank");
		}
		String clean = encoded.trim().replace("=", "").replace(" ", "").toUpperCase(Locale.ROOT);
		ByteArrayOutputStream out = new ByteArrayOutputStream(clean.length() * 5 / 8);
		int buffer = 0;
		int bitsLeft = 0;
		for (int i = 0; i < clean.length(); i++) {
			char ch = clean.charAt(i);
			int val = BASE32_ALPHABET.indexOf(ch);
			if (val < 0) {
				throw new IllegalArgumentException("Invalid Base32 character in TOTP secret");
			}
			buffer = (buffer << 5) | val;
			bitsLeft += 5;
			if (bitsLeft >= 8) {
				out.write((buffer >> (bitsLeft - 8)) & 0xFF);
				bitsLeft -= 8;
			}
		}
		return out.toByteArray();
	}

	private static String normalizeSixDigitCode(String raw) {
		if (raw == null) {
			return null;
		}
		String cleaned = raw.trim().replace(" ", "");
		if (cleaned.length() != DIGITS) {
			return null;
		}
		for (int i = 0; i < DIGITS; i++) {
			char c = cleaned.charAt(i);
			if (c < '0' || c > '9') {
				return null;
			}
		}
		return cleaned;
	}

	private static String urlEncodePathComponent(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
	}

}
