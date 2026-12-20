package com.shvmpk.sudarshan.authentication.oauth2;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Objects;

/**
 * RFC 7636 PKCE parameters restricted to the {@code S256} challenge method.
 *
 * <p>The {@code plain} method is rejected because it provides no cryptographic
 * downgrade resistance. The raw {@code codeVerifier} is redacted from
 * {@link #toString()}.</p>
 */
public record PkceParameters(String codeVerifier, String codeChallenge, String codeChallengeMethod) {

	public static final String METHOD_S256 = "S256";

	private static final int DEFAULT_RANDOM_BYTES = 32;

	private static final int MIN_VERIFIER_LENGTH = 43;

	private static final int MAX_VERIFIER_LENGTH = 128;

	private static final SecureRandom SECURE_RANDOM = new SecureRandom();

	public PkceParameters {
		validateVerifier(codeVerifier);
		Objects.requireNonNull(codeChallenge, "codeChallenge must not be null");
		if (!METHOD_S256.equals(codeChallengeMethod)) {
			throw new IllegalArgumentException("Only PKCE code_challenge_method=S256 is supported");
		}
		String expectedChallenge = computeS256Challenge(codeVerifier);
		if (!MessageDigest.isEqual(expectedChallenge.getBytes(StandardCharsets.US_ASCII),
				codeChallenge.getBytes(StandardCharsets.US_ASCII))) {
			throw new IllegalArgumentException("codeChallenge does not match S256(codeVerifier)");
		}
	}

	/**
	 * Generates fresh cryptographic PKCE parameters using {@code S256}.
	 * @return generated PKCE parameters
	 */
	public static PkceParameters generate() {
		byte[] bytes = new byte[DEFAULT_RANDOM_BYTES];
		SECURE_RANDOM.nextBytes(bytes);
		String verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
		return fromVerifier(verifier);
	}

	/**
	 * Derives {@code S256} PKCE parameters from a validated verifier.
	 * @param codeVerifier RFC 7636 unreserved verifier (43–128 chars)
	 * @return PKCE parameters
	 */
	public static PkceParameters fromVerifier(String codeVerifier) {
		validateVerifier(codeVerifier);
		return new PkceParameters(codeVerifier, computeS256Challenge(codeVerifier), METHOD_S256);
	}

	static void validateVerifier(String verifier) {
		if (verifier == null || verifier.length() < MIN_VERIFIER_LENGTH
				|| verifier.length() > MAX_VERIFIER_LENGTH) {
			throw new IllegalArgumentException("PKCE code_verifier length must be between 43 and 128 characters");
		}
		for (int i = 0; i < verifier.length(); i++) {
			char ch = verifier.charAt(i);
			boolean unreserved = (ch >= 'A' && ch <= 'Z')
					|| (ch >= 'a' && ch <= 'z')
					|| (ch >= '0' && ch <= '9')
					|| ch == '-' || ch == '.' || ch == '_' || ch == '~';
			if (!unreserved) {
				throw new IllegalArgumentException("PKCE code_verifier contains invalid characters");
			}
		}
	}

	private static String computeS256Challenge(String verifier) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hashed = digest.digest(verifier.getBytes(StandardCharsets.US_ASCII));
			return Base64.getUrlEncoder().withoutPadding().encodeToString(hashed);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm is unavailable", ex);
		}
	}

	@Override
	public String toString() {
		return "PkceParameters[codeVerifier=<redacted>, codeChallengeMethod=" + codeChallengeMethod + "]";
	}

}
