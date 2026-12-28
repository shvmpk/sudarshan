package com.shvmpk.sudarshan.authentication.jwt;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Routes a JWT to a trusted decoder selected by the token's unverified {@code iss} claim.
 *
 * <p>
 * The issuer is read only to choose a configured decoder. Signature, issuer, audience,
 * and all other validations are then performed by that decoder. Unknown issuers and
 * malformed tokens fail closed with a sanitized exception.
 * </p>
 */
public final class IssuerRoutingJwtDecoder implements JwtDecoder {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private final Map<String, JwtDecoder> decodersByIssuer;

	public IssuerRoutingJwtDecoder(Map<String, JwtDecoder> decodersByIssuer) {
		Objects.requireNonNull(decodersByIssuer, "decodersByIssuer must not be null");
		if (decodersByIssuer.isEmpty()) {
			throw new IllegalArgumentException("at least one issuer decoder is required");
		}
		Map<String, JwtDecoder> copy = new LinkedHashMap<>();
		for (Map.Entry<String, JwtDecoder> entry : decodersByIssuer.entrySet()) {
			String issuer = Objects.requireNonNull(entry.getKey(), "issuer must not be null").trim();
			JwtDecoder decoder = Objects.requireNonNull(entry.getValue(), "decoder must not be null");
			if (issuer.isEmpty() || copy.put(issuer, decoder) != null) {
				throw new IllegalArgumentException("issuer registrations must be non-blank and unique");
			}
		}
		this.decodersByIssuer = Map.copyOf(copy);
	}

	public Set<String> issuers() {
		return this.decodersByIssuer.keySet();
	}

	@Override
	public org.springframework.security.oauth2.jwt.Jwt decode(String token) {
		if (token == null || token.isBlank()) {
			throw new BadJwtException("Invalid token");
		}
		String issuer = readIssuer(token);
		JwtDecoder decoder = this.decodersByIssuer.get(issuer);
		if (decoder == null) {
			throw new BadJwtException("Invalid token");
		}
		return decoder.decode(token);
	}

	private static String readIssuer(String token) {
		String[] parts = token.split("\\.", -1);
		if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
			throw new BadJwtException("Invalid token");
		}
		try {
			byte[] payload = Base64.getUrlDecoder().decode(parts[1]);
			JsonNode claims = JSON_MAPPER.readTree(payload);
			if (claims == null) {
				throw new BadJwtException("Invalid token");
			}
			JsonNode issuerNode = claims.get("iss");
			if (issuerNode == null || !issuerNode.isString() || issuerNode.asString().isBlank()) {
				throw new BadJwtException("Invalid token");
			}
			return issuerNode.asString().trim();
		}
		catch (BadJwtException ex) {
			throw ex;
		}
		catch (RuntimeException ex) {
			throw new BadJwtException("Invalid token");
		}
	}

}
