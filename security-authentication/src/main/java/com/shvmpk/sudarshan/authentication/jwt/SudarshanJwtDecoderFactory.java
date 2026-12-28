package com.shvmpk.sudarshan.authentication.jwt;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtTypeValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.SupplierJwtDecoder;

/**
 * Builds deny-by-default {@link JwtDecoder}s from validated
 * {@link JwtValidationSettings}.
 *
 * <p>
 * Every decoder enforces the signature through the configured JWK source, the algorithm
 * allowlist, issuer, audience, expiry, not-before (when present), issued-at sanity,
 * required claims, JOSE header type, and expected payload token type. Invalid tokens are
 * rejected with sanitized exceptions that never include token contents.
 * </p>
 */
public final class SudarshanJwtDecoderFactory {

	private SudarshanJwtDecoderFactory() {
	}

	/**
	 * Creates a decoder for the supplied validation settings.
	 * @param settings validated JWT validation policy
	 * @return configured decoder
	 */
	public static JwtDecoder create(JwtValidationSettings settings) {
		return create(settings, null);
	}

	static JwtDecoder create(JwtValidationSettings settings, Clock clock) {
		Objects.requireNonNull(settings, "settings must not be null");
		if (settings.jwkSetUri() == null) {
			// Discovery must not make application startup depend on IdP availability.
			return new SupplierJwtDecoder(() -> createNimbusDecoder(settings, clock));
		}
		return createNimbusDecoder(settings, clock);
	}

	private static NimbusJwtDecoder createNimbusDecoder(JwtValidationSettings settings, Clock clock) {
		NimbusJwtDecoder.JwkSetUriJwtDecoderBuilder builder = (settings.jwkSetUri() != null)
				? NimbusJwtDecoder.withJwkSetUri(settings.jwkSetUri())
				: NimbusJwtDecoder.withIssuerLocation(settings.issuer());
		builder.jwsAlgorithms(algorithms -> {
			algorithms.clear();
			algorithms.addAll(settings.signatureAlgorithms());
		});
		builder.validateType(false);
		NimbusJwtDecoder decoder = builder.build();
		decoder.setJwtValidator(validators(settings, clock));
		return decoder;
	}

	private static OAuth2TokenValidator<Jwt> validators(JwtValidationSettings settings, Clock clock) {
		List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>();
		JwtTimestampValidator timestamps = new JwtTimestampValidator(settings.clockSkew());
		timestamps.setAllowEmptyExpiryClaim(false);
		timestamps.setAllowEmptyNotBeforeClaim(true);
		if (clock != null) {
			timestamps.setClock(clock);
		}
		validators.add(timestamps);

		validators.add(issuedAtNotInFuture(settings, clock));

		validators.add(new JwtIssuerValidator(settings.issuer()));
		validators.add(new JwtClaimValidator<Object>("aud", value -> matchesAudience(value, settings.audiences())));
		for (String claim : settings.requiredClaims()) {
			validators.add(new JwtClaimValidator<Object>(claim, SudarshanJwtDecoderFactory::hasClaimValue));
		}
		validators.add(new JwtTypeValidator(settings.allowedTokenTypes()));
		validators
			.add(new JwtClaimValidator<String>("typ", value -> value != null && settings.tokenType().equals(value)));
		return new DelegatingOAuth2TokenValidator<>(validators);
	}

	private static OAuth2TokenValidator<Jwt> issuedAtNotInFuture(JwtValidationSettings settings, Clock clock) {
		Clock effectiveClock = (clock != null) ? clock : Clock.systemUTC();
		return jwt -> {
			Instant issuedAt = jwt.getIssuedAt();
			if (issuedAt != null && issuedAt.isAfter(Instant.now(effectiveClock).plus(settings.clockSkew()))) {
				return OAuth2TokenValidatorResult
					.failure(new OAuth2Error("invalid_token", "iat claim is invalid.", null));
			}
			return OAuth2TokenValidatorResult.success();
		};
	}

	private static boolean matchesAudience(Object claimValue, Collection<String> requiredAudiences) {
		if (claimValue instanceof Collection<?> values) {
			for (Object value : values) {
				if (value instanceof String audience && requiredAudiences.contains(audience)) {
					return true;
				}
			}
			return false;
		}
		return claimValue instanceof String audience && requiredAudiences.contains(audience);
	}

	private static boolean hasClaimValue(Object value) {
		if (value == null) {
			return false;
		}
		if (value instanceof CharSequence text) {
			return !text.toString().isBlank();
		}
		if (value instanceof Collection<?> collection) {
			return !collection.isEmpty();
		}
		return true;
	}

}
