package com.shvmpk.sudarshan.autoconfigure.validation;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.config.CorsProperties;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

/**
 * Rejects wildcard, malformed, and non-origin CORS entries. Explicit origins
 * remain required even when credentials are enabled.
 */
public class CorsConfigurationValidator implements ConstraintValidator<ValidCorsConfiguration, CorsProperties> {

	@Override
	public boolean isValid(CorsProperties value, ConstraintValidatorContext context) {
		if (value == null || !value.isEnabled()) {
			return true;
		}
		List<String> origins = value.getAllowedOrigins();
		if (origins == null) {
			return true;
		}
		for (String origin : origins) {
			if (!isExplicitOrigin(origin)) {
				context.disableDefaultConstraintViolation();
				context.buildConstraintViolationWithTemplate(ValidationMessages.CORS_ORIGINS_INVALID)
					.addConstraintViolation();
				return false;
			}
		}
		return true;
	}

	private boolean isExplicitOrigin(String origin) {
		if (origin == null || origin.isBlank() || origin.contains("*")) {
			return false;
		}
		try {
			URI uri = new URI(origin);
			String scheme = uri.getScheme();
			if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
				return false;
			}
			String path = uri.getPath();
			return uri.getHost() != null
					&& uri.getRawUserInfo() == null
					&& uri.getRawQuery() == null
					&& uri.getRawFragment() == null
					&& (path == null || path.isEmpty());
		}
		catch (URISyntaxException ex) {
			return false;
		}
	}
}
