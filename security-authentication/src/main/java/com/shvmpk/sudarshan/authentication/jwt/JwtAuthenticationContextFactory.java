package com.shvmpk.sudarshan.authentication.jwt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Converts an already validated {@link Jwt} into the immutable framework
 * {@link AuthenticationContext} using only trusted claims through configurable role,
 * group, and attribute converters.
 */
public final class JwtAuthenticationContextFactory implements Converter<Jwt, AuthenticationContext> {

	private final List<JwtRoleConverter> roleConverters;

	private final List<JwtGroupConverter> groupConverters;

	private final List<JwtAttributeConverter> attributeConverters;

	public JwtAuthenticationContextFactory(List<JwtRoleConverter> roleConverters,
			List<JwtGroupConverter> groupConverters, List<JwtAttributeConverter> attributeConverters) {
		this.roleConverters = List.copyOf(nullToEmpty(roleConverters));
		this.groupConverters = List.copyOf(nullToEmpty(groupConverters));
		this.attributeConverters = List.copyOf(nullToEmpty(attributeConverters));
		for (JwtRoleConverter converter : this.roleConverters) {
			Objects.requireNonNull(converter, "role converter must not be null");
		}
		for (JwtGroupConverter converter : this.groupConverters) {
			Objects.requireNonNull(converter, "group converter must not be null");
		}
		for (JwtAttributeConverter converter : this.attributeConverters) {
			Objects.requireNonNull(converter, "attribute converter must not be null");
		}
	}

	@Override
	public AuthenticationContext convert(Jwt jwt) {
		Objects.requireNonNull(jwt, "jwt must not be null");
		try {
			String subject = jwt.getSubject();
			if (subject == null || subject.isBlank()) {
				throw new BadJwtException("Invalid token");
			}
			String issuer = (jwt.getIssuer() != null) ? jwt.getIssuer().toString() : null;
			String clientId = firstText(jwt.getClaimAsString("azp"), jwt.getClaimAsString("client_id"));

			List<String> roles = new ArrayList<>();
			for (JwtRoleConverter converter : this.roleConverters) {
				addValues(roles, converter.convert(jwt));
			}
			List<String> groups = new ArrayList<>();
			for (JwtGroupConverter converter : this.groupConverters) {
				addValues(groups, converter.convert(jwt));
			}
			Map<String, Object> attributes = new LinkedHashMap<>();
			for (JwtAttributeConverter converter : this.attributeConverters) {
				Map<String, Object> converted = converter.convert(jwt);
				if (converted != null) {
					converted.forEach((name, value) -> {
						if (name != null && !name.isBlank() && value != null) {
							attributes.put(name, value);
						}
					});
				}
			}

			AuthenticationContext.Builder builder = AuthenticationContext.builder(subject)
				.roles(roles)
				.groups(groups)
				.attributes(attributes);
			if (issuer != null && !issuer.isBlank()) {
				builder.issuer(issuer);
			}
			if (clientId != null) {
				builder.clientId(clientId);
			}
			return builder.build();
		}
		catch (BadJwtException ex) {
			throw ex;
		}
		catch (RuntimeException ex) {
			throw new BadJwtException("Invalid token");
		}
	}

	private static void addValues(Collection<String> target, Collection<String> values) {
		if (values == null) {
			return;
		}
		for (String value : values) {
			if (value != null && !value.isBlank()) {
				target.add(value.trim());
			}
		}
	}

	private static String firstText(String... values) {
		for (String value : values) {
			if (value != null && !value.isBlank()) {
				return value.trim();
			}
		}
		return null;
	}

	private static <T> List<T> nullToEmpty(List<T> values) {
		return (values == null) ? List.of() : values;
	}

}
