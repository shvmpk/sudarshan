package com.shvmpk.sudarshan.audit;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import com.shvmpk.sudarshan.core.audit.AuditEvent;

/**
 * Defense-in-depth redaction filter applied before any audit event is logged, persisted,
 * or exported.
 *
 * <p>
 * Masks sensitive metadata keys and scrubs bearer/JWT patterns from string values so
 * credentials, tokens, secrets, and unnecessary PII never leave the trust boundary.
 * </p>
 */
public final class AuditRedactor {

	public static final String REDACTED = "<redacted>";

	private static final Set<String> SENSITIVE_KEY_TOKENS = Set.of("password", "passwd", "pwd", "secret", "token",
			"access_token", "refresh_token", "id_token", "authorization", "cookie", "set-cookie", "credential",
			"api_key", "apikey", "private_key", "privatekey", "client_secret", "clientsecret", "ssn",
			"authorization_header", "x-api-key");

	private static final Pattern BEARER_PATTERN = Pattern.compile("(?i)bearer\\s+[A-Za-z0-9\\-._~+/]+=*");

	private static final Pattern JWT_PATTERN = Pattern
		.compile("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b");

	public AuditRedactor() {
	}

	/**
	 * Returns a redacted copy of the supplied metadata map.
	 */
	public Map<String, Object> redactMetadata(Map<String, Object> metadata) {
		if (metadata == null || metadata.isEmpty()) {
			return Map.of();
		}
		Map<String, Object> sanitized = new LinkedHashMap<>();
		for (Map.Entry<String, Object> entry : metadata.entrySet()) {
			String key = entry.getKey();
			if (isSensitiveKey(key)) {
				sanitized.put(key, REDACTED);
			}
			else {
				sanitized.put(key, redactValue(entry.getValue()));
			}
		}
		return Map.copyOf(sanitized);
	}

	/**
	 * Returns a copy of {@code event} whose metadata and textual fields are scrubbed of
	 * sensitive patterns.
	 */
	public AuditEvent redact(AuditEvent event) {
		Objects.requireNonNull(event, "event must not be null");
		AuditEvent.Builder builder = AuditEvent.builder(event.category(), scrubText(event.action()), event.outcome())
			.eventId(event.eventId())
			.timestamp(event.timestamp())
			.metadata(redactMetadata(event.metadata()));
		event.actorId().map(AuditRedactor::scrubText).ifPresent(builder::actorId);
		event.target().map(AuditRedactor::scrubText).ifPresent(builder::target);
		event.tenantId().ifPresent(builder::tenantId);
		event.applicationId().ifPresent(builder::applicationId);
		event.sourceIp().ifPresent(builder::sourceIp);
		event.correlationId().ifPresent(builder::correlationId);
		return builder.build();
	}

	/**
	 * Scrubs inline Bearer tokens and JWT-shaped strings.
	 */
	public static String scrubText(String value) {
		if (value == null || value.isEmpty()) {
			return value;
		}
		String scrubbed = BEARER_PATTERN.matcher(value).replaceAll("Bearer " + REDACTED);
		return JWT_PATTERN.matcher(scrubbed).replaceAll(REDACTED);
	}

	public static boolean isSensitiveKey(String key) {
		if (key == null || key.isBlank()) {
			return false;
		}
		String normalized = key.trim().toLowerCase(Locale.ROOT);
		for (String token : SENSITIVE_KEY_TOKENS) {
			if (normalized.contains(token)) {
				return true;
			}
		}
		return false;
	}

	private Object redactValue(Object value) {
		if (value == null) {
			return null;
		}
		if (value instanceof String str) {
			return scrubText(str);
		}
		if (value instanceof Map<?, ?> map) {
			Map<String, Object> copy = new LinkedHashMap<>();
			for (Map.Entry<?, ?> entry : map.entrySet()) {
				String key = String.valueOf(entry.getKey());
				copy.put(key, isSensitiveKey(key) ? REDACTED : redactValue(entry.getValue()));
			}
			return copy;
		}
		if (value instanceof Collection<?> collection) {
			List<Object> copy = new java.util.ArrayList<>(collection.size());
			for (Object element : collection) {
				copy.add(redactValue(element));
			}
			return List.copyOf(copy);
		}
		return value;
	}

}
