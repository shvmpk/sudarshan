package com.shvmpk.sudarshan.policy.persistence;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import com.shvmpk.sudarshan.policy.PolicyReasonCodes;
import com.shvmpk.sudarshan.policy.PolicyValidationException;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * Strict Jackson 3 JSON codec for persisted policy specification maps.
 */
final class PolicySpecificationJsonCodec {

	private static final TypeReference<LinkedHashMap<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	private final JsonMapper mapper;

	PolicySpecificationJsonCodec() {
		this.mapper = JsonMapper.builder().build();
	}

	String encode(Map<String, Object> specification) {
		Objects.requireNonNull(specification, "specification must not be null");
		try {
			Object normalized = normalizeForJson(specification);
			return this.mapper.writeValueAsString(normalized);
		}
		catch (RuntimeException failure) {
			throw new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID,
					"policy specification could not be serialized");
		}
	}

	Map<String, Object> decode(String json) {
		if (json == null || json.isBlank()) {
			throw new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID,
					"persisted policy specification is empty");
		}
		try {
			Map<String, Object> decoded = this.mapper.readValue(json, MAP_TYPE);
			if (decoded == null) {
				throw new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID,
						"persisted policy specification is invalid");
			}
			return decoded;
		}
		catch (PolicyValidationException failure) {
			throw failure;
		}
		catch (RuntimeException failure) {
			throw new PolicyValidationException(PolicyReasonCodes.POLICY_INVALID,
					"persisted policy specification could not be parsed");
		}
	}

	private static Object normalizeForJson(Object value) {
		if (value == null) {
			throw new IllegalArgumentException("null values are not supported in policy specifications");
		}
		if (value instanceof String || value instanceof Boolean || value instanceof Integer || value instanceof Long
				|| value instanceof Double || value instanceof Float || value instanceof Short || value instanceof Byte
				|| value instanceof BigInteger || value instanceof BigDecimal) {
			return value;
		}
		if (value instanceof Character || value instanceof Enum<?> || value instanceof Instant
				|| value instanceof UUID) {
			return value.toString();
		}
		if (value instanceof Map<?, ?> map) {
			Map<String, Object> copy = new LinkedHashMap<>();
			for (Map.Entry<?, ?> entry : map.entrySet()) {
				String key = String.valueOf(Objects.requireNonNull(entry.getKey(), "key must not be null"));
				copy.put(key, normalizeForJson(entry.getValue()));
			}
			return copy;
		}
		if (value instanceof Collection<?> collection) {
			List<Object> copy = new ArrayList<>(collection.size());
			for (Object element : collection) {
				copy.add(normalizeForJson(element));
			}
			return copy;
		}
		throw new IllegalArgumentException("unsupported value type in policy specification");
	}

}
