package com.shvmpk.sudarshan.integration.support;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Finalized, explicitly pinned container image baseline shared by integration
 * and Compose tests. Tags must never float to {@code latest} or a major-only
 * tag.
 */
public final class PinnedImages {

	public static final String KEYCLOAK = "quay.io/keycloak/keycloak:26.8.3";

	public static final String POSTGRESQL = "postgres:19-alpine3.25";

	public static final String REDIS = "redis:8.12.2-alpine";

	public static final String OPA = "openpolicyagent/opa:1.23.3-static";

	public static final String PROMETHEUS = "prom/prometheus:v3.17.0-busybox";

	public static final String GRAFANA = "grafana/grafana:13.4.0-slim";

	public static final String RYUK = "testcontainers/ryuk:0.14.0";

	public static final List<String> ALL = List.of(KEYCLOAK, POSTGRESQL, REDIS, OPA, PROMETHEUS, GRAFANA, RYUK);

	private PinnedImages() {
	}

	/**
	 * Returns the pinned image baseline keyed by service role.
	 *
	 * @return immutable role-to-image map
	 */
	public static Map<String, String> byRole() {
		Map<String, String> images = new LinkedHashMap<>();
		images.put("keycloak", KEYCLOAK);
		images.put("postgresql", POSTGRESQL);
		images.put("redis", REDIS);
		images.put("opa", OPA);
		images.put("prometheus", PROMETHEUS);
		images.put("grafana", GRAFANA);
		images.put("ryuk", RYUK);
		return Collections.unmodifiableMap(images);
	}

}
