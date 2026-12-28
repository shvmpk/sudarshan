package com.shvmpk.sudarshan.autoconfigure;

import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

import com.shvmpk.sudarshan.autoconfigure.config.KeycloakProperties;
import com.shvmpk.sudarshan.core.observability.SecurityMetrics;
import com.shvmpk.sudarshan.core.observability.SecurityTracer;
import com.shvmpk.sudarshan.keycloak.oidc.KeycloakOidcDiscoveryClient;
import com.shvmpk.sudarshan.policy.opa.OpaPolicyClient;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Strictly conditional observability auto-configuration for Micrometer metrics,
 * feature-scoped health indicators, and Micrometer Tracing.
 *
 * <p>
 * Disabled features register zero meters, health indicators, or tracing bridges. Metric
 * labels and span tags strictly prohibit user identifiers, tokens, secrets, or sensitive
 * personal data.
 * </p>
 */
@AutoConfiguration(after = { SudarshanAutoConfiguration.class, SudarshanOptionalFeatureAutoConfiguration.class },
		afterName = { "org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration",
				"org.springframework.boot.micrometer.metrics.autoconfigure.CompositeMeterRegistryAutoConfiguration",
				"org.springframework.boot.micrometer.tracing.autoconfigure.MicrometerTracingAutoConfiguration",
				"org.springframework.boot.micrometer.tracing.opentelemetry.autoconfigure.OpenTelemetryTracingAutoConfiguration" })
public class SudarshanObservabilityAutoConfiguration {

	private static final Set<String> SAFE_TAG_ALLOWLIST = Set.of("provider", "outcome", "reason", "category", "stage",
			"action", "component", "correlationId");

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.observability.metrics", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
	static class MetricsBeansConfiguration {

		@Bean
		@ConditionalOnBean(MeterRegistry.class)
		@ConditionalOnMissingBean(SecurityMetrics.class)
		SecurityMetrics sudarshanSecurityMetrics(MeterRegistry meterRegistry) {
			return new MicrometerSecurityMetrics(meterRegistry);
		}

		@Bean
		@ConditionalOnMissingBean(name = "sudarshanKeycloakHealthIndicator")
		@ConditionalOnClass(name = "org.springframework.boot.health.contributor.HealthIndicator")
		HealthIndicator sudarshanKeycloakHealthIndicator(KeycloakProperties keycloakProperties) {
			KeycloakOidcDiscoveryClient discovery = new KeycloakOidcDiscoveryClient();
			String issuer = keycloakProperties.getIssuerUri();
			return () -> {
				try {
					discovery.discover(issuer);
					return Health.up().withDetail("component", "keycloak-oidc").build();
				}
				catch (RuntimeException failure) {
					return Health.down().withDetail("component", "keycloak-oidc").build();
				}
			};
		}

		@Bean
		@ConditionalOnProperty(prefix = "enterprise.security.integrations.opa", name = "enabled", havingValue = "true")
		@ConditionalOnBean(OpaPolicyClient.class)
		@ConditionalOnClass(name = "org.springframework.boot.health.contributor.HealthIndicator")
		@ConditionalOnMissingBean(name = "sudarshanOpaHealthIndicator")
		HealthIndicator sudarshanOpaHealthIndicator(OpaPolicyClient opaPolicyClient) {
			return () -> opaPolicyClient.isHealthy() ? Health.up().withDetail("component", "opa").build()
					: Health.down().withDetail("component", "opa").build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.observability.tracing", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "io.micrometer.tracing.Tracer")
	static class TracingBeansConfiguration {

		@Bean
		@ConditionalOnBean(Tracer.class)
		@ConditionalOnMissingBean(SecurityTracer.class)
		SecurityTracer sudarshanSecurityTracer(ObjectProvider<Tracer> tracerProvider) {
			Tracer tracer = tracerProvider.getIfAvailable();
			return (tracer != null) ? new MicrometerSecurityTracer(tracer) : SecurityTracer.NOOP;
		}

	}

	/**
	 * Micrometer implementation enforcing low-cardinality, non-PII labels only.
	 */
	static final class MicrometerSecurityMetrics implements SecurityMetrics {

		private final MeterRegistry registry;

		MicrometerSecurityMetrics(MeterRegistry registry) {
			this.registry = Objects.requireNonNull(registry, "registry must not be null");
		}

		@Override
		public void recordAuthenticationSuccess(String provider) {
			Counter.builder("sudarshan.authentication.total")
				.tag("provider", safeLabel(provider))
				.tag("outcome", "success")
				.register(this.registry)
				.increment();
		}

		@Override
		public void recordAuthenticationFailure(String provider, String reason) {
			Counter.builder("sudarshan.authentication.total")
				.tag("provider", safeLabel(provider))
				.tag("outcome", "failure")
				.tag("reason", safeLabel(reason))
				.register(this.registry)
				.increment();
		}

		@Override
		public void recordAuthorizationDenied(String reason) {
			Counter.builder("sudarshan.authorization.denied.total")
				.tag("reason", safeLabel(reason))
				.register(this.registry)
				.increment();
		}

		@Override
		public void recordPolicyEvaluation(String provider, String outcome, Duration latency) {
			Timer.builder("sudarshan.policy.evaluation.duration")
				.tag("provider", safeLabel(provider))
				.tag("outcome", safeLabel(outcome))
				.register(this.registry)
				.record(latency != null ? latency : Duration.ZERO);
		}

		@Override
		public void recordAuditFailure(String stage) {
			Counter.builder("sudarshan.audit.failures.total")
				.tag("stage", safeLabel(stage))
				.register(this.registry)
				.increment();
		}

		@Override
		public void recordRequestLatency(String outcome, Duration latency) {
			Timer.builder("sudarshan.security.request.duration")
				.tag("outcome", safeLabel(outcome))
				.register(this.registry)
				.record(latency != null ? latency : Duration.ZERO);
		}

		private static String safeLabel(String value) {
			if (value == null || value.isBlank()) {
				return "unknown";
			}
			String normalized = value.trim().toLowerCase(java.util.Locale.ROOT);
			return (normalized.length() > 48) ? normalized.substring(0, 48) : normalized;
		}

	}

	/**
	 * Micrometer Tracing implementation propagating spans across sync/async work while
	 * strictly allowlisting span tags.
	 */
	static final class MicrometerSecurityTracer implements SecurityTracer {

		private final Tracer tracer;

		MicrometerSecurityTracer(Tracer tracer) {
			this.tracer = Objects.requireNonNull(tracer, "tracer must not be null");
		}

		@Override
		public <T> T trace(String spanName, Map<String, String> tags, Supplier<T> operation) {
			Span span = this.tracer.nextSpan().name(spanName);
			if (tags != null) {
				for (Map.Entry<String, String> entry : tags.entrySet()) {
					if (SAFE_TAG_ALLOWLIST.contains(entry.getKey()) && entry.getValue() != null) {
						span.tag(entry.getKey(), entry.getValue());
					}
				}
			}
			try (Tracer.SpanInScope ignored = this.tracer.withSpan(span.start())) {
				return operation.get();
			}
			catch (RuntimeException failure) {
				span.error(failure);
				throw failure;
			}
			finally {
				span.end();
			}
		}

		@Override
		public Runnable wrap(Runnable task) {
			Span current = this.tracer.currentSpan();
			if (current == null) {
				return task;
			}
			return () -> {
				try (Tracer.SpanInScope ignored = this.tracer.withSpan(current)) {
					task.run();
				}
			};
		}

	}

}
