package com.shvmpk.sudarshan.integration;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.policy.PolicyDefinition;
import com.shvmpk.sudarshan.core.policy.PolicyEffect;
import com.shvmpk.sudarshan.core.policy.PolicyScope;
import com.shvmpk.sudarshan.core.policy.PolicyVersion;
import com.shvmpk.sudarshan.integration.support.PinnedImages;
import com.shvmpk.sudarshan.policy.PolicyLifecycleException;
import com.shvmpk.sudarshan.policy.PolicyManager;
import com.shvmpk.sudarshan.policy.PolicyMutationEvent;
import com.shvmpk.sudarshan.policy.PolicyMutationType;
import com.shvmpk.sudarshan.policy.PolicyReasonCodes;
import com.shvmpk.sudarshan.policy.PolicyRule;
import com.shvmpk.sudarshan.policy.PolicySpecification;
import com.shvmpk.sudarshan.policy.PolicyValidationException;
import com.shvmpk.sudarshan.policy.cache.CachingPolicyEngine;
import com.shvmpk.sudarshan.policy.cache.RedisCacheAdapter;
import com.shvmpk.sudarshan.policy.cache.RedisCacheInvalidationBus;
import com.shvmpk.sudarshan.policy.cache.RedisOutageMode;
import com.shvmpk.sudarshan.policy.opa.OpaPolicyClient;
import com.shvmpk.sudarshan.policy.opa.OpaPolicyEngine;
import com.shvmpk.sudarshan.policy.persistence.JpaPolicyPersistenceSupport;
import com.shvmpk.sudarshan.policy.persistence.JpaPolicyStorage;
import com.shvmpk.sudarshan.policy.persistence.PolicyMigrationRunner;

import org.awaitility.Awaitility;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.web.client.RestClient;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("integration")
class PolicyPlatformIT {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-27T12:00:00Z");

	@Test
	void postgresPolicyPersistenceVersionsRollbackAndTenantIsolation() {
		try (PostgreSQLContainer postgres = new PostgreSQLContainer(DockerImageName.parse(PinnedImages.POSTGRESQL))) {
			postgres.start();
			PGSimpleDataSource dataSource = new PGSimpleDataSource();
			dataSource.setUrl(postgres.getJdbcUrl());
			dataSource.setUser(postgres.getUsername());
			dataSource.setPassword(postgres.getPassword());

			new PolicyMigrationRunner(dataSource).migrate();
			LocalContainerEntityManagerFactoryBean factory = JpaPolicyPersistenceSupport
				.createEntityManagerFactoryBean(dataSource);
			factory.afterPropertiesSet();
			try {
				JpaTransactionManager txManager = JpaPolicyPersistenceSupport
					.createTransactionManager(factory.getObject());
				AtomicReference<Optional<String>> tenant = new AtomicReference<>(Optional.empty());
				JpaPolicyStorage storage = new JpaPolicyStorage(factory.getObject(), txManager,
						Clock.fixed(FIXED_NOW, ZoneOffset.UTC), tenant::get);
				PolicyManager manager = new PolicyManager(storage, Clock.fixed(FIXED_NOW, ZoneOffset.UTC));

				PolicyDefinition v1 = policy("inv-policy", "tenant-a", PolicyEffect.ALLOW, 10, "invoice:read");
				PolicyVersion created = manager.create(v1);
				assertEquals(1L, created.version());
				assertTrue(created.active());

				PolicyDefinition v2 = policy("inv-policy", "tenant-a", PolicyEffect.DENY, 20, "invoice:read");
				PolicyVersion updated = manager.update(v2);
				assertEquals(2L, updated.version());
				assertFalse(updated.active());
				assertEquals(1L, manager.findActive("inv-policy").orElseThrow().version());

				// Scope immutability enforced across versions
				PolicyDefinition wrongScope = policy("inv-policy", "tenant-b", PolicyEffect.ALLOW, 5, "invoice:read");
				assertThrows(PolicyValidationException.class, () -> manager.update(wrongScope));

				PolicyVersion activated = manager.activate("inv-policy", 2L);
				assertTrue(activated.active());
				assertEquals(PolicyEffect.DENY, manager.findActive("inv-policy").orElseThrow().definition().effect());

				PolicyVersion rolledBack = manager.rollback("inv-policy", 1L);
				assertEquals(1L, rolledBack.version());
				assertTrue(rolledBack.active());
				assertEquals(2, manager.history("inv-policy").size());

				// Cross-tenant isolation check
				tenant.set(Optional.of("tenant-b"));
				assertTrue(manager.findActive("inv-policy").isEmpty());
				assertTrue(manager.history("inv-policy").isEmpty());
				assertThrows(PolicyLifecycleException.class, () -> manager.deactivate("inv-policy"));
				assertThrows(PolicyLifecycleException.class, () -> manager.delete("inv-policy"));

				// Owner tenant can delete
				tenant.set(Optional.of("tenant-a"));
				assertTrue(manager.deactivate("inv-policy"));
				assertTrue(manager.findActive("inv-policy").isEmpty());
				assertTrue(manager.delete("inv-policy"));
				assertTrue(manager.history("inv-policy").isEmpty());
			}
			finally {
				factory.destroy();
			}
		}
	}

	@Test
	void opaIntegrationEvaluatesRealRegoPolicyAndFailsClosedWhenStopped() {
		try (GenericContainer<?> opa = new GenericContainer<>(DockerImageName.parse(PinnedImages.OPA))
			.withExposedPorts(8181)
			.withCommand("run", "--server", "--addr=:8181")
			.waitingFor(Wait.forHttp("/health").forStatusCode(200))) {
			opa.start();
			String baseUrl = "http://" + opa.getHost() + ":" + opa.getMappedPort(8181);
			RestClient.builder().baseUrl(baseUrl).build().put().uri("/v1/policies/sudarshan").body("""
					package sudarshan
					default allow := false
					allow if {
						input.action == "READ"
						"ANALYST" in input.principal.roles
					}
					""").retrieve().toBodilessEntity();

			OpaPolicyClient client = new OpaPolicyClient(baseUrl);
			assertTrue(client.isHealthy());
			OpaPolicyEngine engine = new OpaPolicyEngine(client);

			AuthorizationRequest allowed = AuthorizationRequest
				.builder(AuthenticationContext.builder("u1").roles(List.of("ANALYST")).build(), Resource.of("report"),
						Action.of("READ"))
				.tenant(TenantContext.of("t1"))
				.requiredPermissions(List.of(Permission.of("REPORT_VIEW")))
				.build();
			AuthorizationRequest denied = AuthorizationRequest
				.builder(AuthenticationContext.builder("u2").roles(List.of("GUEST")).build(), Resource.of("report"),
						Action.of("READ"))
				.build();

			assertTrue(engine.evaluate(allowed).isAllowed());
			assertTrue(engine.evaluate(denied).isDenied());

			opa.stop();
			assertFalse(client.isHealthy());
			AuthorizationDecision outage = engine.evaluate(allowed);
			assertTrue(outage.isDenied());
			assertEquals(List.of(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE), outage.reasonCodes());
		}
	}

	@Test
	void redisCrossInstanceCacheInvalidationAndOutageHandling() throws Exception {
		try (GenericContainer<?> redis = new GenericContainer<>(DockerImageName.parse(PinnedImages.REDIS))
			.withExposedPorts(6379)
			.waitingFor(Wait.forListeningPort())) {
			redis.start();
			LettuceConnectionFactory factoryA = redisFactory(redis.getHost(), redis.getMappedPort(6379));
			LettuceConnectionFactory factoryB = redisFactory(redis.getHost(), redis.getMappedPort(6379));
			StringRedisTemplate templateA = new StringRedisTemplate(factoryA);
			StringRedisTemplate templateB = new StringRedisTemplate(factoryB);
			RedisCacheInvalidationBus busA = new RedisCacheInvalidationBus(templateA);
			RedisCacheInvalidationBus busB = new RedisCacheInvalidationBus(templateB);
			RedisMessageListenerContainer listenerContainerB = new RedisMessageListenerContainer();
			listenerContainerB.setConnectionFactory(factoryB);
			listenerContainerB.addMessageListener(busB, new ChannelTopic(busB.channel()));
			listenerContainerB.afterPropertiesSet();
			listenerContainerB.start();
			try {
				AtomicReference<AuthorizationDecision> live = new AtomicReference<>(
						AuthorizationDecision.allow(PolicyReasonCodes.POLICY_ALLOWED));
				AtomicInteger evalA = new AtomicInteger();
				AtomicInteger evalB = new AtomicInteger();
				CachingPolicyEngine nodeA = new CachingPolicyEngine(r -> {
					evalA.incrementAndGet();
					return live.get();
				}, new RedisCacheAdapter(templateA), Duration.ofMinutes(5), RedisOutageMode.FAIL_CLOSED, busA,
						Clock.fixed(FIXED_NOW, ZoneOffset.UTC), "instance-a");
				CachingPolicyEngine nodeB = new CachingPolicyEngine(r -> {
					evalB.incrementAndGet();
					return live.get();
				}, new RedisCacheAdapter(templateB), Duration.ofMinutes(5), RedisOutageMode.FAIL_CLOSED, busB,
						Clock.fixed(FIXED_NOW, ZoneOffset.UTC), "instance-b");
				busA.registerListener(nodeA);
				busB.registerListener(nodeB);

				AuthorizationRequest req = AuthorizationRequest
					.builder(AuthenticationContext.of("alice"), Resource.of("doc", "1"), Action.of("READ"))
					.tenant(TenantContext.of("t1"))
					.build();

				assertTrue(nodeA.evaluate(req).isAllowed());
				assertTrue(nodeB.evaluate(req).isAllowed());
				assertEquals(1, evalA.get());
				assertEquals(0, evalB.get(), "nodeB should reuse the shared Redis decision populated by nodeA");

				live.set(AuthorizationDecision.deny(PolicyReasonCodes.POLICY_DENIED));
				nodeA.onMutation(new PolicyMutationEvent(PolicyMutationType.ACTIVATED, "p-1",
						Optional.of(PolicyScope.tenant("t1")), Optional.of(2L), FIXED_NOW));

				Awaitility.await().atMost(5, TimeUnit.SECONDS).until(() -> nodeB.currentEpoch() > 1L);
				assertTrue(nodeA.evaluate(req).isDenied());
				assertTrue(nodeB.evaluate(req).isDenied());

				redis.stop();
				AuthorizationDecision failClosed = nodeA.evaluate(req);
				assertTrue(failClosed.isDenied());
				assertEquals(List.of(PolicyReasonCodes.POLICY_ENGINE_UNAVAILABLE), failClosed.reasonCodes());
			}
			finally {
				listenerContainerB.stop();
				listenerContainerB.destroy();
				factoryA.destroy();
				factoryB.destroy();
			}
		}
	}

	private static LettuceConnectionFactory redisFactory(String host, int port) {
		RedisStandaloneConfiguration config = new RedisStandaloneConfiguration(host, port);
		org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration clientConfig = org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration
			.builder()
			.commandTimeout(Duration.ofSeconds(2))
			.build();
		LettuceConnectionFactory factory = new LettuceConnectionFactory(config, clientConfig);
		factory.afterPropertiesSet();
		return factory;
	}

	private static PolicyDefinition policy(String id, String tenantId, PolicyEffect effect, int priority,
			String permission) {
		PolicyRule rule = PolicyRule.builder()
			.permission(permission)
			.condition(com.shvmpk.sudarshan.policy.PolicyAttributeCondition.equals("department", "finance"))
			.build();
		return new PolicyDefinition(id, "Policy " + id, PolicyScope.tenant(tenantId), priority, effect,
				PolicySpecification.of(List.of(rule)).toMap());
	}

}
