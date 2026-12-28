package com.shvmpk.sudarshan.multitenancy;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.DecisionOutcome;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantResolutionRequest;
import com.shvmpk.sudarshan.core.tenant.TenantStatus;
import com.shvmpk.sudarshan.multitenancy.isolation.DatabasePerTenantIsolationStrategy;
import com.shvmpk.sudarshan.multitenancy.isolation.SharedSchemaTenantIsolationStrategy;
import com.shvmpk.sudarshan.multitenancy.isolation.TenantDataSourceRegistry;
import com.shvmpk.sudarshan.multitenancy.isolation.TenantIdentifierSanitizer;
import com.shvmpk.sudarshan.multitenancy.isolation.TenantRoutingDataSource;
import com.shvmpk.sudarshan.multitenancy.lifecycle.TenantLifecycleService;
import com.shvmpk.sudarshan.multitenancy.persistence.InMemoryTenantRepository;
import com.shvmpk.sudarshan.multitenancy.resolution.DefaultTenantMembershipValidator;
import com.shvmpk.sudarshan.multitenancy.resolution.HeaderTenantResolver;
import com.shvmpk.sudarshan.multitenancy.resolution.SubdomainTenantResolver;
import com.shvmpk.sudarshan.multitenancy.resolution.TenantResolutionChain;
import com.shvmpk.sudarshan.multitenancy.resolution.TokenClaimTenantResolver;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import javax.sql.DataSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MultiTenancyTest {

	private static final Instant NOW = Instant.parse("2026-12-27T12:00:00Z");

	@AfterEach
	void clearHolder() {
		TenantContextHolder.clear();
	}

	@Test
	void tokenHeaderAndSubdomainResolversPreventSpoofingAndAmbiguity() {
		AuthenticationContext alice = AuthenticationContext.builder("alice")
			.attributes(Map.of("tenant_id", "tenant-a", "authorized_tenants", List.of("tenant-a", "tenant-c")))
			.build();
		DefaultTenantMembershipValidator validator = new DefaultTenantMembershipValidator();

		TokenClaimTenantResolver tokenResolver = new TokenClaimTenantResolver("tenant_id");
		assertEquals(Optional.of(TenantContext.of("tenant-a")),
				tokenResolver.resolve(TenantResolutionRequest.builder().authentication(alice).build()));

		HeaderTenantResolver headerResolver = new HeaderTenantResolver("X-Tenant-Id", validator);
		assertEquals(Optional.of(TenantContext.of("tenant-c")), headerResolver.resolve(
				TenantResolutionRequest.builder().authentication(alice).header("X-Tenant-Id", "tenant-c").build()));
		SudarshanException spoofedHeader = assertThrows(SudarshanException.class, () -> headerResolver.resolve(
				TenantResolutionRequest.builder().authentication(alice).header("X-Tenant-Id", "tenant-b").build()));
		assertEquals(SecurityErrorCode.TENANT_ACCESS_DENIED, spoofedHeader.errorCode());
		SudarshanException ambiguousHeader = assertThrows(SudarshanException.class,
				() -> headerResolver.resolve(TenantResolutionRequest.builder()
					.authentication(alice)
					.header("X-Tenant-Id", "tenant-a", "tenant-c")
					.build()));
		assertEquals(SecurityErrorCode.TENANT_RESOLUTION_FAILED, ambiguousHeader.errorCode());

		SubdomainTenantResolver subdomainResolver = new SubdomainTenantResolver("example.test", validator);
		assertEquals(Optional.of(TenantContext.of("tenant-a")), subdomainResolver.resolve(
				TenantResolutionRequest.builder().authentication(alice).host("tenant-a.example.test:8443").build()));
		assertThrows(SudarshanException.class, () -> subdomainResolver.resolve(
				TenantResolutionRequest.builder().authentication(alice).host("evil.tenant-a.example.test").build()));
		assertEquals(SecurityErrorCode.TENANT_ACCESS_DENIED,
				assertThrows(SudarshanException.class, () -> subdomainResolver.resolve(
						TenantResolutionRequest.builder().authentication(alice).host("tenant-b.example.test").build()))
					.errorCode());

		TenantResolutionChain disagreeing = new TenantResolutionChain(List.of(tokenResolver, headerResolver),
				validator);
		assertEquals(SecurityErrorCode.TENANT_RESOLUTION_FAILED,
				assertThrows(SudarshanException.class,
						() -> disagreeing.resolveRequired(TenantResolutionRequest.builder()
							.authentication(alice)
							.header("X-Tenant-Id", "tenant-c")
							.build()))
					.errorCode());
		assertEquals(TenantContext.of("tenant-a"), disagreeing.resolveRequired(
				TenantResolutionRequest.builder().authentication(alice).header("X-Tenant-Id", "tenant-a").build()));
	}

	@Test
	void tenantContextPropagatesAndAlwaysCleansUpOnAsyncThread() {
		AtomicReference<Optional<TenantContext>> observed = new AtomicReference<>();
		TenantContextHolder.runWith(TenantContext.of("tenant-a"), () -> {
			Runnable wrapped = TenantContextPropagator.wrap(() -> observed.set(TenantContextHolder.get()));
			TenantContextHolder.runWith(TenantContext.of("tenant-b"), wrapped);
			assertEquals(Optional.of(TenantContext.of("tenant-a")), TenantContextHolder.get());
		});
		assertEquals(Optional.of(TenantContext.of("tenant-a")), observed.get());
		assertTrue(TenantContextHolder.get().isEmpty());
	}

	@Test
	void identifierSanitizerBlocksInjectionAndReservedSchemas() {
		assertEquals("tenant_acme_corp", TenantIdentifierSanitizer.deriveSchemaName("Acme-Corp!"));
		assertThrows(IllegalArgumentException.class,
				() -> TenantIdentifierSanitizer.requireSqlIdentifier("public; DROP TABLE users;--"));
		assertThrows(IllegalArgumentException.class,
				() -> TenantIdentifierSanitizer.requireSqlIdentifier("pg_catalog"));
		assertThrows(IllegalArgumentException.class, () -> TenantIdentifierSanitizer.requireSqlIdentifier("1bad"));
	}

	@Test
	void isolationAdaptersAndConsistencyContributorFailClosed() {
		SharedSchemaTenantIsolationStrategy shared = new SharedSchemaTenantIsolationStrategy();
		assertThrows(SudarshanException.class, () -> shared.assertSameTenant(TenantContext.of("a"), "b"));
		shared.assertSameTenant(TenantContext.of("a"), "a");

		TenantDataSourceRegistry dsRegistry = new TenantDataSourceRegistry();
		DataSource dsA = Mockito.mock(DataSource.class);
		dsRegistry.register("tenant-a", dsA);
		DatabasePerTenantIsolationStrategy dbStrategy = new DatabasePerTenantIsolationStrategy(dsRegistry);
		assertThrows(SudarshanException.class, () -> dbStrategy.resolveIsolationKey(TenantContext.of("unknown")));
		TenantRoutingDataSource routing = new TenantRoutingDataSource(TenantContextHolder.ACCESSOR, dsRegistry);
		assertThrows(SudarshanException.class, routing::getConnection);

		TenantConsistencyAuthorizationContributor contributor = new TenantConsistencyAuthorizationContributor(
				TenantContextHolder.ACCESSOR, new DefaultTenantMembershipValidator());
		AuthenticationContext alice = AuthenticationContext.builder("alice")
			.attributes(Map.of("tenant_id", "tenant-a"))
			.build();
		AuthorizationRequest reqA = AuthorizationRequest.builder(alice, Resource.of("inv"), Action.of("READ"))
			.tenant(TenantContext.of("tenant-a"))
			.build();
		assertEquals(DecisionOutcome.DENY, contributor.evaluate(reqA).outcome());
		TenantContextHolder.runWith(TenantContext.of("tenant-b"), () -> {
			assertEquals(List.of(TenantReasonCodes.TENANT_CONTEXT_MISMATCH), contributor.evaluate(reqA).reasonCodes());
		});
		TenantContextHolder.runWith(TenantContext.of("tenant-a"), () -> {
			assertEquals(DecisionOutcome.ABSTAIN, contributor.evaluate(reqA).outcome());
		});
	}

	@Test
	void lifecycleServiceEnforcesUniquenessActiveStateAndRejectsSecretConfig() {
		TenantLifecycleService service = new TenantLifecycleService(new InMemoryTenantRepository(),
				new SharedSchemaTenantIsolationStrategy(), Clock.fixed(NOW, ZoneOffset.UTC));
		service.register("tenant-a", "Tenant A", Optional.of("realm-a"), Optional.of("api-a"), Optional.of("google"),
				Map.of("region", "eu"));
		assertEquals(SecurityErrorCode.CONFLICT, assertThrows(SudarshanException.class, () -> service
			.register("tenant-a", "Dup", Optional.empty(), Optional.empty(), Optional.empty(), Map.of())).errorCode());
		assertEquals(SecurityErrorCode.VALIDATION_FAILED,
				assertThrows(SudarshanException.class, () -> service.register("tenant-b", "Bad", Optional.empty(),
						Optional.empty(), Optional.empty(), Map.of("clientSecret", "nope")))
					.errorCode());
		service.transitionStatus("tenant-a", TenantStatus.SUSPENDED);
		assertEquals(SecurityErrorCode.TENANT_ACCESS_DENIED, assertThrows(SudarshanException.class,
				() -> service.assertActiveIfRegistered(TenantContext.of("tenant-a")))
			.errorCode());
		service.transitionStatus("tenant-a", TenantStatus.ACTIVE);
		service.assertActiveIfRegistered(TenantContext.of("tenant-a"));
	}

}
