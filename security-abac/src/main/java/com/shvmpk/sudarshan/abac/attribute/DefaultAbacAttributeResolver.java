package com.shvmpk.sudarshan.abac.attribute;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.shvmpk.sudarshan.abac.AbacEnvironment;
import com.shvmpk.sudarshan.abac.AbacReasonCodes;
import com.shvmpk.sudarshan.core.attribute.AttributeProvider;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;

/**
 * Default {@link AbacAttributeResolver} resolving registered attributes from validated
 * authentication, tenant, group, resource, request, ownership, environment, time, and
 * custom-provider context.
 *
 * <p>
 * Client-supplied values are never read directly. Identity attributes come from the
 * immutable {@link AuthenticationContext}; request/resource/group context comes from the
 * trusted {@link AuthorizationRequest} built by the framework or application; environment
 * values are trusted application configuration; custom attributes come only from
 * registered {@link AttributeProvider} beans. Every value is validated and normalized
 * against the registered {@link AbacValueType}. Invalid values, failing providers, and
 * failing ownership resolvers raise a sanitized {@link AbacAttributeResolutionException}
 * so callers deny closed.
 * </p>
 */
public final class DefaultAbacAttributeResolver implements AbacAttributeResolver {

	private final AbacAttributeRegistry registry;

	private final List<AttributeProvider> providers;

	private final OwnershipResolver ownershipResolver;

	private final Clock clock;

	private final AbacEnvironment environment;

	/**
	 * Creates a resolver with no custom providers or ownership resolver and a system UTC
	 * clock and empty environment.
	 * @param registry attribute registry
	 */
	public DefaultAbacAttributeResolver(AbacAttributeRegistry registry) {
		this(registry, List.of(), null, Clock.systemUTC(), AbacEnvironment.empty());
	}

	/**
	 * Creates a resolver.
	 * @param registry attribute registry
	 * @param providers ordered custom attribute providers
	 * @param ownershipResolver optional ownership resolver; {@code null} leaves ownership
	 * attributes unresolved
	 * @param clock clock used for time attributes
	 * @param environment trusted environment attributes
	 */
	public DefaultAbacAttributeResolver(AbacAttributeRegistry registry, Iterable<? extends AttributeProvider> providers,
			OwnershipResolver ownershipResolver, Clock clock, AbacEnvironment environment) {
		this.registry = Objects.requireNonNull(registry, "registry must not be null");
		Objects.requireNonNull(providers, "providers must not be null");
		List<AttributeProvider> providerCopy = new ArrayList<>();
		for (AttributeProvider provider : providers) {
			providerCopy.add(Objects.requireNonNull(provider, "provider must not be null"));
		}
		this.providers = List.copyOf(providerCopy);
		this.ownershipResolver = ownershipResolver;
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
		this.environment = Objects.requireNonNull(environment, "environment must not be null");
	}

	@Override
	public AbacResolvedAttributes resolve(AuthorizationRequest request) {
		Objects.requireNonNull(request, "request must not be null");
		try {
			AbacAttributeSnapshot snapshot = this.registry.snapshot();
			boolean requiresCustom = snapshot.definitions()
				.values()
				.stream()
				.anyMatch(definition -> definition.category() == AbacAttributeCategory.CUSTOM);
			Map<String, Object> provided = requiresCustom ? resolveProviders(request) : Map.of();
			boolean requiresOwnership = snapshot.definitions()
				.values()
				.stream()
				.anyMatch(definition -> definition.category() == AbacAttributeCategory.OWNERSHIP);
			Boolean owned = requiresOwnership ? resolveOwnership(request) : Boolean.FALSE;
			Instant now = this.clock.instant();
			Map<String, Object> resolved = new LinkedHashMap<>();
			for (AbacAttributeDefinition definition : snapshot.definitions().values()) {
				Object raw = resolveRaw(definition, request, provided, owned, now);
				if (raw == null) {
					continue;
				}
				Object normalized;
				try {
					normalized = definition.valueType().normalize(definition.name(), raw);
				}
				catch (IllegalArgumentException invalid) {
					throw new AbacAttributeResolutionException(AbacReasonCodes.ATTRIBUTE_INVALID, invalid);
				}
				resolved.put(definition.name(), normalized);
			}
			return new AbacResolvedAttributes(resolved);
		}
		catch (AbacAttributeResolutionException failure) {
			throw failure;
		}
		catch (RuntimeException failure) {
			throw new AbacAttributeResolutionException(AbacReasonCodes.ATTRIBUTE_RESOLUTION_FAILED, failure);
		}
	}

	private Map<String, Object> resolveProviders(AuthorizationRequest request) {
		Map<String, Object> provided = new LinkedHashMap<>();
		for (AttributeProvider provider : this.providers) {
			Map<String, Object> values;
			try {
				values = provider.provideAttributes(request);
			}
			catch (RuntimeException failure) {
				throw new AbacAttributeResolutionException(AbacReasonCodes.PROVIDER_FAILED, failure);
			}
			if (values == null) {
				throw new AbacAttributeResolutionException(AbacReasonCodes.PROVIDER_FAILED);
			}
			for (Map.Entry<String, Object> entry : values.entrySet()) {
				if (entry.getKey() == null || entry.getKey().isBlank() || entry.getValue() == null) {
					throw new AbacAttributeResolutionException(AbacReasonCodes.PROVIDER_FAILED);
				}
				provided.putIfAbsent(entry.getKey(), entry.getValue());
			}
		}
		return provided;
	}

	private Boolean resolveOwnership(AuthorizationRequest request) {
		if (this.ownershipResolver == null) {
			return null;
		}
		try {
			return this.ownershipResolver.isOwner(request);
		}
		catch (RuntimeException failure) {
			throw new AbacAttributeResolutionException(AbacReasonCodes.OWNERSHIP_RESOLUTION_FAILED, failure);
		}
	}

	private Object resolveRaw(AbacAttributeDefinition definition, AuthorizationRequest request,
			Map<String, Object> provided, Boolean owned, Instant now) {
		String sourceKey = definition.sourceKey();
		return switch (definition.category()) {
			case USER -> resolveUser(sourceKey, request.principal());
			case DEPARTMENT, DESIGNATION, ORGANIZATION -> request.principal().attributes().get(sourceKey);
			case TENANT -> "id".equals(sourceKey) ? request.tenant().map(TenantContext::tenantId).orElse(null)
					: request.attributes().get(sourceKey);
			case GROUP ->
				"memberships".equals(sourceKey) ? request.principal().groups() : request.attributes().get(sourceKey);
			case RESOURCE -> resolveResource(sourceKey, request);
			case OWNERSHIP -> owned;
			case REQUEST -> resolveRequest(sourceKey, request);
			case ENVIRONMENT -> this.environment.find(sourceKey).orElse(null);
			case TIME -> resolveTime(sourceKey, now);
			case CUSTOM -> provided.get(sourceKey);
		};
	}

	private static Object resolveUser(String sourceKey, AuthenticationContext principal) {
		return switch (sourceKey) {
			case "subject" -> principal.subject();
			case "issuer" -> principal.issuer().orElse(null);
			case "clientId" -> principal.clientId().orElse(null);
			case "roles" -> principal.roles();
			case "groups" -> principal.groups();
			default -> principal.attributes().get(sourceKey);
		};
	}

	private static Object resolveResource(String sourceKey, AuthorizationRequest request) {
		return switch (sourceKey) {
			case "type" -> request.resource().type();
			case "id" -> request.resource().id().orElse(null);
			default -> request.attributes().get(sourceKey);
		};
	}

	private static Object resolveRequest(String sourceKey, AuthorizationRequest request) {
		return switch (sourceKey) {
			case "action" -> request.action().name();
			case "applicationId" -> request.applicationId().orElse(null);
			case "correlationId" -> request.correlationId().map(CorrelationId::value).orElse(null);
			case "resourceType" -> request.resource().type();
			case "resourceId" -> request.resource().id().orElse(null);
			case "tenantId" -> request.tenant().map(TenantContext::tenantId).orElse(null);
			default -> request.attributes().get(sourceKey);
		};
	}

	private static Object resolveTime(String sourceKey, Instant now) {
		return switch (sourceKey) {
			case "now" -> now;
			case "epochMillis" -> now.toEpochMilli();
			default -> null;
		};
	}

}
