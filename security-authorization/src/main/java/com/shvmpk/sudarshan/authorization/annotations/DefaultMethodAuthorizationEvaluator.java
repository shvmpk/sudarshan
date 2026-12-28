package com.shvmpk.sudarshan.authorization.annotations;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.authorization.groups.GroupAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.groups.GroupRequirement;
import com.shvmpk.sudarshan.authorization.ownership.OwnershipAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.RbacAuthorizationAttributes;
import com.shvmpk.sudarshan.authorization.rbac.RoleRequirement;
import com.shvmpk.sudarshan.core.authorization.Action;
import com.shvmpk.sudarshan.core.authorization.AuthorizationCoordinator;
import com.shvmpk.sudarshan.core.authorization.AuthorizationDecision;
import com.shvmpk.sudarshan.core.authorization.AuthorizationRequest;
import com.shvmpk.sudarshan.core.authorization.Permission;
import com.shvmpk.sudarshan.core.authorization.Resource;
import com.shvmpk.sudarshan.core.context.AuthenticationContext;

import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.support.AopUtils;
import org.springframework.core.annotation.AnnotatedElementUtils;

/**
 * Default annotation evaluator delegating to the central
 * {@link AuthorizationCoordinator}.
 *
 * <p>
 * Supported annotations are {@link RequirePermission}, {@link RequireGroup},
 * {@link RequireAnyRole}, and {@link RequireOwnership}. Method-level annotations override
 * type-level annotations of the same type; annotations of different types combine so
 * every stated requirement applies. Dynamic evaluation uses the configured registries,
 * grant sources, and ownership resolver through the coordinator. Missing annotations,
 * missing principals, empty or conflicting values, coordinator failures, and {@code null}
 * decisions deny.
 * </p>
 */
public final class DefaultMethodAuthorizationEvaluator implements MethodAuthorizationEvaluator {

	private final AuthorizationCoordinator coordinator;

	private final MethodAuthorizationRequestResolver requestResolver;

	/**
	 * Creates an evaluator using the default method request resolver.
	 * @param coordinator central authorization coordinator
	 */
	public DefaultMethodAuthorizationEvaluator(AuthorizationCoordinator coordinator) {
		this(coordinator, new DefaultMethodAuthorizationRequestResolver());
	}

	/**
	 * Creates an evaluator with an explicit request resolver.
	 * @param coordinator central authorization coordinator
	 * @param requestResolver method authorization request resolver
	 */
	public DefaultMethodAuthorizationEvaluator(AuthorizationCoordinator coordinator,
			MethodAuthorizationRequestResolver requestResolver) {
		this.coordinator = Objects.requireNonNull(coordinator, "coordinator must not be null");
		this.requestResolver = Objects.requireNonNull(requestResolver, "requestResolver must not be null");
	}

	@Override
	public AuthorizationDecision evaluate(AuthenticationContext principal, MethodInvocation invocation) {
		Objects.requireNonNull(principal, "principal must not be null");
		Objects.requireNonNull(invocation, "invocation must not be null");
		try {
			Class<?> targetClass = targetClass(invocation);
			Method method = AopUtils.getMostSpecificMethod(invocation.getMethod(), targetClass);
			if (method == null) {
				method = invocation.getMethod();
			}
			ResolvedAnnotations annotations = resolveAnnotations(method, targetClass);
			if (!annotations.present()) {
				return AuthorizationDecision.deny(AnnotationReasonCodes.ANNOTATION_MISSING);
			}
			if (!annotations.valid()) {
				return AuthorizationDecision.deny(AnnotationReasonCodes.ANNOTATION_CONFIGURATION_INVALID);
			}
			AuthorizationRequest base = this.requestResolver.resolve(principal, invocation);
			if (base == null) {
				return AuthorizationDecision.deny(AnnotationReasonCodes.ANNOTATION_EVALUATION_FAILED);
			}
			AuthorizationRequest request = enrich(base, annotations);
			AuthorizationDecision decision = this.coordinator.authorize(request);
			if (decision == null || decision.isAbstained()) {
				return AuthorizationDecision.deny(AnnotationReasonCodes.ANNOTATION_EVALUATION_FAILED);
			}
			return decision;
		}
		catch (RuntimeException failure) {
			return AuthorizationDecision.deny(AnnotationReasonCodes.ANNOTATION_EVALUATION_FAILED);
		}
	}

	private static AuthorizationRequest enrich(AuthorizationRequest base, ResolvedAnnotations annotations) {
		Resource resource = (annotations.resourceOverride() != null) ? base.resource()
			.id()
			.map(id -> Resource.of(annotations.resourceOverride(), id))
			.orElseGet(() -> Resource.of(annotations.resourceOverride())) : base.resource();
		Action action = (annotations.actionOverride() != null) ? Action.of(annotations.actionOverride())
				: base.action();
		AuthorizationRequest.Builder builder = AuthorizationRequest.builder(base.principal(), resource, action);
		base.tenant().ifPresent(builder::tenant);
		base.applicationId().ifPresent(builder::applicationId);
		base.correlationId().ifPresent(builder::correlationId);
		builder.requiredPermissions(base.requiredPermissions());
		builder.attributes(new LinkedHashMap<>(base.attributes()));
		if (annotations.permission() != null) {
			for (String permission : annotations.permission().value()) {
				builder.requiredPermission(Permission.of(permission));
			}
		}
		if (annotations.group() != null) {
			List<GroupRequirement> groups = new ArrayList<>(GroupAuthorizationAttributes.requiredGroups(base));
			for (String group : annotations.group().value()) {
				groups.add(GroupRequirement.group(group));
			}
			GroupAuthorizationAttributes.requiredGroups(builder, groups);
		}
		if (annotations.anyRole() != null) {
			List<RoleRequirement> roles = new ArrayList<>(RbacAuthorizationAttributes.requiredAnyRoles(base));
			for (String role : annotations.anyRole().value()) {
				roles.add(RoleRequirement.role(role));
			}
			RbacAuthorizationAttributes.requiredAnyRoles(builder, roles);
		}
		if (annotations.ownership() != null) {
			OwnershipAuthorizationAttributes.requiredOwnership(builder);
		}
		return builder.build();
	}

	private static ResolvedAnnotations resolveAnnotations(Method method, Class<?> targetClass) {
		RequirePermission permission = find(method, targetClass, RequirePermission.class);
		RequireGroup group = find(method, targetClass, RequireGroup.class);
		RequireAnyRole anyRole = find(method, targetClass, RequireAnyRole.class);
		RequireOwnership ownership = find(method, targetClass, RequireOwnership.class);

		Set<String> resourceOptions = new LinkedHashSet<>();
		Set<String> actionOptions = new LinkedHashSet<>();
		boolean invalidOption = false;
		if (permission != null) {
			invalidOption |= addOption(resourceOptions, permission.resource());
			invalidOption |= addOption(actionOptions, permission.action());
		}
		if (group != null) {
			invalidOption |= addOption(resourceOptions, group.resource());
			invalidOption |= addOption(actionOptions, group.action());
		}
		if (anyRole != null) {
			invalidOption |= addOption(resourceOptions, anyRole.resource());
			invalidOption |= addOption(actionOptions, anyRole.action());
		}
		if (ownership != null) {
			invalidOption |= addOption(resourceOptions, ownership.resource());
			invalidOption |= addOption(actionOptions, ownership.action());
		}

		boolean valuesValid = (permission == null || hasTextValues(permission.value()))
				&& (group == null || hasTextValues(group.value()))
				&& (anyRole == null || hasTextValues(anyRole.value()));
		boolean optionsValid = !invalidOption && resourceOptions.size() <= 1 && actionOptions.size() <= 1;
		String resourceOverride = resourceOptions.size() == 1 ? resourceOptions.iterator().next() : null;
		String actionOverride = actionOptions.size() == 1 ? actionOptions.iterator().next() : null;
		return new ResolvedAnnotations(permission, group, anyRole, ownership, resourceOverride, actionOverride,
				valuesValid && optionsValid);
	}

	private static <A extends Annotation> A find(Method method, Class<?> targetClass, Class<A> annotationType) {
		A annotation = AnnotatedElementUtils.findMergedAnnotation(method, annotationType);
		if (annotation != null) {
			return annotation;
		}
		return AnnotatedElementUtils.findMergedAnnotation(targetClass, annotationType);
	}

	private static boolean addOption(Set<String> options, String value) {
		if (value == null || value.isEmpty()) {
			return false;
		}
		if (value.isBlank()) {
			return true;
		}
		options.add(value);
		return false;
	}

	private static boolean hasTextValues(String[] values) {
		if (values.length == 0) {
			return false;
		}
		for (String value : values) {
			if (value == null || value.isBlank()) {
				return false;
			}
		}
		return true;
	}

	private static Class<?> targetClass(MethodInvocation invocation) {
		Object target = invocation.getThis();
		if (target != null) {
			Class<?> targetClass = AopUtils.getTargetClass(target);
			if (targetClass != null) {
				return targetClass;
			}
		}
		return invocation.getMethod().getDeclaringClass();
	}

	private record ResolvedAnnotations(RequirePermission permission, RequireGroup group, RequireAnyRole anyRole,
			RequireOwnership ownership, String resourceOverride, String actionOverride, boolean valid) {

		boolean present() {
			return this.permission != null || this.group != null || this.anyRole != null || this.ownership != null;
		}
	}

}
