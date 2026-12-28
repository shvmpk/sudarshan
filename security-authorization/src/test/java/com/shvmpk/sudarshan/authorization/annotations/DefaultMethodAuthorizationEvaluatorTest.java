package com.shvmpk.sudarshan.authorization.annotations;

import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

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
import com.shvmpk.sudarshan.core.context.CorrelationId;
import com.shvmpk.sudarshan.core.context.TenantContext;

import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies annotation-to-request translation, method/class precedence, inherited
 * annotations, request resolver delegation, and fail-closed evaluation behavior.
 */
class DefaultMethodAuthorizationEvaluatorTest {

	private static final AuthenticationContext ALICE = AuthenticationContext.builder("alice")
		.role("ADMIN")
		.group("FINANCE")
		.build();

	private final AtomicReference<AuthorizationRequest> captured = new AtomicReference<>();

	private final CaptureCoordinator coordinator = new CaptureCoordinator(this.captured);

	private final SwitchableRequestResolver requestResolver = new SwitchableRequestResolver();

	private final DefaultMethodAuthorizationEvaluator evaluator = new DefaultMethodAuthorizationEvaluator(
			this.coordinator, this.requestResolver);

	@Test
	void translatesEachAnnotationIntoDynamicAuthorizationRequirements() throws Exception {
		Service service = new Service();

		assertTrue(this.evaluator.evaluate(ALICE, invocation("permission", service)).isAllowed());
		AuthorizationRequest permission = this.captured.get();
		assertEquals(Resource.of("document"), permission.resource());
		assertEquals(Action.of("read"), permission.action());
		assertEquals(Set.of(Permission.of("DOCUMENT_READ"), Permission.of("DOCUMENT_EXPORT")),
				permission.requiredPermissions());

		assertTrue(this.evaluator.evaluate(ALICE, invocation("group", service)).isAllowed());
		AuthorizationRequest group = this.captured.get();
		assertEquals(List.of(GroupRequirement.group("FINANCE")), GroupAuthorizationAttributes.requiredGroups(group));

		assertTrue(this.evaluator.evaluate(ALICE, invocation("anyRole", service)).isAllowed());
		AuthorizationRequest anyRole = this.captured.get();
		assertEquals(List.of(RoleRequirement.role("ADMIN"), RoleRequirement.role("MANAGER")),
				RbacAuthorizationAttributes.requiredAnyRoles(anyRole));

		assertTrue(this.evaluator.evaluate(ALICE, invocation("ownership", service)).isAllowed());
		AuthorizationRequest ownership = this.captured.get();
		assertTrue(OwnershipAuthorizationAttributes.requiresOwnership(ownership));
		assertEquals(Resource.of("document"), ownership.resource());
		assertEquals(Action.of("DELETE"), ownership.action());
	}

	@Test
	void preservesResourceIdWhenAnnotationOverridesResourceType() throws Exception {
		Service service = new Service();
		this.requestResolver.delegate = (principal, invocation) -> AuthorizationRequest
			.builder(principal, Resource.of("service-type", "owner-42"), Action.of("read"))
			.build();

		assertTrue(this.evaluator.evaluate(ALICE, invocation("ownership", service)).isAllowed());
		AuthorizationRequest ownership = this.captured.get();
		assertEquals(Resource.of("document", "owner-42"), ownership.resource());
		assertEquals(Action.of("DELETE"), ownership.action());
	}

	@Test
	void combinesDifferentAnnotationsAndMethodOverridesSameType() throws Exception {
		Service service = new Service();

		assertTrue(this.evaluator.evaluate(ALICE, invocation("combined", service)).isAllowed());
		AuthorizationRequest combined = this.captured.get();
		assertEquals(Set.of(Permission.of("COMBINED_PERMISSION")), combined.requiredPermissions());
		assertEquals(List.of(GroupRequirement.group("FINANCE")), GroupAuthorizationAttributes.requiredGroups(combined));
		assertEquals(List.of(RoleRequirement.role("ADMIN")), RbacAuthorizationAttributes.requiredAnyRoles(combined));
		assertTrue(OwnershipAuthorizationAttributes.requiresOwnership(combined));

		OverriddenService overridden = new OverriddenService();
		assertTrue(this.evaluator.evaluate(ALICE, invocation("override", overridden)).isAllowed());
		assertEquals(Set.of(Permission.of("METHOD_PERMISSION")), this.captured.get().requiredPermissions());
	}

	@Test
	void findsAnnotationsOnInterfacesSuperclassesAndUsesRequestResolverDefaults() throws Exception {
		Service service = new Service();
		ContractImplementation implementation = new ContractImplementation();

		Method interfaceMethod = Contract.class.getDeclaredMethod("contractOperation");
		assertTrue(this.evaluator.evaluate(ALICE, new TestInvocation(interfaceMethod, implementation)).isAllowed());
		AuthorizationRequest contractRequest = this.captured.get();
		assertEquals(Set.of(Permission.of("CONTRACT_READ")), contractRequest.requiredPermissions());
		assertEquals(Resource.of(ContractImplementation.class.getName()), contractRequest.resource());
		assertEquals(Action.of("contractOperation"), contractRequest.action());

		Method implementationMethod = ContractImplementation.class.getDeclaredMethod("contractOperation");
		assertTrue(
				this.evaluator.evaluate(ALICE, new TestInvocation(implementationMethod, implementation)).isAllowed());
		assertEquals(Set.of(Permission.of("CONTRACT_READ")), this.captured.get().requiredPermissions());

		ChildService child = new ChildService();
		assertTrue(this.evaluator
			.evaluate(ALICE, new TestInvocation(ParentService.class.getDeclaredMethod("inheritedMethod"), child))
			.isAllowed());
		assertEquals(List.of(GroupRequirement.group("PARENT_GROUP")),
				GroupAuthorizationAttributes.requiredGroups(this.captured.get()));

		InheritedClassAnnotatedService inheritedClass = new InheritedClassAnnotatedService();
		assertTrue(this.evaluator.evaluate(ALICE, invocation("childOnly", inheritedClass)).isAllowed());
		assertEquals(List.of(GroupRequirement.group("INHERITED_CLASS_GROUP")),
				GroupAuthorizationAttributes.requiredGroups(this.captured.get()));

		this.requestResolver.delegate = (principal, invocation) -> AuthorizationRequest
			.builder(principal, Resource.of("resolved-resource"), Action.of("RESOLVED_ACTION"))
			.tenant(TenantContext.of("tenant-a"))
			.applicationId("billing-app")
			.correlationId(new CorrelationId("corr-1"))
			.requiredPermission(Permission.of("BASE_PERMISSION"))
			.attribute("base", "value")
			.build();
		assertTrue(this.evaluator.evaluate(ALICE, invocation("permission", service)).isAllowed());
		AuthorizationRequest enriched = this.captured.get();
		assertEquals(Resource.of("document"), enriched.resource());
		assertEquals(Action.of("read"), enriched.action());
		assertEquals(TenantContext.of("tenant-a"), enriched.tenant().orElseThrow());
		assertEquals("billing-app", enriched.applicationId().orElseThrow());
		assertEquals("corr-1", enriched.correlationId().orElseThrow().value());
		assertEquals("value", enriched.attributes().get("base"));
		assertEquals(Set.of(Permission.of("BASE_PERMISSION"), Permission.of("DOCUMENT_READ"),
				Permission.of("DOCUMENT_EXPORT")), enriched.requiredPermissions());
	}

	@Test
	void deniesMissingOrInvalidAnnotationsAndFailuresClosed() throws Exception {
		Service service = new Service();

		AuthorizationDecision missing = this.evaluator.evaluate(ALICE, invocation("unannotated", service));
		assertTrue(missing.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_MISSING), missing.reasonCodes());

		AuthorizationDecision empty = this.evaluator.evaluate(ALICE, invocation("emptyPermission", service));
		assertTrue(empty.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_CONFIGURATION_INVALID), empty.reasonCodes());

		AuthorizationDecision blank = this.evaluator.evaluate(ALICE, invocation("blankGroup", service));
		assertTrue(blank.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_CONFIGURATION_INVALID), blank.reasonCodes());

		AuthorizationDecision conflicting = this.evaluator.evaluate(ALICE, invocation("conflicting", service));
		assertTrue(conflicting.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_CONFIGURATION_INVALID), conflicting.reasonCodes());

		AuthorizationDecision blankOption = this.evaluator.evaluate(ALICE, invocation("blankOption", service));
		assertTrue(blankOption.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_CONFIGURATION_INVALID), blankOption.reasonCodes());

		this.requestResolver.delegate = (principal, invocation) -> null;
		AuthorizationDecision missingRequest = this.evaluator.evaluate(ALICE, invocation("permission", service));
		assertTrue(missingRequest.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_EVALUATION_FAILED), missingRequest.reasonCodes());

		this.requestResolver.delegate = (principal, invocation) -> {
			throw new IllegalStateException("resolver-secret-detail");
		};
		AuthorizationDecision resolverFailure = this.evaluator.evaluate(ALICE, invocation("permission", service));
		assertTrue(resolverFailure.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_EVALUATION_FAILED), resolverFailure.reasonCodes());
		assertTrue(resolverFailure.reasonCodes().stream().noneMatch(reason -> reason.contains("secret")));

		this.requestResolver.delegate = null;
		this.coordinator.decision = null;
		AuthorizationDecision nullDecision = this.evaluator.evaluate(ALICE, invocation("permission", service));
		assertTrue(nullDecision.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_EVALUATION_FAILED), nullDecision.reasonCodes());

		this.coordinator.decision = AuthorizationDecision.abstain("ABSTAINED");
		AuthorizationDecision abstained = this.evaluator.evaluate(ALICE, invocation("permission", service));
		assertTrue(abstained.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_EVALUATION_FAILED), abstained.reasonCodes());

		this.coordinator.failure = new IllegalStateException("coordinator-secret-detail");
		AuthorizationDecision failure = this.evaluator.evaluate(ALICE, invocation("permission", service));
		assertTrue(failure.isDenied());
		assertEquals(List.of(AnnotationReasonCodes.ANNOTATION_EVALUATION_FAILED), failure.reasonCodes());
		assertTrue(failure.reasonCodes().stream().noneMatch(reason -> reason.contains("secret")));
	}

	@Test
	void preservesCoordinatorDenialAndValidatesInputs() throws Exception {
		Service service = new Service();
		this.coordinator.decision = AuthorizationDecision.deny("EXPLICIT_DENY");
		AuthorizationDecision denied = this.evaluator.evaluate(ALICE, invocation("permission", service));
		assertTrue(denied.isDenied());
		assertEquals(List.of("EXPLICIT_DENY"), denied.reasonCodes());

		assertThrows(NullPointerException.class, () -> new DefaultMethodAuthorizationEvaluator(null));
		assertThrows(NullPointerException.class, () -> new DefaultMethodAuthorizationEvaluator(this.coordinator, null));
		assertThrows(NullPointerException.class,
				() -> this.evaluator.evaluate(null, invocation("permission", service)));
		assertThrows(NullPointerException.class, () -> this.evaluator.evaluate(ALICE, null));

		DefaultMethodAuthorizationRequestResolver resolver = new DefaultMethodAuthorizationRequestResolver();
		AuthorizationRequest resolved = resolver.resolve(ALICE, invocation("unannotated", service));
		assertEquals(Resource.of(Service.class.getName()), resolved.resource());
		assertEquals(Action.of("unannotated"), resolved.action());
		assertEquals(ALICE, resolved.principal());
		assertThrows(NullPointerException.class, () -> resolver.resolve(null, invocation("unannotated", service)));
		assertThrows(NullPointerException.class, () -> resolver.resolve(ALICE, null));

		DefaultMethodAuthorizationEvaluator defaultEvaluator = new DefaultMethodAuthorizationEvaluator(
				this.coordinator);
		assertThrows(NullPointerException.class,
				() -> defaultEvaluator.evaluate(null, invocation("permission", service)));
	}

	private static MethodInvocation invocation(String methodName, Object target) throws Exception {
		Method method = target.getClass().getDeclaredMethod(methodName);
		return new TestInvocation(method, target);
	}

	private static final class CaptureCoordinator implements AuthorizationCoordinator {

		private final AtomicReference<AuthorizationRequest> captured;

		private AuthorizationDecision decision = AuthorizationDecision.allow("ALLOWED");

		private RuntimeException failure;

		private CaptureCoordinator(AtomicReference<AuthorizationRequest> captured) {
			this.captured = captured;
		}

		@Override
		public AuthorizationDecision authorize(AuthorizationRequest request) {
			this.captured.set(request);
			if (this.failure != null) {
				throw this.failure;
			}
			return this.decision;
		}

	}

	private static final class SwitchableRequestResolver implements MethodAuthorizationRequestResolver {

		private final DefaultMethodAuthorizationRequestResolver fallback = new DefaultMethodAuthorizationRequestResolver();

		private MethodAuthorizationRequestResolver delegate;

		@Override
		public AuthorizationRequest resolve(AuthenticationContext principal, MethodInvocation invocation) {
			return (this.delegate != null) ? this.delegate.resolve(principal, invocation)
					: this.fallback.resolve(principal, invocation);
		}

	}

	private static final class TestInvocation implements MethodInvocation {

		private final Method method;

		private final Object target;

		private TestInvocation(Method method, Object target) {
			this.method = method;
			this.target = target;
		}

		@Override
		public Method getMethod() {
			return this.method;
		}

		@Override
		public Object[] getArguments() {
			return new Object[0];
		}

		@Override
		public Object proceed() {
			return null;
		}

		@Override
		public Object getThis() {
			return this.target;
		}

		@Override
		public AccessibleObject getStaticPart() {
			return this.method;
		}

	}

	static class ParentService {

		@RequireGroup("PARENT_GROUP")
		void inheritedMethod() {
		}

	}

	static class ChildService extends ParentService {

	}

	static class InheritedClassAnnotatedService extends ClassGroupParent {

		void childOnly() {
		}

	}

	@RequireGroup("INHERITED_CLASS_GROUP")
	static class ClassGroupParent {

	}

	static class Service {

		@RequirePermission(value = { "DOCUMENT_READ", "DOCUMENT_EXPORT" }, resource = "document", action = "read")
		void permission() {
		}

		@RequireGroup("FINANCE")
		void group() {
		}

		@RequireAnyRole({ "ADMIN", "MANAGER" })
		void anyRole() {
		}

		@RequireOwnership(resource = "document", action = "DELETE")
		void ownership() {
		}

		@RequirePermission("COMBINED_PERMISSION")
		@RequireGroup("FINANCE")
		@RequireAnyRole("ADMIN")
		@RequireOwnership
		void combined() {
		}

		void unannotated() {
		}

		@RequirePermission({})
		void emptyPermission() {
		}

		@RequireGroup(" ")
		void blankGroup() {
		}

		@RequirePermission(value = "CONFLICT_PERMISSION", resource = "document")
		@RequireGroup(value = "FINANCE", resource = "report")
		void conflicting() {
		}

		@RequirePermission(value = "BLANK_OPTION", resource = " ")
		void blankOption() {
		}

	}

	@RequirePermission("CLASS_PERMISSION")
	static class OverriddenService {

		@RequirePermission("METHOD_PERMISSION")
		void override() {
		}

	}

	interface Contract {

		@RequirePermission("CONTRACT_READ")
		void contractOperation();

	}

	static class ContractImplementation implements Contract {

		@Override
		public void contractOperation() {
		}

	}

}
