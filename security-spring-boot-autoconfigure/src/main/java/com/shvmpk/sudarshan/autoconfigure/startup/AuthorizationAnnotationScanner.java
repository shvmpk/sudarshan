package com.shvmpk.sudarshan.autoconfigure.startup;

import java.lang.annotation.Annotation;
import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.shvmpk.sudarshan.autoconfigure.validation.AuthorizationAnnotationRequirements;
import com.shvmpk.sudarshan.core.authorization.OwnershipResolver;

import org.springframework.beans.factory.annotation.AnnotatedBeanDefinition;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.core.ResolvableType;
import org.springframework.util.ClassUtils;

/**
 * Scans registered bean definitions for framework authorization annotations whose
 * enabling feature or backing capability is disabled.
 *
 * <p>
 * The scanner works from annotation class names and bean-definition type metadata only,
 * so it does not link optional authorization annotation classes when the
 * {@code security-authorization} module is absent. It inspects bean types, their
 * supertypes, and declared methods, reporting sanitized startup messages that name the
 * annotation, method or type, feature, and enabling property.
 * </p>
 */
public final class AuthorizationAnnotationScanner {

	private static final String REQUIRE_PERMISSION = "com.shvmpk.sudarshan.authorization.annotations.RequirePermission";

	private static final String REQUIRE_GROUP = "com.shvmpk.sudarshan.authorization.annotations.RequireGroup";

	private static final String REQUIRE_ANY_ROLE = "com.shvmpk.sudarshan.authorization.annotations.RequireAnyRole";

	private static final String REQUIRE_OWNERSHIP = "com.shvmpk.sudarshan.authorization.annotations.RequireOwnership";

	private static final String PERMISSIONS_PROPERTY = "enterprise.security.authorization.permissions.enabled";

	private static final String GROUPS_PROPERTY = "enterprise.security.authorization.groups.enabled";

	private static final String RBAC_PROPERTY = "enterprise.security.authorization.rbac.enabled";

	private static final String ABAC_PROPERTY = "enterprise.security.authorization.abac.enabled";

	/**
	 * Scans registered bean definitions for misconfigured framework authorization
	 * annotations.
	 * @param beanFactory current bean factory with application bean definitions
	 * @param configuration bound Sudarshan configuration
	 * @return sanitized startup errors; empty when annotations are safe
	 */
	public List<String> scan(ConfigurableListableBeanFactory beanFactory, BoundSudarshanConfiguration configuration) {
		Objects.requireNonNull(beanFactory, "beanFactory must not be null");
		Objects.requireNonNull(configuration, "configuration must not be null");
		ScanContext context = new ScanContext(configuration, hasOwnershipResolver(beanFactory));
		Set<Class<?>> inspectedTypes = new HashSet<>();
		ClassLoader classLoader = beanFactory.getBeanClassLoader();
		for (String beanName : beanFactory.getBeanDefinitionNames()) {
			BeanDefinition definition;
			try {
				definition = beanFactory.getBeanDefinition(beanName);
			}
			catch (RuntimeException | LinkageError failure) {
				continue;
			}
			Class<?> beanType = resolveBeanType(beanFactory, beanName, definition, classLoader);
			inspectType(beanType, context, inspectedTypes);
		}
		return List.copyOf(context.errors());
	}

	private static boolean hasOwnershipResolver(ConfigurableListableBeanFactory beanFactory) {
		try {
			return beanFactory.getBeanNamesForType(OwnershipResolver.class, true, false).length > 0;
		}
		catch (RuntimeException | LinkageError failure) {
			return false;
		}
	}

	private static Class<?> resolveBeanType(ConfigurableListableBeanFactory beanFactory, String beanName,
			BeanDefinition definition, ClassLoader classLoader) {
		try {
			ResolvableType resolvableType = definition.getResolvableType();
			if (resolvableType != null && resolvableType != ResolvableType.NONE) {
				Class<?> resolved = resolvableType.resolve();
				if (resolved != null && resolved != void.class) {
					return resolved;
				}
			}
		}
		catch (RuntimeException | LinkageError failure) {
			// Fall back to bean class names or factory-method return types.
		}
		String beanClassName = definition.getBeanClassName();
		if (beanClassName == null && definition instanceof AnnotatedBeanDefinition annotated) {
			beanClassName = annotated.getMetadata().getClassName();
		}
		if (beanClassName != null) {
			try {
				return ClassUtils.forName(beanClassName, classLoader);
			}
			catch (ClassNotFoundException | LinkageError | RuntimeException failure) {
				return null;
			}
		}
		try {
			return beanFactory.getType(beanName, false);
		}
		catch (RuntimeException | LinkageError failure) {
			return null;
		}
	}

	private void inspectType(Class<?> type, ScanContext context, Set<Class<?>> inspectedTypes) {
		if (type == null || type == Object.class || !inspectedTypes.add(type)) {
			return;
		}
		inspectAnnotations(declaredAnnotations(type), displayName(type), context);
		Method[] methods;
		try {
			methods = type.getDeclaredMethods();
		}
		catch (RuntimeException | LinkageError failure) {
			methods = new Method[0];
		}
		for (Method method : methods) {
			if (method.isSynthetic() || method.isBridge()) {
				continue;
			}
			inspectAnnotations(declaredAnnotations(method), displayName(type) + "." + method.getName(), context);
		}
		Class<?> superclass = type.getSuperclass();
		if (superclass != null) {
			inspectType(superclass, context, inspectedTypes);
		}
		for (Class<?> interfaceType : type.getInterfaces()) {
			inspectType(interfaceType, context, inspectedTypes);
		}
	}

	private void inspectAnnotations(Annotation[] annotations, String methodOrClass, ScanContext context) {
		for (Annotation annotation : annotations) {
			if (annotation == null) {
				continue;
			}
			String annotationName = annotation.annotationType().getName();
			Requirement requirement = requirement(annotationName, context);
			if (requirement == null) {
				continue;
			}
			if (!context.annotationsEnabled() || !context.authorizationEnabled() || !requirement.backingEnabled()) {
				context.errors()
					.add(AuthorizationAnnotationRequirements.requiredMessage(requirement.annotation(), methodOrClass,
							requirement.feature(), requirement.backingProperty()));
			}
		}
	}

	private static Requirement requirement(String annotationName, ScanContext context) {
		return switch (annotationName) {
			case REQUIRE_PERMISSION -> new Requirement("RequirePermission", "permissions", PERMISSIONS_PROPERTY,
					context.configuration().permissions().isEnabled());
			case REQUIRE_GROUP -> new Requirement("RequireGroup", "groups", GROUPS_PROPERTY,
					context.configuration().groups().isEnabled());
			case REQUIRE_ANY_ROLE ->
				new Requirement("RequireAnyRole", "rbac", RBAC_PROPERTY, context.configuration().rbac().isEnabled());
			case REQUIRE_OWNERSHIP -> new Requirement("RequireOwnership", "abac", ABAC_PROPERTY,
					context.configuration().abac().isEnabled() || context.ownershipResolverPresent());
			default -> null;
		};
	}

	private static Annotation[] declaredAnnotations(AnnotatedElement element) {
		try {
			return element.getDeclaredAnnotations();
		}
		catch (RuntimeException | LinkageError failure) {
			return new Annotation[0];
		}
	}

	private static String displayName(Class<?> type) {
		String simpleName = type.getSimpleName();
		return simpleName.isEmpty() ? type.getName() : simpleName;
	}

	private record Requirement(String annotation, String feature, String backingProperty, boolean backingEnabled) {
	}

	private record ScanContext(BoundSudarshanConfiguration configuration, boolean ownershipResolverPresent,
			Set<String> errors) {

		private ScanContext(BoundSudarshanConfiguration configuration, boolean ownershipResolverPresent) {
			this(configuration, ownershipResolverPresent, new LinkedHashSet<>());
		}

		boolean annotationsEnabled() {
			return this.configuration.annotations().isEnabled();
		}

		boolean authorizationEnabled() {
			return this.configuration.authorization().isEnabled();
		}
	}

}
