package com.shvmpk.sudarshan.autoconfigure.validation;

/**
 * Builds sanitized authorization-annotation requirement messages.
 *
 * <p>
 * The annotation scanner uses these messages when framework authorization annotations are
 * misconfigured. Annotation names, feature names, backing properties, and method
 * identifiers are framework/application identifiers; no user data or secrets are
 * interpolated.
 * </p>
 */
public final class AuthorizationAnnotationRequirements {

	private AuthorizationAnnotationRequirements() {
	}

	/**
	 * Builds the sanitized message for an authorization annotation used while its backing
	 * feature or the authorization subsystem is disabled.
	 * @param annotation annotation simple name, such as {@code RequirePermission}
	 * @param methodOrClass method or type identifier where the annotation was found
	 * @param feature feature label, such as {@code permissions}
	 * @param backingProperty feature enabling property, such as
	 * {@code enterprise.security.authorization.permissions.enabled}
	 * @return sanitized message
	 */
	public static String requiredMessage(String annotation, String methodOrClass, String feature,
			String backingProperty) {
		return ValidationMessages.ANNOTATION_FEATURE_REQUIRED_TEMPLATE.replace("{annotation}", annotation)
			.replace("{methodOrClass}", methodOrClass)
			.replace("{feature}", feature)
			.replace("{backingProperty}", backingProperty);
	}

}
