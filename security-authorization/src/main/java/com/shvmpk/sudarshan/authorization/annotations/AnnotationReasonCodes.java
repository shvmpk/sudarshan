package com.shvmpk.sudarshan.authorization.annotations;

/**
 * Safe, non-sensitive reason codes for authorization annotation evaluation.
 *
 * <p>
 * Annotation values, method names, and principal data are never interpolated into reason
 * codes.
 * </p>
 */
public final class AnnotationReasonCodes {

	/** The annotation requirement was evaluated by the central coordinator. */
	public static final String ANNOTATION_REQUIREMENT_NOT_APPLICABLE = "ANNOTATION_REQUIREMENT_NOT_APPLICABLE";

	/** No authorization annotation was present on the invoked method or type. */
	public static final String ANNOTATION_MISSING = "ANNOTATION_MISSING";

	/** An annotation carried empty, blank, or conflicting values. */
	public static final String ANNOTATION_CONFIGURATION_INVALID = "ANNOTATION_CONFIGURATION_INVALID";

	/** No authenticated framework principal was available for the invocation. */
	public static final String ANNOTATION_PRINCIPAL_MISSING = "ANNOTATION_PRINCIPAL_MISSING";

	/** Annotation evaluation failed closed. */
	public static final String ANNOTATION_EVALUATION_FAILED = "ANNOTATION_EVALUATION_FAILED";

	private AnnotationReasonCodes() {
	}

}
