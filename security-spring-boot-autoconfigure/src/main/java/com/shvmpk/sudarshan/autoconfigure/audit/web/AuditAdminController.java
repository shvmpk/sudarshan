package com.shvmpk.sudarshan.autoconfigure.audit.web;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.audit.AuditStore.AuditQuery;
import com.shvmpk.sudarshan.audit.AuditStore.AuditVerificationResult;
import com.shvmpk.sudarshan.autoconfigure.audit.AuditAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.audit.AuditAdministrationExecutor.AuditEventResponse;
import com.shvmpk.sudarshan.autoconfigure.audit.AuditAdministrationExecutor.AuditPurgeResponse;
import com.shvmpk.sudarshan.core.audit.AuditAdministrationOperation;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Secured administrative REST API for querying, exporting, verifying tamper evidence, and
 * triggering retention cleanup on audit records. Absent when auditing is disabled.
 */
@RestController
@Validated
@ConditionalOnProperty(prefix = "enterprise.security.audit", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = "com.shvmpk.sudarshan.audit.AuditModule")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@RequestMapping("/api/admin/audit")
public class AuditAdminController {

	private final AuditAdministrationExecutor executor;

	public AuditAdminController(AuditAdministrationExecutor executor) {
		this.executor = Objects.requireNonNull(executor, "executor must not be null");
	}

	@GetMapping("/events")
	public ResponseEntity<List<AuditEventResponse>> search(@RequestParam(required = false) String tenantId,
			@RequestParam(required = false) AuditCategory category,
			@RequestParam(required = false) AuditOutcome outcome, @RequestParam(required = false) String actorId,
			@RequestParam(required = false) String correlationId, @RequestParam(required = false) Instant from,
			@RequestParam(required = false) Instant to, @RequestParam(defaultValue = "0") @Min(0) int offset,
			@RequestParam(defaultValue = "100") @Min(1) @Max(1000) int limit, Authentication authentication,
			HttpServletRequest request) {
		Optional<String> requestedTenant = optional(tenantId);
		AuditQuery query = this.executor.effectiveQuery(requestedTenant, Optional.ofNullable(category),
				Optional.ofNullable(outcome), optional(actorId), optional(correlationId), Optional.ofNullable(from),
				Optional.ofNullable(to), offset, limit);
		List<AuditEventResponse> events = this.executor.execute(AuditAdministrationOperation.AUDIT_READ, authentication,
				request, requestedTenant, false, () -> this.executor.queryEvents(query));
		return ResponseEntity.ok(events);
	}

	@GetMapping("/verify")
	public ResponseEntity<AuditVerificationResult> verify(Authentication authentication, HttpServletRequest request) {
		AuditVerificationResult result = this.executor.execute(AuditAdministrationOperation.AUDIT_VERIFY,
				authentication, request, Optional.empty(), true, this.executor::verifyChain);
		return ResponseEntity.ok(result);
	}

	@GetMapping("/export")
	public ResponseEntity<String> export(@RequestParam(defaultValue = "jsonl") String format,
			@RequestParam(required = false) String tenantId, @RequestParam(required = false) AuditCategory category,
			@RequestParam(required = false) AuditOutcome outcome, @RequestParam(required = false) Instant from,
			@RequestParam(required = false) Instant to,
			@RequestParam(defaultValue = "500") @Min(1) @Max(1000) int limit, Authentication authentication,
			HttpServletRequest request) {
		Optional<String> requestedTenant = optional(tenantId);
		AuditQuery query = this.executor.effectiveQuery(requestedTenant, Optional.ofNullable(category),
				Optional.ofNullable(outcome), Optional.empty(), Optional.empty(), Optional.ofNullable(from),
				Optional.ofNullable(to), 0, limit);
		String normalizedFormat = format.trim().toLowerCase(java.util.Locale.ROOT);
		String payload = this.executor.execute(AuditAdministrationOperation.AUDIT_EXPORT, authentication, request,
				requestedTenant, false, () -> switch (normalizedFormat) {
					case "jsonl" -> this.executor.exportService().exportJsonLines(query);
					case "csv" -> this.executor.exportService().exportCsv(query);
					default -> throw new SudarshanException(SecurityErrorCode.VALIDATION_FAILED);
				});
		MediaType mediaType = "csv".equals(normalizedFormat) ? MediaType.valueOf("text/csv;charset=UTF-8")
				: MediaType.valueOf("application/x-ndjson;charset=UTF-8");
		String filename = "csv".equals(normalizedFormat) ? "audit-export.csv" : "audit-export.jsonl";
		return ResponseEntity.ok()
			.contentType(mediaType)
			.header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
			.body(payload);
	}

	@PostMapping("/retention/purge")
	public ResponseEntity<AuditPurgeResponse> purge(Authentication authentication, HttpServletRequest request) {
		if (this.executor.retentionService() == null) {
			throw new SudarshanException(SecurityErrorCode.NOT_FOUND);
		}
		long purged = this.executor.execute(AuditAdministrationOperation.AUDIT_RETENTION_PURGE, authentication, request,
				Optional.empty(), true, this.executor.retentionService()::purgeExpired);
		return ResponseEntity.ok(new AuditPurgeResponse(purged));
	}

	private static Optional<String> optional(String value) {
		return Optional.ofNullable(value).filter(s -> !s.isBlank());
	}

}
