package com.shvmpk.sudarshan.autoconfigure.multitenancy.web;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.shvmpk.sudarshan.autoconfigure.multitenancy.TenantAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.multitenancy.TenantAdministrationExecutor.TenantRegisterPayload;
import com.shvmpk.sudarshan.autoconfigure.multitenancy.TenantAdministrationExecutor.TenantResponse;
import com.shvmpk.sudarshan.autoconfigure.multitenancy.TenantAdministrationExecutor.TenantUpdatePayload;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.tenant.TenantAdministrationOperation;
import com.shvmpk.sudarshan.core.tenant.TenantRecord;
import com.shvmpk.sudarshan.core.tenant.TenantStatus;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Secured administrative REST API for tenant registration and lifecycle management.
 * Absent when multi-tenancy is disabled.
 */
@RestController
@Validated
@ConditionalOnProperty(prefix = "enterprise.security.multitenancy", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = "com.shvmpk.sudarshan.multitenancy.MultitenancyModule")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@RequestMapping("/api/admin/tenants")
public class TenantAdminController {

	private final TenantAdministrationExecutor executor;

	public TenantAdminController(TenantAdministrationExecutor executor) {
		this.executor = Objects.requireNonNull(executor, "executor must not be null");
	}

	@PostMapping
	public ResponseEntity<TenantResponse> register(@Valid @RequestBody TenantRegisterPayload payload,
			Authentication authentication, HttpServletRequest request) {
		TenantRecord created = this.executor.execute(TenantAdministrationOperation.TENANT_CREATE, authentication,
				request, payload.tenantId(), true,
				() -> this.executor.lifecycleService()
					.register(payload.tenantId(), payload.displayName(), optional(payload.realmName()),
							optional(payload.clientId()), optional(payload.idpAlias()),
							(payload.config() != null) ? payload.config() : Map.of()));
		return ResponseEntity.status(HttpStatus.CREATED).body(TenantResponse.from(created));
	}

	@GetMapping
	public ResponseEntity<List<TenantResponse>> list(Authentication authentication, HttpServletRequest request) {
		List<TenantRecord> all = this.executor.execute(TenantAdministrationOperation.TENANT_LIST, authentication,
				request, null, true, () -> this.executor.lifecycleService().listAll());
		return ResponseEntity.ok(all.stream().map(TenantResponse::from).toList());
	}

	@GetMapping("/{tenantId}")
	public ResponseEntity<TenantResponse> get(@PathVariable String tenantId, Authentication authentication,
			HttpServletRequest request) {
		TenantRecord found = this.executor.execute(TenantAdministrationOperation.TENANT_READ, authentication, request,
				tenantId, false,
				() -> this.executor.lifecycleService()
					.find(tenantId)
					.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND)));
		return ResponseEntity.ok(TenantResponse.from(found));
	}

	@PutMapping("/{tenantId}")
	public ResponseEntity<TenantResponse> update(@PathVariable String tenantId,
			@Valid @RequestBody TenantUpdatePayload payload, Authentication authentication,
			HttpServletRequest request) {
		TenantRecord updated = this.executor.execute(TenantAdministrationOperation.TENANT_UPDATE, authentication,
				request, tenantId, false,
				() -> this.executor.lifecycleService()
					.update(tenantId, payload.displayName(), optional(payload.realmName()),
							optional(payload.clientId()), optional(payload.idpAlias()),
							(payload.config() != null) ? payload.config() : Map.of()));
		return ResponseEntity.ok(TenantResponse.from(updated));
	}

	@PostMapping("/{tenantId}/activate")
	public ResponseEntity<TenantResponse> activate(@PathVariable String tenantId, Authentication authentication,
			HttpServletRequest request) {
		TenantRecord updated = this.executor.execute(TenantAdministrationOperation.TENANT_ACTIVATE, authentication,
				request, tenantId, false,
				() -> this.executor.lifecycleService().transitionStatus(tenantId, TenantStatus.ACTIVE));
		return ResponseEntity.ok(TenantResponse.from(updated));
	}

	@PostMapping("/{tenantId}/suspend")
	public ResponseEntity<TenantResponse> suspend(@PathVariable String tenantId, Authentication authentication,
			HttpServletRequest request) {
		TenantRecord updated = this.executor.execute(TenantAdministrationOperation.TENANT_SUSPEND, authentication,
				request, tenantId, false,
				() -> this.executor.lifecycleService().transitionStatus(tenantId, TenantStatus.SUSPENDED));
		return ResponseEntity.ok(TenantResponse.from(updated));
	}

	@PostMapping("/{tenantId}/deactivate")
	public ResponseEntity<TenantResponse> deactivate(@PathVariable String tenantId, Authentication authentication,
			HttpServletRequest request) {
		TenantRecord updated = this.executor.execute(TenantAdministrationOperation.TENANT_DEACTIVATE, authentication,
				request, tenantId, false,
				() -> this.executor.lifecycleService().transitionStatus(tenantId, TenantStatus.DEACTIVATED));
		return ResponseEntity.ok(TenantResponse.from(updated));
	}

	@DeleteMapping("/{tenantId}")
	public ResponseEntity<Void> delete(@PathVariable String tenantId, Authentication authentication,
			HttpServletRequest request) {
		boolean deleted = this.executor.execute(TenantAdministrationOperation.TENANT_DELETE, authentication, request,
				tenantId, true, () -> this.executor.lifecycleService().delete(tenantId));
		if (!deleted) {
			throw new SudarshanException(SecurityErrorCode.NOT_FOUND);
		}
		return ResponseEntity.noContent().build();
	}

	private static Optional<String> optional(String value) {
		return Optional.ofNullable(value).filter(s -> !s.isBlank());
	}

}
