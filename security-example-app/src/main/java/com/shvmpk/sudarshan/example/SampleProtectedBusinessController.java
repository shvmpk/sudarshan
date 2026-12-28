package com.shvmpk.sudarshan.example;

import java.util.Map;

import com.shvmpk.sudarshan.authorization.annotations.RequireAnyRole;
import com.shvmpk.sudarshan.authorization.annotations.RequireGroup;
import com.shvmpk.sudarshan.authorization.annotations.RequireOwnership;
import com.shvmpk.sudarshan.authorization.annotations.RequirePermission;
import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Sample business endpoints demonstrating declarative role, group, permission, ownership,
 * and tenant-scoped access control through starter annotations. Activated under
 * {@code advanced} and {@code enterprise} profiles so the {@code basic} profile stays
 * completely free of optional authorization annotations.
 */
@RestController
@Profile({ "advanced", "enterprise" })
@RequestMapping("/api/business")
public class SampleProtectedBusinessController {

	private final ObjectProvider<TenantContextAccessor> tenantContextAccessor;

	public SampleProtectedBusinessController(ObjectProvider<TenantContextAccessor> tenantContextAccessor) {
		this.tenantContextAccessor = tenantContextAccessor;
	}

	@GetMapping("/reports")
	@RequireAnyRole({ "ADMIN", "MANAGER" })
	public Map<String, Object> reports() {
		return Map.of("resource", "reports", "access", "granted");
	}

	@GetMapping("/finance/summary")
	@RequireGroup("FINANCE")
	public Map<String, Object> financeSummary() {
		return Map.of("resource", "finance-summary", "access", "granted");
	}

	@PostMapping("/reports/export")
	@RequirePermission("REPORT_EXPORT")
	public Map<String, Object> exportReports() {
		return Map.of("resource", "reports", "action", "export", "status", "queued");
	}

	@GetMapping("/documents/{ownerId}")
	@RequireOwnership(resource = "document")
	public Map<String, Object> readOwnedDocument(@PathVariable String ownerId) {
		return Map.of("resource", "document", "ownerId", ownerId);
	}

	@GetMapping("/tenant-records")
	public Map<String, Object> tenantRecords() {
		TenantContextAccessor accessor = this.tenantContextAccessor.getIfAvailable();
		String tenant = (accessor != null) ? accessor.current().map(TenantContext::tenantId).orElse("none") : "none";
		return Map.of("tenantId", tenant, "isolation", "enforced");
	}

}
