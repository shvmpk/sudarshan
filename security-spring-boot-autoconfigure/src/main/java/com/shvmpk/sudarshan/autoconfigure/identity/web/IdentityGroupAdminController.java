package com.shvmpk.sudarshan.autoconfigure.identity.web;

import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdminResponses.IdentityGroupResponse;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityPayloadMapper;
import com.shvmpk.sudarshan.autoconfigure.identity.request.GroupDefinitionPayload;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.IdentityAdministrationOperation;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * <p>
 * Registered by conditional auto-configuration. The matching class-level conditions keep
 * component scans from creating the controller while identity management is disabled or
 * outside a servlet web application.
 * </p>
 *
 * Secured administrative APIs for identity-provider group operations.
 */
@RestController
@Validated
@RequestMapping("/api/admin/identity/groups")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "enterprise.security.identity-management", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
public class IdentityGroupAdminController {

	private final IdentityAdministrationExecutor executor;

	public IdentityGroupAdminController(IdentityAdministrationExecutor executor) {
		this.executor = executor;
	}

	@PostMapping
	@ResponseStatus(HttpStatus.CREATED)
	public IdentityGroupResponse createGroup(Authentication authentication, HttpServletRequest request,
			@Valid @RequestBody GroupDefinitionPayload payload) {
		return this.executor.execute(IdentityAdministrationOperation.GROUP_CREATE, authentication, request, null,
				() -> IdentityGroupResponse
					.from(this.executor.client().createGroup(IdentityPayloadMapper.toGroupDefinition(payload))));
	}

	@DeleteMapping("/{groupId}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void deleteGroup(@PathVariable String groupId, Authentication authentication, HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.GROUP_DELETE, authentication, request, groupId,
				() -> this.executor.client().deleteGroup(groupId));
	}

	@GetMapping
	public IdentityGroupResponse findGroupByPath(Authentication authentication, HttpServletRequest request,
			@RequestParam("path") String path) {
		return this.executor.executeWithResultTarget(IdentityAdministrationOperation.GROUP_FIND, authentication,
				request, group -> group == null ? null : group.id(),
				() -> IdentityGroupResponse.from(this.executor.client()
					.findGroupByPath(IdentityPayloadMapper.requireGroupPath(path))
					.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND))));
	}

}
