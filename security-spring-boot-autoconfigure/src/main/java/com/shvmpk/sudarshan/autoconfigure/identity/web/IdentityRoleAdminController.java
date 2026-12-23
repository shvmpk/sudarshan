package com.shvmpk.sudarshan.autoconfigure.identity.web;

import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdminResponses.IdentityRoleResponse;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityAdministrationExecutor;
import com.shvmpk.sudarshan.autoconfigure.identity.IdentityPayloadMapper;
import com.shvmpk.sudarshan.autoconfigure.identity.request.RoleDefinitionPayload;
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
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * <p>Registered by conditional auto-configuration. The matching class-level
 * conditions keep component scans from creating the controller while identity
 * management is disabled or outside a servlet web application.</p>
 *
 * Secured administrative APIs for identity-provider role operations.
 */
@RestController
@Validated
@RequestMapping("/api/admin/identity/roles")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "enterprise.security.identity-management", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = "com.shvmpk.sudarshan.keycloak.KeycloakModule")
public class IdentityRoleAdminController {

	private final IdentityAdministrationExecutor executor;

	public IdentityRoleAdminController(IdentityAdministrationExecutor executor) {
		this.executor = executor;
	}

	@PostMapping("/realm")
	@ResponseStatus(HttpStatus.CREATED)
	public IdentityRoleResponse createRealmRole(Authentication authentication, HttpServletRequest request,
			@Valid @RequestBody RoleDefinitionPayload payload) {
		return this.executor.execute(IdentityAdministrationOperation.ROLE_CREATE_REALM, authentication, request,
				null,
				() -> IdentityRoleResponse.from(this.executor.client()
					.createRealmRole(IdentityPayloadMapper.toRoleDefinition(payload))));
	}

	@DeleteMapping("/realm/{roleName}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void deleteRealmRole(@PathVariable String roleName, Authentication authentication,
			HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.ROLE_DELETE_REALM, authentication, request,
				roleName, () -> this.executor.client().deleteRealmRole(roleName));
	}

	@GetMapping("/realm/{roleName}")
	public IdentityRoleResponse findRealmRole(@PathVariable String roleName, Authentication authentication,
			HttpServletRequest request) {
		return this.executor.execute(IdentityAdministrationOperation.ROLE_FIND_REALM, authentication, request,
				roleName,
				() -> IdentityRoleResponse.from(this.executor.client()
					.findRealmRole(roleName)
					.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND))));
	}

	@PostMapping("/clients/{clientId}")
	@ResponseStatus(HttpStatus.CREATED)
	public IdentityRoleResponse createClientRole(@PathVariable String clientId, Authentication authentication,
			HttpServletRequest request, @Valid @RequestBody RoleDefinitionPayload payload) {
		return this.executor.execute(IdentityAdministrationOperation.ROLE_CREATE_CLIENT, authentication, request,
				clientId,
				() -> IdentityRoleResponse.from(this.executor.client()
					.createClientRole(clientId, IdentityPayloadMapper.toRoleDefinition(payload))));
	}

	@DeleteMapping("/clients/{clientId}/{roleName}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void deleteClientRole(@PathVariable String clientId, @PathVariable String roleName,
			Authentication authentication, HttpServletRequest request) {
		this.executor.executeVoid(IdentityAdministrationOperation.ROLE_DELETE_CLIENT, authentication, request,
				clientId, () -> this.executor.client().deleteClientRole(clientId, roleName));
	}

	@GetMapping("/clients/{clientId}/{roleName}")
	public IdentityRoleResponse findClientRole(@PathVariable String clientId, @PathVariable String roleName,
			Authentication authentication, HttpServletRequest request) {
		return this.executor.execute(IdentityAdministrationOperation.ROLE_FIND_CLIENT, authentication, request,
				clientId,
				() -> IdentityRoleResponse.from(this.executor.client()
					.findClientRole(clientId, roleName)
					.orElseThrow(() -> new SudarshanException(SecurityErrorCode.NOT_FOUND))));
	}

}
