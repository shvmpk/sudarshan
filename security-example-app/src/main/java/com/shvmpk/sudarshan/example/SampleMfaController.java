package com.shvmpk.sudarshan.example;

import java.util.Map;

import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Sample step-up MFA protected endpoint activated only under the {@code enterprise}
 * profile (where {@code MfaEnforcementFilter} and the sample {@code MfaPolicyRule} are
 * active).
 */
@RestController
@Profile("enterprise")
@RequestMapping("/api/business")
public class SampleMfaController {

	@GetMapping("/mfa-protected")
	public Map<String, Object> mfaProtected() {
		return Map.of("resource", "mfa-protected", "stepUp", "verified");
	}

}
