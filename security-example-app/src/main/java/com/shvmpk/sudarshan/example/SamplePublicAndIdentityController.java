package com.shvmpk.sudarshan.example;

import java.util.LinkedHashMap;
import java.util.Map;

import com.shvmpk.sudarshan.authentication.web.SudarshanJwtAuthenticationToken;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Sample application endpoints exercising Basic starter integration without duplicating
 * any framework security configuration.
 */
@RestController
@RequestMapping("/api")
public class SamplePublicAndIdentityController {

	@GetMapping("/public/info")
	public Map<String, Object> publicInfo() {
		return Map.of("service", "sudarshan-example-app", "status", "ok");
	}

	@GetMapping("/me")
	public Map<String, Object> currentUser(Authentication authentication) {
		Map<String, Object> profile = new LinkedHashMap<>();
		if (authentication instanceof SudarshanJwtAuthenticationToken token) {
			profile.put("subject", token.authenticationContext().subject());
			profile.put("roles", token.authenticationContext().roles().stream().sorted().toList());
			profile.put("groups", token.authenticationContext().groups().stream().sorted().toList());
		}
		else {
			profile.put("subject", authentication.getName());
		}
		return profile;
	}

}
