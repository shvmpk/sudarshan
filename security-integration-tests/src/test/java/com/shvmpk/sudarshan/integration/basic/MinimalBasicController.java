package com.shvmpk.sudarshan.integration.basic;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Small business controller in the minimal test consumer. Uses standard Spring Security
 * types only, so it proves the framework authentication integration without relying on
 * optional modules or custom security wiring.
 */
@RestController
class MinimalBasicController {

	@GetMapping("/api/private")
	String privateEndpoint(@AuthenticationPrincipal Jwt jwt, Authentication authentication) {
		return jwt.getSubject() + "|" + authentication.getClass().getSimpleName();
	}

	@GetMapping("/public/ping")
	String publicPing() {
		return "pong";
	}

}
