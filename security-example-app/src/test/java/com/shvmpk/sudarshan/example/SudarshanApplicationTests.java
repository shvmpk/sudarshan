package com.shvmpk.sudarshan.example;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = { "enterprise.security.keycloak.server-url=https://keycloak.example.test",
		"enterprise.security.keycloak.realm=sudarshan-example",
		"enterprise.security.keycloak.client-id=sudarshan-example-api",
		"enterprise.security.keycloak.issuer-uri=https://keycloak.example.test/realms/sudarshan-example" })
class SudarshanApplicationTests {

	@Test
	void contextLoads() {
	}

}
