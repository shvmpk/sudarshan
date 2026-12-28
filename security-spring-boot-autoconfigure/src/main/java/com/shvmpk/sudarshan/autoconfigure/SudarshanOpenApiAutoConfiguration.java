package com.shvmpk.sudarshan.autoconfigure;

import org.springdoc.core.customizers.OpenApiCustomizer;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Optional OpenAPI schema sanitizer activated only when
 * {@code enterprise.security.openapi.enabled=true} and SpringDoc is present.
 *
 * <p>
 * Strips internal-only paths and sensitive credential/token schema properties so
 * published documentation never leaks secrets or internal contracts.
 * </p>
 */
@AutoConfiguration(after = SudarshanAutoConfiguration.class)
@ConditionalOnProperty(prefix = "enterprise.security.openapi", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = "org.springdoc.core.customizers.OpenApiCustomizer")
public class SudarshanOpenApiAutoConfiguration {

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnProperty(prefix = "enterprise.security.openapi", name = "enabled", havingValue = "true")
	@ConditionalOnClass(name = "org.springdoc.core.customizers.OpenApiCustomizer")
	static class SpringDocSanitizerConfiguration {

		@Bean
		@ConditionalOnMissingBean(name = "sudarshanOpenApiSanitizer")
		OpenApiCustomizer sudarshanOpenApiSanitizer() {
			return new SudarshanOpenApiSanitizer();
		}

	}

}
