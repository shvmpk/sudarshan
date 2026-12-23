package com.shvmpk.sudarshan.autoconfigure;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import com.shvmpk.sudarshan.autoconfigure.preset.PresetDefaultsEnvironmentPostProcessor;
import com.shvmpk.sudarshan.autoconfigure.validation.ValidationMessages;
import com.shvmpk.sudarshan.core.audit.AuditCategory;
import com.shvmpk.sudarshan.core.audit.AuditEvent;
import com.shvmpk.sudarshan.core.audit.AuditOutcome;
import com.shvmpk.sudarshan.core.audit.AuditPublisher;
import com.shvmpk.sudarshan.core.audit.AuditSink;
import com.shvmpk.sudarshan.core.error.SecurityErrorCode;
import com.shvmpk.sudarshan.core.error.SudarshanException;
import com.shvmpk.sudarshan.core.identity.IdentityManagementClient;
import com.shvmpk.sudarshan.keycloak.identity.KeycloakIdentityManagementClient;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * Verifies conditional Keycloak identity-management bean registration,
 * disabled-feature absence, application overrides, and R12 admin-credential
 * validation at startup.
 */
class SudarshanIdentityManagementAutoConfigurationTest {

	private static final IdentityManagementClient CUSTOM_CLIENT = mock(IdentityManagementClient.class);

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SudarshanAutoConfiguration.class,
				SudarshanOptionalFeatureAutoConfiguration.class))
		.withInitializer(applyPresetDefaults())
		.withPropertyValues(baseKeycloakProperties());

	@Test
	void disabledIdentityManagementRegistersNoClientBeanAndRequiresNoAdminSettings() {
		this.contextRunner.withPropertyValues("enterprise.security.identity-management.enabled=false")
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertTrue(context.getBeansOfType(IdentityManagementClient.class).isEmpty());
				assertTrue(context.getBeansOfType(KeycloakIdentityManagementClient.class).isEmpty());
			});
	}

	@Test
	void enabledIdentityManagementRegistersKeycloakClientWhenAdminSettingsArePresent() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.identity-management.enabled=true",
				"enterprise.security.keycloak.admin.base-url=https://keycloak.example.test/admin",
				"enterprise.security.keycloak.admin.client-id=identity-admin",
				"enterprise.security.keycloak.admin.client-secret=test-only-admin-secret")
			.run(context -> {
				assertNull(context.getStartupFailure());
				IdentityManagementClient client = context.getBean(IdentityManagementClient.class);
				assertInstanceOf(KeycloakIdentityManagementClient.class, client);
				assertFalse(client.toString().contains("test-only-admin-secret"));
				assertFalse(client.toString().contains("https://"));
				assertEquals(1, context.getBeansOfType(IdentityManagementClient.class).size());
			});
	}

	@Test
	void applicationClientBeanReplacesKeycloakDefault() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.identity-management.enabled=true",
				"enterprise.security.keycloak.admin.base-url=https://keycloak.example.test/admin",
				"enterprise.security.keycloak.admin.client-id=identity-admin",
				"enterprise.security.keycloak.admin.client-secret=test-only-admin-secret")
			.withUserConfiguration(CustomClientConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				assertSame(CUSTOM_CLIENT, context.getBean(IdentityManagementClient.class));
				assertFalse(context.containsBean("identityManagementClient"));
				assertEquals(1, context.getBeansOfType(IdentityManagementClient.class).size());
			});
	}

	@Test
	void defaultAuditPublisherFansOutToOrderedSinksWhenIdentityManagementEnabled() {
		OrderedAuditSinkConfiguration.CALLS.clear();
		this.contextRunner.withPropertyValues(
				"enterprise.security.identity-management.enabled=true",
				"enterprise.security.keycloak.admin.base-url=https://keycloak.example.test/admin",
				"enterprise.security.keycloak.admin.client-id=identity-admin",
				"enterprise.security.keycloak.admin.client-secret=test-only-admin-secret")
			.withUserConfiguration(OrderedAuditSinkConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				context.getBean(AuditPublisher.class)
					.publish(AuditEvent.of(AuditCategory.USER, "IDENTITY_USER_REGISTER", AuditOutcome.SUCCESS));
				assertEquals(List.of("first", "second"), OrderedAuditSinkConfiguration.CALLS);
			});
	}

	@Test
	void defaultAuditPublisherPropagatesSinkFailureAsAuditFailure() {
		this.contextRunner.withPropertyValues(
				"enterprise.security.identity-management.enabled=true",
				"enterprise.security.keycloak.admin.base-url=https://keycloak.example.test/admin",
				"enterprise.security.keycloak.admin.client-id=identity-admin",
				"enterprise.security.keycloak.admin.client-secret=test-only-admin-secret")
			.withUserConfiguration(FailingAuditSinkConfiguration.class)
			.run(context -> {
				assertNull(context.getStartupFailure());
				SudarshanException failure = assertThrows(SudarshanException.class,
						() -> context.getBean(AuditPublisher.class)
							.publish(AuditEvent.of(AuditCategory.USER, "IDENTITY_USER_DELETE",
									AuditOutcome.SUCCESS)));
				assertEquals(SecurityErrorCode.AUDIT_FAILURE, failure.errorCode());
			});
	}

	@Test
	void enabledIdentityManagementWithoutAdminSettingsFailsStartupWithR12Messages() {
		this.contextRunner.withPropertyValues("enterprise.security.identity-management.enabled=true")
			.run(context -> {
				assertNotNull(context.getStartupFailure());
				SudarshanConfigurationException cause = findCause(context.getStartupFailure(),
						SudarshanConfigurationException.class);
				assertNotNull(cause);
				assertTrue(cause.getMessages().contains(ValidationMessages.KEYCLOAK_ADMIN_BASE_URL_REQUIRED),
						() -> "unexpected messages: " + cause.getMessages());
				assertTrue(cause.getMessages().contains(ValidationMessages.KEYCLOAK_ADMIN_CLIENT_ID_REQUIRED));
				assertTrue(cause.getMessages().contains(ValidationMessages.KEYCLOAK_ADMIN_CLIENT_SECRET_REQUIRED));
			});
	}

	@Test
	void enabledIdentityManagementWithoutKeycloakModuleFailsWithSanitizedModuleMessage() {
		this.contextRunner.withClassLoader(new FilteredClassLoader(
				name -> "com.shvmpk.sudarshan.keycloak.KeycloakModule".equals(name)))
			.withPropertyValues(
					"enterprise.security.identity-management.enabled=true",
					"enterprise.security.keycloak.admin.base-url=https://keycloak.example.test/admin",
					"enterprise.security.keycloak.admin.client-id=identity-admin",
					"enterprise.security.keycloak.admin.client-secret=test-only-admin-secret")
			.run(context -> {
				assertNotNull(context.getStartupFailure());
				SudarshanConfigurationException cause = findCause(context.getStartupFailure(),
						SudarshanConfigurationException.class);
				assertNotNull(cause);
				String expected = ValidationMessages.FEATURE_MODULE_CLASS_MISSING_TEMPLATE
					.replace("{feature}", "identity management")
					.replace("{property}", "enterprise.security.identity-management.enabled")
					.replace("{module}", "security-keycloak")
					.replace("{className}", "com.shvmpk.sudarshan.keycloak.KeycloakModule");
				assertTrue(cause.getMessages().contains(expected),
						() -> "unexpected messages: " + cause.getMessages());
				Set<Throwable> seen = new HashSet<>();
				for (Throwable current = context.getStartupFailure(); current != null
						&& seen.add(current); current = current.getCause()) {
					assertFalse(current instanceof NoClassDefFoundError);
				}
			});
	}

	private static String[] baseKeycloakProperties() {
		return new String[] {
				"enterprise.security.keycloak.server-url=https://keycloak.example.test",
				"enterprise.security.keycloak.realm=customer-realm",
				"enterprise.security.keycloak.client-id=customer-api",
				"enterprise.security.keycloak.issuer-uri=https://keycloak.example.test/realms/customer-realm" };
	}

	private static ApplicationContextInitializer<ConfigurableApplicationContext> applyPresetDefaults() {
		return context -> new PresetDefaultsEnvironmentPostProcessor()
			.postProcessEnvironment(context.getEnvironment(), new SpringApplication());
	}

	private static <T extends Throwable> T findCause(Throwable failure, Class<T> type) {
		Set<Throwable> seen = new HashSet<>();
		for (Throwable current = failure; current != null && seen.add(current); current = current.getCause()) {
			if (type.isInstance(current)) {
				return type.cast(current);
			}
		}
		return null;
	}

	@Configuration(proxyBeanMethods = false)
	static class OrderedAuditSinkConfiguration {

		static final List<String> CALLS = new CopyOnWriteArrayList<>();

		@Bean
		@Order(2)
		AuditSink secondAuditSink() {
			return event -> CALLS.add("second");
		}

		@Bean
		@Order(1)
		AuditSink firstAuditSink() {
			return event -> CALLS.add("first");
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class FailingAuditSinkConfiguration {

		@Bean
		AuditSink failingAuditSink() {
			return event -> {
				throw new IllegalStateException("audit-store-secret");
			};
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomClientConfiguration {

		@Bean
		IdentityManagementClient customIdentityManagementClient() {
			return CUSTOM_CLIENT;
		}

	}

}
