package com.shvmpk.sudarshan.integration.basic;

import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Import;

/**
 * Minimal consuming application using only the Sudarshan starter's default
 * Basic auto-configuration. It declares no manual security configuration and
 * no optional-module configuration.
 */
@SpringBootConfiguration
@EnableAutoConfiguration
@Import(MinimalBasicController.class)
public class MinimalBasicConsumer {

}
