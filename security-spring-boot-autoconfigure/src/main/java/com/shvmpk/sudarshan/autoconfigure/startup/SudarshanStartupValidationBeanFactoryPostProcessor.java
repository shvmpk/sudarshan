package com.shvmpk.sudarshan.autoconfigure.startup;

import java.util.ArrayList;
import java.util.List;

import com.shvmpk.sudarshan.autoconfigure.SudarshanConfigurationException;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.util.ClassUtils;

/**
 * Binds and validates Sudarshan configuration before any feature bean is
 * instantiated.
 *
 * <p>Runs after bean definitions have been registered (so application beans
 * can satisfy custom resolver/engine/storage checks) but before singleton
 * instantiation, ensuring locked Basic flags, cross-property rules, and
 * missing-module checks fail startup before feature beans, filters,
 * repositories, or external clients are created.</p>
 */
public class SudarshanStartupValidationBeanFactoryPostProcessor
		implements BeanFactoryPostProcessor, Ordered {

	private static final Log logger = LogFactory.getLog(SudarshanStartupValidationBeanFactoryPostProcessor.class);

	private final Environment environment;

	private final SudarshanConfigurationValidator validator;

	/**
	 * Creates the post-processor using the environment's class loader for
	 * class-presence checks.
	 * @param environment current environment
	 */
	public SudarshanStartupValidationBeanFactoryPostProcessor(Environment environment) {
		this(environment, null);
	}

	/**
	 * Creates the post-processor with an explicit validator.
	 * @param environment current environment
	 * @param validator validator to use, or {@code null} to create a
	 * class-loader-aware validator
	 */
	public SudarshanStartupValidationBeanFactoryPostProcessor(Environment environment,
			SudarshanConfigurationValidator validator) {
		this.environment = environment;
		this.validator = validator;
	}

	@Override
	public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
		BoundSudarshanConfiguration configuration = SudarshanConfigurationBinder.bind(this.environment);
		SudarshanConfigurationValidator activeValidator = (this.validator != null) ? this.validator
				: new SudarshanConfigurationValidator(
						name -> ClassUtils.isPresent(name, beanFactory.getBeanClassLoader()));
		List<String> errors = new ArrayList<>(activeValidator.validate(configuration, this.environment,
				type -> beanFactory.getBeanNamesForType(type, true, false).length > 0));
		errors.addAll(new AuthorizationAnnotationScanner().scan(beanFactory, configuration));
		if (!errors.isEmpty()) {
			throw new SudarshanConfigurationException(errors);
		}
		if (logger.isInfoEnabled()) {
			logger.info("Sudarshan effective feature map: " + EffectiveFeatureMap.describe(configuration));
		}
	}

	@Override
	public int getOrder() {
		return Ordered.LOWEST_PRECEDENCE;
	}

}
