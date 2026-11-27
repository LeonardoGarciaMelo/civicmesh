package org.civicmesh.problem.autoconfigure;

import static org.assertj.core.api.Assertions.assertThat;

import org.civicmesh.problem.security.ProblemDetailsSecurityHandlers;
import org.civicmesh.problem.security.SecurityProblemHandler;
import org.civicmesh.problem.web.CivicMeshProblemHandler;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

class ProblemDetailsAutoConfigurationTest {

    private final WebApplicationContextRunner webContext = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ProblemDetailsAutoConfiguration.class))
            .withBean("handlerExceptionResolver", HandlerExceptionResolver.class, () -> (req, res, h, ex) -> null);

    @Test
    void registersAllHandlersInAServletApplicationWithSpringSecurity() {
        webContext.run(context -> assertThat(context)
                .hasSingleBean(CivicMeshProblemHandler.class)
                .hasSingleBean(SecurityProblemHandler.class)
                .hasSingleBean(ProblemDetailsSecurityHandlers.class));
    }

    @Test
    void backsOffWhenTheServiceDefinesItsOwnExceptionHandler() {
        webContext
                .withBean(
                        "customHandler",
                        ResponseEntityExceptionHandler.class,
                        () -> new ResponseEntityExceptionHandler() {})
                .run(context -> assertThat(context)
                        .doesNotHaveBean(CivicMeshProblemHandler.class)
                        .hasSingleBean(ResponseEntityExceptionHandler.class));
    }

    @Test
    void skipsTheSecurityIntegrationWhenSpringSecurityIsAbsent() {
        webContext
                .withClassLoader(new FilteredClassLoader(AuthenticationEntryPoint.class))
                .run(context -> assertThat(context)
                        .hasSingleBean(CivicMeshProblemHandler.class)
                        .doesNotHaveBean(SecurityProblemHandler.class)
                        .doesNotHaveBean(ProblemDetailsSecurityHandlers.class));
    }

    @Test
    void doesNothingOutsideAServletWebApplication() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(ProblemDetailsAutoConfiguration.class))
                .run(context -> assertThat(context).doesNotHaveBean(CivicMeshProblemHandler.class));
    }
}
