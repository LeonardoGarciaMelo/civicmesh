package org.civicmesh.problem.autoconfigure;

import org.civicmesh.problem.security.ProblemDetailsSecurityHandlers;
import org.civicmesh.problem.security.SecurityProblemHandler;
import org.civicmesh.problem.web.CivicMeshProblemHandler;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Registers CivicMesh error handling in any servlet service that has this library on its classpath.
 *
 * <p>Runs before Spring Boot's MVC auto-configuration so that Boot's own {@code ProblemDetailsExceptionHandler}
 * (enabled by {@code spring.mvc.problemdetails.enabled}) backs off in favour of ours.
 */
@AutoConfiguration(beforeName = "org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class ProblemDetailsAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(ResponseEntityExceptionHandler.class)
    CivicMeshProblemHandler civicMeshProblemHandler() {
        return new CivicMeshProblemHandler();
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.security.web.AuthenticationEntryPoint")
    static class SecurityProblemConfiguration {

        @Bean
        SecurityProblemHandler securityProblemHandler() {
            return new SecurityProblemHandler();
        }

        /**
         * Several beans implement {@link HandlerExceptionResolver}; the one named {@code handlerExceptionResolver}
         * is the composite Spring MVC uses for requests, which includes the {@code @ExceptionHandler} support.
         */
        @Bean
        @ConditionalOnMissingBean
        ProblemDetailsSecurityHandlers problemDetailsSecurityHandlers(
                @Qualifier("handlerExceptionResolver") HandlerExceptionResolver resolver) {
            return new ProblemDetailsSecurityHandlers(resolver);
        }
    }
}
