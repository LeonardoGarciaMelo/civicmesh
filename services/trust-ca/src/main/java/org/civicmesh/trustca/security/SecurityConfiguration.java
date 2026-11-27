package org.civicmesh.trustca.security;

import org.civicmesh.problem.security.ProblemDetailsSecurityHandlers;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Deny-by-default security baseline (rule 2, ADR-0006).
 *
 * <p>Only the health probes are public. Every other request — including paths that do not exist, so that
 * an anonymous caller cannot even discover which endpoints exist — is refused. New endpoints must be opened
 * explicitly, with an authorization rule, in a later phase.
 */
@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {

    /** Kept explicit (not {@code /actuator/health/**}) so health sub-components are not public by accident. */
    static final String[] PUBLIC_HEALTH_ENDPOINTS = {
        "/actuator/health", "/actuator/health/liveness", "/actuator/health/readiness"
    };

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, ProblemDetailsSecurityHandlers problemHandlers)
            throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, PUBLIC_HEALTH_ENDPOINTS)
                        .permitAll()
                        .anyRequest()
                        .denyAll())
                .exceptionHandling(exceptions ->
                        exceptions.authenticationEntryPoint(problemHandlers).accessDeniedHandler(problemHandlers))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }
}
