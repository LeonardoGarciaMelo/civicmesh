package org.civicmesh.trustca.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Set;
import org.civicmesh.problem.security.ProblemDetailsSecurityHandlers;
import org.civicmesh.trustca.enrollment.EnrollmentService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CsrfFilter;

/**
 * Deny-by-default security baseline (rule 2, ADR-0006).
 *
 * <p>Only the health probes and EST's public information are open to anyone. The management API ({@code /v1}) is for operators,
 * identified by their client certificate (ADR-0014). Every other request — including paths that do not exist, so that an anonymous caller cannot
 * even discover which endpoints exist — is refused.
 */
@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {

    /** Kept explicit (not {@code /actuator/health/**}) so health sub-components are not public by accident. */
    static final String[] PUBLIC_HEALTH_ENDPOINTS = {
        "/actuator/health", "/actuator/health/liveness", "/actuator/health/readiness"
    };

    /** RFC 7030 §4.1.2 and §4.5: neither should require authentication. */
    private static final String[] PUBLIC_EST_INFORMATION = {"/.well-known/est/cacerts", "/.well-known/est/csrattrs"};

    /**
     * EST (ADR-0011): enrolling agencies authenticate with HTTP Basic, and errors are plain text, as RFC 7030 specifies.
     * The CA certificates and the request requirements are public. Everything else under the path is refused.
     */
    @Bean
    @Order(1)
    SecurityFilterChain estSecurityFilterChain(HttpSecurity http, EnrollmentService enrollment) throws Exception {
        http.securityMatcher("/.well-known/est/**")
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, PUBLIC_EST_INFORMATION)
                        .permitAll()
                        .requestMatchers(HttpMethod.POST, "/.well-known/est/simpleenroll")
                        .hasRole(EnrollmentTokenAuthenticationProvider.ENROLLING)
                        .anyRequest()
                        .denyAll())
                .authenticationProvider(new EnrollmentTokenAuthenticationProvider(enrollment))
                .httpBasic(basic -> basic.authenticationEntryPoint(
                        (request, response, exception) -> refuseEst(response, HttpStatus.UNAUTHORIZED)))
                .exceptionHandling(exceptions -> exceptions.accessDeniedHandler(
                        (request, response, exception) -> refuseEst(response, HttpStatus.FORBIDDEN)))
                .csrf(csrf -> csrf.requireCsrfProtectionMatcher(SecurityConfiguration::isCrossSiteWrite))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    private static void refuseEst(HttpServletResponse response, HttpStatus status) throws IOException {
        response.setStatus(status.value());
        if (status == HttpStatus.UNAUTHORIZED) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"CivicMesh EST\", charset=\"UTF-8\"");
        }
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().println("Authentication with a valid agency code and enrollment token is required.");
    }

    /**
     * A state-changing request that a browser says comes from another site (ADR-0015). Only these need a CSRF token,
     * which another site cannot have: they are refused. Clients that are not browsers do not send the header.
     */
    private static boolean isCrossSiteWrite(HttpServletRequest request) {
        String origin = request.getHeader("Sec-Fetch-Site");
        boolean fromAnotherSite =
                origin != null && !Set.of("same-origin", "none").contains(origin);
        return fromAnotherSite && CsrfFilter.DEFAULT_CSRF_MATCHER.matches(request);
    }

    @Bean
    @Order(2)
    SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            ProblemDetailsSecurityHandlers problemHandlers,
            ClientCertificateAuthentication clientCertificates)
            throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, PUBLIC_HEALTH_ENDPOINTS)
                        .permitAll()
                        .requestMatchers("/v1/**")
                        .hasRole(ClientCertificateAuthentication.OPERATOR)
                        .anyRequest()
                        .denyAll())
                .csrf(csrf -> csrf.requireCsrfProtectionMatcher(SecurityConfiguration::isCrossSiteWrite))
                .x509(x509 -> x509.authenticationUserDetailsService(clientCertificates))
                .exceptionHandling(exceptions ->
                        exceptions.authenticationEntryPoint(problemHandlers).accessDeniedHandler(problemHandlers))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }
}
