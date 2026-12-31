package org.civicmesh.securityserver.security;

import java.security.cert.X509Certificate;
import org.civicmesh.pki.CertificateSubject;
import org.civicmesh.problem.security.ProblemDetailsSecurityHandlers;
import org.civicmesh.securityserver.identity.AgencyTrust;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.authentication.preauth.x509.X509AuthenticationFilter;

/** Deny-by-default security baseline (rule 2, ADR-0006): everything not listed here is refused. */
@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {

    private static final String AGENCY = "AGENCY";

    /** The management port, without TLS: health probes only. */
    @Bean
    @Order(0)
    SecurityFilterChain managementSecurityFilterChain(HttpSecurity http, ProblemDetailsSecurityHandlers problemHandlers)
            throws Exception {
        http.securityMatcher(request -> !request.isSecure())
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(
                                HttpMethod.GET,
                                "/actuator/health",
                                "/actuator/health/liveness",
                                "/actuator/health/readiness")
                        .permitAll()
                        .anyRequest()
                        .denyAll())
                .exceptionHandling(exceptions ->
                        exceptions.authenticationEntryPoint(problemHandlers).accessDeniedHandler(problemHandlers))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    /** The port other agencies use. TLS has already refused whoever has no valid CivicMesh certificate. */
    @Bean
    @Order(1)
    SecurityFilterChain exchangeSecurityFilterChain(
            HttpSecurity http, AgencyTrust trust, ProblemDetailsSecurityHandlers problemHandlers) throws Exception {
        http.addFilterBefore(new RevocationFilter(trust, problemHandlers), X509AuthenticationFilter.class)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, "/v1/identity")
                        .hasRole(AGENCY)
                        .anyRequest()
                        .denyAll())
                .x509(x509 -> x509.authenticationUserDetailsService(SecurityConfiguration::agencyNamedIn))
                .exceptionHandling(exceptions ->
                        exceptions.authenticationEntryPoint(problemHandlers).accessDeniedHandler(problemHandlers))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    /** Operators and platform services have CivicMesh certificates too, but only agencies exchange data. */
    private static UserDetails agencyNamedIn(PreAuthenticatedAuthenticationToken token) {
        String code = CertificateSubject.agencyCode((X509Certificate) token.getCredentials())
                .orElseThrow(() -> new UsernameNotFoundException("Certificate is not an agency's."));
        return User.withUsername(code).password("").roles(AGENCY).build();
    }
}
