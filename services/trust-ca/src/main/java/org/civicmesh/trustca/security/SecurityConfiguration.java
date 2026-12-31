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
import org.springframework.security.web.firewall.FirewalledRequest;
import org.springframework.security.web.firewall.HttpFirewall;
import org.springframework.security.web.firewall.StrictHttpFirewall;

/**
 * Deny-by-default security baseline (rule 2, ADR-0006).
 *
 * <p>Only the health probes, EST's public information and, over plain HTTP, the CRLs, OCSP and CA certificate are open to anyone. The management API ({@code /v1}) is for operators,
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

    /** The addresses written into every certificate for whoever checks it. */
    private static final String[] PKI_PUBLICATION = {"/crl/issuing-ca.crl", "/crl/root-ca.crl", "/ca/issuing-ca.crt"};

    /**
     * Spring Security's strict firewall rejects addresses with an encoded slash, a trick used to get around path rules.
     * OCSP needs them (RFC 6960 appendix A.1), so they are let through for that one path of the plain HTTP port.
     */
    @Bean
    HttpFirewall httpFirewall() {
        StrictHttpFirewall strict = new StrictHttpFirewall();
        StrictHttpFirewall ocsp = new StrictHttpFirewall();
        ocsp.setAllowUrlEncodedSlash(true);
        ocsp.setAllowUrlEncodedDoubleSlash(true);
        ocsp.setAllowUrlEncodedPercent(true); // Tomcat leaves %2F as it is, so the decoded path has a percent sign
        return new HttpFirewall() {
            @Override
            public FirewalledRequest getFirewalledRequest(HttpServletRequest request) {
                boolean isOcsp = !request.isSecure() && request.getRequestURI().startsWith("/ocsp/");
                return (isOcsp ? ocsp : strict).getFirewalledRequest(request);
            }

            @Override
            public HttpServletResponse getFirewalledResponse(HttpServletResponse response) {
                return strict.getFirewalledResponse(response);
            }
        };
    }

    /**
     * The port without TLS (ADR-0016): signed, public information and nothing else, whatever the caller presents. Comes
     * first, so that no other rule can ever apply to an unencrypted request.
     */
    @Bean
    @Order(0)
    SecurityFilterChain plainHttpSecurityFilterChain(HttpSecurity http, ProblemDetailsSecurityHandlers problemHandlers)
            throws Exception {
        http.securityMatcher(request -> !request.isSecure())
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, PKI_PUBLICATION)
                        .permitAll()
                        .requestMatchers(HttpMethod.GET, "/ocsp/**")
                        .permitAll()
                        .requestMatchers(HttpMethod.POST, "/ocsp")
                        .permitAll()
                        .anyRequest()
                        .denyAll())
                .csrf(csrf -> csrf.requireCsrfProtectionMatcher(SecurityConfiguration::isCrossSiteWrite))
                .exceptionHandling(exceptions ->
                        exceptions.authenticationEntryPoint(problemHandlers).accessDeniedHandler(problemHandlers))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    private static final String EST_RENEWAL = "/.well-known/est/simplereenroll";

    /**
     * EST renewal (ADR-0011): only the agency's current certificate counts. Kept apart from first enrollment, where only
     * the token counts, so that a caller presenting both is never identified by the wrong one.
     */
    @Bean
    @Order(1)
    SecurityFilterChain estRenewalSecurityFilterChain(
            HttpSecurity http, ClientCertificateAuthentication clientCertificates) throws Exception {
        String explanation = "Renewal requires a TLS connection with the agency's current certificate.";
        http.securityMatcher(EST_RENEWAL)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.POST, EST_RENEWAL)
                        .hasRole(ClientCertificateAuthentication.AGENCY)
                        .anyRequest()
                        .denyAll())
                .x509(x509 -> x509.authenticationUserDetailsService(clientCertificates))
                // 403 even without a certificate: 401 would have to name an HTTP authentication scheme, and none works.
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint((request, response, exception) ->
                                refuseEst(response, HttpStatus.FORBIDDEN, explanation))
                        .accessDeniedHandler((request, response, exception) ->
                                refuseEst(response, HttpStatus.FORBIDDEN, explanation)))
                .csrf(csrf -> csrf.requireCsrfProtectionMatcher(SecurityConfiguration::isCrossSiteWrite))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    /**
     * EST (ADR-0011): enrolling agencies authenticate with HTTP Basic, and errors are plain text, as RFC 7030 specifies.
     * The CA certificates and the request requirements are public. Everything else under the path is refused.
     */
    @Bean
    @Order(2)
    SecurityFilterChain estSecurityFilterChain(HttpSecurity http, EnrollmentService enrollment) throws Exception {
        String explanation = "Authentication with a valid agency code and enrollment token is required.";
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
                        (request, response, exception) -> refuseEst(response, HttpStatus.UNAUTHORIZED, explanation)))
                .exceptionHandling(exceptions -> exceptions.accessDeniedHandler(
                        (request, response, exception) -> refuseEst(response, HttpStatus.FORBIDDEN, explanation)))
                .csrf(csrf -> csrf.requireCsrfProtectionMatcher(SecurityConfiguration::isCrossSiteWrite))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    private static void refuseEst(HttpServletResponse response, HttpStatus status, String explanation)
            throws IOException {
        response.setStatus(status.value());
        if (status == HttpStatus.UNAUTHORIZED) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"CivicMesh EST\", charset=\"UTF-8\"");
        }
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().println(explanation);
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
    @Order(3)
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
