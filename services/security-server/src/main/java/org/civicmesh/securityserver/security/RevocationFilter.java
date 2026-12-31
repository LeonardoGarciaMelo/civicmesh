package org.civicmesh.securityserver.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.cert.CertPathValidatorException;
import java.security.cert.X509Certificate;
import org.civicmesh.problem.security.ProblemDetailsSecurityHandlers;
import org.civicmesh.securityserver.identity.AgencyTrust;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Refuses callers whose certificate was revoked, or whose status cannot be established (ADR-0007, ADR-0017).
 *
 * <p>Tomcat has already verified everything else during the TLS handshake. Revocation is checked here because Spring Boot
 * offers no way to give Tomcat a revocation checker, and because a check at every request also covers connections that
 * were open before the revocation.
 */
final class RevocationFilter extends OncePerRequestFilter {

    private static final Logger LOG = LoggerFactory.getLogger(RevocationFilter.class);

    private final AgencyTrust trust;
    private final ProblemDetailsSecurityHandlers problemHandlers;

    RevocationFilter(AgencyTrust trust, ProblemDetailsSecurityHandlers problemHandlers) {
        this.trust = trust;
        this.problemHandlers = problemHandlers;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain next)
            throws ServletException, IOException {
        var chain = (X509Certificate[]) request.getAttribute("jakarta.servlet.request.X509Certificate");
        try {
            if (chain == null || chain.length == 0) {
                throw new GeneralSecurityException("No client certificate.");
            }
            trust.verify(chain);
        } catch (GeneralSecurityException e) {
            LOG.warn(
                    "Refused {}: {}",
                    chain == null || chain.length == 0 ? "a caller" : chain[0].getSubjectX500Principal(),
                    explain(e));
            problemHandlers.commence(request, response, new BadCredentialsException("Untrusted certificate.", e));
            return;
        }
        next.doFilter(request, response);
    }

    /** The JDK's message alone does not say which certificate of the chain it is about. */
    private static String explain(GeneralSecurityException e) {
        return e instanceof CertPathValidatorException invalid
                ? "%s, certificate %d of the chain: %s"
                        .formatted(invalid.getReason(), invalid.getIndex() + 1, invalid.getMessage())
                : e.toString();
    }
}
