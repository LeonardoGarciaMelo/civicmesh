package org.civicmesh.trustca.security;

import org.civicmesh.trustca.enrollment.EnrollmentService;
import org.civicmesh.trustca.est.EstClient;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

/** Authenticates the HTTP Basic credentials of an enrolling agency: its code and one-time token (ADR-0011). */
final class EnrollmentTokenAuthenticationProvider implements AuthenticationProvider {

    static final String ENROLLING = "ENROLLING";

    private final EnrollmentService enrollment;

    EnrollmentTokenAuthenticationProvider(EnrollmentService enrollment) {
        this.enrollment = enrollment;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        String agencyCode = authentication.getName();
        String token = String.valueOf(authentication.getCredentials());
        if (!enrollment.recognises(agencyCode, token)) {
            throw new BadCredentialsException("Unknown agency or invalid token.");
        }
        return UsernamePasswordAuthenticationToken.authenticated(
                new EstClient(agencyCode, token), null, AuthorityUtils.createAuthorityList("ROLE_" + ENROLLING));
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
