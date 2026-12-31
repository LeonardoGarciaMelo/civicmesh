package org.civicmesh.trustca.security;

import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import org.civicmesh.pki.DistinguishedNames;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.revocation.RevocationService;
import org.springframework.security.core.userdetails.AuthenticationUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.stereotype.Component;

/**
 * Turns the client certificate of a TLS connection into a user with a role (ADR-0014).
 *
 * <p>By the time this runs, the TLS layer has verified that the certificate chains to the CivicMesh root, is within its
 * dates, and that the client holds its key. What is left is whether it was
 * revoked (ADR-0016), checked at every request, and what it says: this service's own issuing CA
 * writes the organizational unit, so it can be trusted to tell operators from agencies.
 */
@Component
class ClientCertificateAuthentication implements AuthenticationUserDetailsService<PreAuthenticatedAuthenticationToken> {

    static final String OPERATOR = "OPERATOR";
    static final String AGENCY = "AGENCY";

    private static final Map<String, String> ROLE_BY_UNIT =
            Map.of(DistinguishedNames.OPERATORS_UNIT, OPERATOR, DistinguishedNames.AGENCIES_UNIT, AGENCY);

    private final IssuingCa issuingCa;
    private final RevocationService revocation;

    ClientCertificateAuthentication(IssuingCa issuingCa, RevocationService revocation) {
        this.revocation = revocation;
        this.issuingCa = issuingCa;
    }

    @Override
    public UserDetails loadUserDetails(PreAuthenticatedAuthenticationToken token) {
        X509Certificate certificate = (X509Certificate) token.getCredentials();
        if (!certificate.getIssuerX500Principal().equals(issuingCa.certificate().getSubjectX500Principal())) {
            throw new UsernameNotFoundException("Certificate was not issued by this CA.");
        }
        if (revocation.isRevoked(certificate.getSerialNumber())) {
            throw new UsernameNotFoundException("Certificate was revoked.");
        }
        Map<String, String> subject = attributes(certificate);
        String role = ROLE_BY_UNIT.get(subject.get("OU"));
        if (role == null || !subject.keySet().equals(Set.of("CN", "OU", "O"))) {
            throw new UsernameNotFoundException("Certificate does not identify an operator or an agency.");
        }
        return User.withUsername(subject.get("CN")).password("").roles(role).build();
    }

    private static Map<String, String> attributes(X509Certificate certificate) {
        try {
            Map<String, String> attributes = new HashMap<>();
            for (var rdn : new LdapName(certificate.getSubjectX500Principal().getName()).getRdns()) {
                attributes.put(rdn.getType(), String.valueOf(rdn.getValue()));
            }
            return attributes;
        } catch (InvalidNameException e) {
            throw new UsernameNotFoundException("Certificate has an unreadable subject.", e);
        }
    }
}
