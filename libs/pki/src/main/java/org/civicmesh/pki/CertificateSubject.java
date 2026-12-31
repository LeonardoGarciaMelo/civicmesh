package org.civicmesh.pki;

import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

/**
 * Who a certificate says its holder is, in the form {@link DistinguishedNames} writes it. Only meaningful once the
 * certificate has been verified: the CA, not the requester, wrote it.
 *
 * @param unit the kind of holder, e.g. {@link DistinguishedNames#AGENCIES_UNIT}
 * @param name e.g. the agency code
 */
public record CertificateSubject(String unit, String name) {

    /** @return empty if the subject is not exactly {@code O=CivicMesh, OU=..., CN=...} */
    public static Optional<CertificateSubject> of(X509Certificate certificate) {
        List<Rdn> rdns;
        try {
            rdns = new LdapName(certificate.getSubjectX500Principal().getName()).getRdns();
        } catch (InvalidNameException e) {
            return Optional.empty();
        }
        Map<String, String> attributes = new HashMap<>();
        rdns.forEach(rdn -> attributes.put(rdn.getType(), String.valueOf(rdn.getValue())));
        if (rdns.size() != 3
                || !attributes.keySet().equals(Set.of("O", "OU", "CN"))
                || !DistinguishedNames.ORGANIZATION.equals(attributes.get("O"))) {
            return Optional.empty();
        }
        return Optional.of(new CertificateSubject(attributes.get("OU"), attributes.get("CN")));
    }

    /** @return the agency code, or empty if the certificate is not an agency's */
    public static Optional<String> agencyCode(X509Certificate certificate) {
        return of(certificate)
                .filter(subject -> subject.unit().equals(DistinguishedNames.AGENCIES_UNIT))
                .map(CertificateSubject::name);
    }
}
