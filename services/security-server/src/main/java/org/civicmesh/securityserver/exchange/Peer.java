package org.civicmesh.securityserver.exchange;

import java.net.URI;
import org.civicmesh.pki.EndEntityCertificates;

/**
 * Another agency's security server.
 *
 * @param agency the agency's code
 * @param url its address. The host name is the one in the agency's certificate, so TLS itself verifies that whoever
 *     answers is that agency and not merely some agency.
 */
public record Peer(String agency, URI url) {

    /** @throws IllegalArgumentException if this is not the address of an agency's security server */
    public static Peer at(URI url) {
        String host = url.getHost();
        boolean isAddressOnly = "https".equals(url.getScheme())
                && host != null
                && url.getRawUserInfo() == null
                && url.getRawPath().isEmpty()
                && url.getRawQuery() == null
                && url.getRawFragment() == null;
        if (!isAddressOnly || !host.endsWith(EndEntityCertificates.AGENCY_DNS_SUFFIX)) {
            throw new IllegalArgumentException("Not an address like https://AGENCY-CODE"
                    + EndEntityCertificates.AGENCY_DNS_SUFFIX + ":9443: " + url);
        }
        String code = host.substring(0, host.length() - EndEntityCertificates.AGENCY_DNS_SUFFIX.length());
        EndEntityCertificates.agencyDnsName(code); // refuses what cannot be an agency's code
        return new Peer(code, url);
    }
}
