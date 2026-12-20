package org.civicmesh.pki;

import java.net.URI;
import java.security.cert.X509Certificate;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;

/** X.509 extensions shared by several certificate profiles of ADR-0007. */
final class ProfileExtensions {

    private ProfileExtensions() {}

    /** RFC 5280 §4.2.1.1: the key identifier MUST be the issuer's subject key identifier, copied as is. */
    static AuthorityKeyIdentifier authorityKeyIdentifier(X509Certificate issuer) {
        byte[] subjectKeyIdentifier = issuer.getExtensionValue(Extension.subjectKeyIdentifier.getId());
        if (subjectKeyIdentifier == null) {
            throw new IllegalArgumentException("The issuer certificate has no subject key identifier.");
        }
        byte[] keyIdentifier = ASN1OctetString.getInstance(
                        ASN1OctetString.getInstance(subjectKeyIdentifier).getOctets())
                .getOctets();
        return new AuthorityKeyIdentifier(keyIdentifier);
    }

    /** RFC 5280 §4.2.1.13: where to download the CRL that would list this certificate if it were revoked. */
    static CRLDistPoint crlDistributionPoint(URI url) {
        GeneralName location = new GeneralName(GeneralName.uniformResourceIdentifier, url.toString());
        DistributionPoint point =
                new DistributionPoint(new DistributionPointName(new GeneralNames(location)), null, null);
        return new CRLDistPoint(new DistributionPoint[] {point});
    }

    /**
     * RFC 5280 §4.2.2.1: where to ask an OCSP responder about this certificate, and where to download the issuer's
     * certificate when a peer is missing it.
     */
    static AuthorityInformationAccess authorityInformationAccess(URI ocsp, URI caIssuers) {
        return new AuthorityInformationAccess(new AccessDescription[] {
            new AccessDescription(
                    AccessDescription.id_ad_ocsp,
                    new GeneralName(GeneralName.uniformResourceIdentifier, ocsp.toString())),
            new AccessDescription(
                    AccessDescription.id_ad_caIssuers,
                    new GeneralName(GeneralName.uniformResourceIdentifier, caIssuers.toString()))
        });
    }
}
