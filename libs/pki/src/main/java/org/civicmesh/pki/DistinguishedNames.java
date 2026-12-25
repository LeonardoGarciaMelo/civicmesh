package org.civicmesh.pki;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;

/**
 * Subject and issuer names of the CivicMesh profile (ADR-0007): {@code O=CivicMesh, OU=<role>, CN=<name>}.
 *
 * <p>There is deliberately no {@code C} (country) attribute: ISO 3166 country codes belong to real countries
 * (ADR-0004).
 */
public final class DistinguishedNames {

    public static final String ORGANIZATION = "CivicMesh";
    public static final String ROOT_CA_UNIT = "Root CA";
    public static final String ISSUING_CA_UNIT = "Issuing CA";
    public static final String AGENCIES_UNIT = "Agencies";
    public static final String OPERATORS_UNIT = "Operators";
    public static final String SERVICES_UNIT = "Services";

    private DistinguishedNames() {}

    /** @param agencyCode the registered agency code, e.g. {@code traffic-department} */
    public static X500Name agency(String agencyCode) {
        return build(AGENCIES_UNIT, agencyCode);
    }

    /** A platform service, e.g. {@code trust-ca}. */
    public static X500Name service(String serviceName) {
        return build(SERVICES_UNIT, serviceName);
    }

    public static X500Name operator(String operatorName) {
        return build(OPERATORS_UNIT, operatorName);
    }

    public static X500Name rootCa(String commonName) {
        return build(ROOT_CA_UNIT, commonName);
    }

    public static X500Name issuingCa(String commonName) {
        return build(ISSUING_CA_UNIT, commonName);
    }

    private static X500Name build(String organizationalUnit, String commonName) {
        if (commonName == null || commonName.isBlank()) {
            throw new IllegalArgumentException("Common name must not be blank");
        }
        return new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.O, ORGANIZATION)
                .addRDN(BCStyle.OU, organizationalUnit)
                .addRDN(BCStyle.CN, commonName.strip())
                .build();
    }
}
