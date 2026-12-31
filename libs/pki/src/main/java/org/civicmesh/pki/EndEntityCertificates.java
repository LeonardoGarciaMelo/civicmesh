package org.civicmesh.pki;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.regex.Pattern;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.jspecify.annotations.Nullable;

/**
 * End-entity certificates — the ones that are not CAs — issued by the issuing CA (ADR-0007).
 *
 * <ul>
 *   <li><b>Agency</b>: 24 hours, TLS server <em>and</em> client (in mTLS an agency is both), identified by the DNS
 *       name {@code <code>.agencies.civicmesh.test} in the Subject Alternative Name.
 *   <li><b>Operator</b>: 7 days (people take weekends off, ADR-0008), TLS client only, no DNS name.
 *   <li><b>Service</b>: 24 hours, TLS server only, for platform services such as trust-ca itself.
 *   <li><b>OCSP responder</b>: 24 hours, only good for signing answers about other certificates (ADR-0016).
 * </ul>
 *
 * The subject always comes from the caller (the trust-ca registry), never from a CSR.
 */
public final class EndEntityCertificates {

    public static final EcCurve KEY_CURVE = EcCurve.P256;
    public static final Duration AGENCY_LIFETIME = Duration.ofHours(24);
    public static final Duration SERVICE_LIFETIME = Duration.ofHours(24);
    public static final Duration OPERATOR_LIFETIME = Duration.ofDays(7);
    public static final String AGENCY_DNS_SUFFIX = ".agencies.civicmesh.test";

    /** One RFC 1035 DNS label; the agency registry enforces the same rule. */
    private static final Pattern DNS_LABEL = Pattern.compile("^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$");

    private EndEntityCertificates() {}

    /** The DNS name an agency is known by, e.g. {@code traffic-department.agencies.civicmesh.test}. */
    public static String agencyDnsName(String agencyCode) {
        if (agencyCode == null || !DNS_LABEL.matcher(agencyCode).matches()) {
            throw new IllegalArgumentException("Agency code is not a DNS label: '" + agencyCode + "'.");
        }
        return agencyCode + AGENCY_DNS_SUFFIX;
    }

    /**
     * @param issuer the issuing CA certificate
     * @param issuerKey the issuing CA private key; must belong to {@code issuer}
     * @param subjectKey the agency's P-256 public key, normally from a verified CSR
     * @throws IllegalArgumentException for a wrong curve, an invalid code or an issuer that is not a CA
     * @throws IllegalStateException if the issuer is not valid now or expires before the new certificate would
     */
    public static X509Certificate agency(
            X509Certificate issuer,
            PrivateKey issuerKey,
            PublicKey subjectKey,
            String agencyCode,
            PkiEndpoints endpoints,
            Instant now,
            SecureRandom random) {
        String dnsName = agencyDnsName(agencyCode);
        return issue(
                issuer,
                issuerKey,
                subjectKey,
                DistinguishedNames.agency(agencyCode),
                AGENCY_LIFETIME,
                new KeyPurposeId[] {KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth},
                List.of(dnsName),
                endpoints,
                now,
                random);
    }

    /** As {@link #agency}, for a person: client authentication only, no DNS name, 7 days. */
    public static X509Certificate operator(
            X509Certificate issuer,
            PrivateKey issuerKey,
            PublicKey subjectKey,
            String operatorName,
            PkiEndpoints endpoints,
            Instant now,
            SecureRandom random) {
        return issue(
                issuer,
                issuerKey,
                subjectKey,
                DistinguishedNames.operator(operatorName),
                OPERATOR_LIFETIME,
                new KeyPurposeId[] {KeyPurposeId.id_kp_clientAuth},
                List.of(),
                endpoints,
                now,
                random);
    }

    /** As {@link #agency}, for a platform service: server authentication only, under the given DNS names. */
    public static X509Certificate service(
            X509Certificate issuer,
            PrivateKey issuerKey,
            PublicKey subjectKey,
            String serviceName,
            List<String> dnsNames,
            PkiEndpoints endpoints,
            Instant now,
            SecureRandom random) {
        if (dnsNames.isEmpty()) {
            throw new IllegalArgumentException("A service certificate needs at least one DNS name.");
        }
        return issue(
                issuer,
                issuerKey,
                subjectKey,
                DistinguishedNames.service(serviceName),
                SERVICE_LIFETIME,
                new KeyPurposeId[] {KeyPurposeId.id_kp_serverAuth},
                dnsNames,
                endpoints,
                now,
                random);
    }

    /**
     * Lets a key answer revocation questions on behalf of the issuing CA, whose own key is then not used for every answer
     * (RFC 6960 §4.2.2.2, "delegated responder").
     *
     * <p>Marked {@code ocsp-nocheck}: relying parties do not check this certificate's own revocation, which would mean
     * asking the responder about itself. A short lifetime makes up for it.
     */
    public static X509Certificate ocspResponder(
            X509Certificate issuer, PrivateKey issuerKey, PublicKey subjectKey, Instant now, SecureRandom random) {
        return issue(
                issuer,
                issuerKey,
                subjectKey,
                DistinguishedNames.service("OCSP Responder"),
                SERVICE_LIFETIME,
                new KeyPurposeId[] {KeyPurposeId.id_kp_OCSPSigning},
                List.of(),
                null,
                now,
                random);
    }

    /** @param endpoints where to check the certificate, or null for an OCSP responder's, which is not checked */
    private static X509Certificate issue(
            X509Certificate issuer,
            PrivateKey issuerKey,
            PublicKey subjectKey,
            X500Name subject,
            Duration lifetime,
            KeyPurposeId[] purposes,
            List<String> dnsNames,
            @Nullable PkiEndpoints endpoints,
            Instant now,
            SecureRandom random) {
        if (EcCurve.of(subjectKey) != KEY_CURVE) {
            throw new IllegalArgumentException("End-entity keys must be on " + KEY_CURVE.standardName() + ".");
        }
        requireCanIssueEndEntities(issuer);
        Validity validity = Validity.startingAt(now, lifetime);
        requireWithinIssuerValidity(issuer, now, validity);

        try {
            X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                            new JcaX509CertificateHolder(issuer)
                                    .getSubject(), // byte-for-byte, see IssuingCaCertificates
                            SerialNumbers.random(random),
                            Date.from(validity.notBefore()),
                            Date.from(validity.notAfter()),
                            subject,
                            subjectKey)
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                    .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature))
                    .addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(purposes))
                    .addExtension(
                            Extension.subjectKeyIdentifier,
                            false,
                            new JcaX509ExtensionUtils().createSubjectKeyIdentifier(subjectKey))
                    .addExtension(
                            Extension.authorityKeyIdentifier, false, ProfileExtensions.authorityKeyIdentifier(issuer));
            if (endpoints == null) {
                builder.addExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nocheck, false, DERNull.INSTANCE);
            } else {
                builder.addExtension(
                        Extension.cRLDistributionPoints,
                        false,
                        ProfileExtensions.crlDistributionPoint(endpoints.crl()));
                builder.addExtension(
                        Extension.authorityInfoAccess,
                        false,
                        ProfileExtensions.authorityInformationAccess(endpoints.ocsp(), endpoints.caIssuers()));
            }
            if (!dnsNames.isEmpty()) {
                // TLS clients verify the server's identity against the SAN only, never the CN (RFC 9525).
                GeneralName[] names = dnsNames.stream()
                        .map(name -> new GeneralName(GeneralName.dNSName, name))
                        .toArray(GeneralName[]::new);
                builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names));
            }
            return CertificateSigning.signAndVerify(builder, issuerKey, issuer.getPublicKey(), random);
        } catch (GeneralSecurityException | OperatorCreationException | IOException e) {
            throw new PkiException("Could not create the end-entity certificate", e);
        }
    }

    /** A CA (any path length) allowed to sign certificates. */
    private static void requireCanIssueEndEntities(X509Certificate issuer) {
        boolean[] keyUsage = issuer.getKeyUsage();
        boolean canSignCertificates = keyUsage != null && keyUsage[5];
        if (issuer.getBasicConstraints() < 0 || !canSignCertificates) {
            throw new IllegalArgumentException("The issuer certificate is not a CA allowed to sign certificates.");
        }
    }

    private static void requireWithinIssuerValidity(X509Certificate issuer, Instant now, Validity validity) {
        if (now.isBefore(issuer.getNotBefore().toInstant())
                || now.isAfter(issuer.getNotAfter().toInstant())) {
            throw new IllegalStateException("The issuing CA certificate is not valid at " + now + ".");
        }
        if (validity.notAfter().isAfter(issuer.getNotAfter().toInstant())) {
            throw new IllegalStateException(
                    "The issuing CA expires on " + issuer.getNotAfter().toInstant()
                            + ", before this certificate would (" + validity.notAfter() + "). Rotate the issuing CA.");
        }
    }
}
