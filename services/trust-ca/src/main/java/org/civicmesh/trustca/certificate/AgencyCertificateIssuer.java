package org.civicmesh.trustca.certificate;

import java.math.BigInteger;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.PkiEndpoints;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.ca.IssuingCa;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Signs agency certificates with the issuing CA and records every one of them. */
@Component
public class AgencyCertificateIssuer {

    private static final Logger LOG = LoggerFactory.getLogger(AgencyCertificateIssuer.class);

    private final IssuingCa issuingCa;
    private final IssuedCertificateRepository certificates;
    private final PkiEndpoints endpoints;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    AgencyCertificateIssuer(
            IssuingCa issuingCa, IssuedCertificateRepository certificates, PkiEndpoints endpoints, Clock clock) {
        this.issuingCa = issuingCa;
        this.certificates = certificates;
        this.endpoints = endpoints;
        this.clock = clock;
    }

    /**
     * Issues an agency's first certificate and records it, within the caller's transaction. The caller has decided
     * that the agency may have one; the subject comes from the registry, never from the request (ADR-0007).
     *
     * @param publicKey a key whose possession was proven by a verified CSR
     * @param enrollmentTokenId the token it was requested with
     * @throws KeyAlreadyCertifiedException if the key already has a certificate (ADR-0008); nothing is recorded
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public X509Certificate issue(Agency agency, PublicKey publicKey, UUID enrollmentTokenId) {
        return issue(agency, publicKey, enrollmentTokenId, null);
    }

    /**
     * As {@link #issue}, for an agency that proved its identity with a certificate it already has.
     *
     * @param renewedFrom serial number of that certificate
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public X509Certificate renew(Agency agency, PublicKey publicKey, BigInteger renewedFrom) {
        return issue(agency, publicKey, null, renewedFrom);
    }

    private X509Certificate issue(
            Agency agency, PublicKey publicKey, @Nullable UUID enrollmentTokenId, @Nullable BigInteger renewedFrom) {
        Instant now = clock.instant();
        X509Certificate certificate = EndEntityCertificates.agency(
                issuingCa.certificate(), issuingCa.privateKey(), publicKey, agency.code(), endpoints, now, random);
        try {
            certificates.saveAndFlush(
                    IssuedCertificate.record(certificate, agency.id(), enrollmentTokenId, renewedFrom, now));
        } catch (DataIntegrityViolationException e) {
            // Left to the database on purpose: checking first would leave a gap between the check and the insert.
            if (String.valueOf(e.getMostSpecificCause().getMessage())
                    .contains("issued_certificate_public_key_unique")) {
                throw new KeyAlreadyCertifiedException();
            }
            throw e;
        }
        LOG.info(
                "Issued certificate {} to agency {}, valid until {}",
                certificate.getSerialNumber().toString(16).toUpperCase(Locale.ROOT),
                agency.code(),
                certificate.getNotAfter().toInstant());
        return certificate;
    }
}
