package org.civicmesh.trustca.revocation;

import java.math.BigInteger;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.problem.CommonProblemType;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.trustca.TrustCaProblemType;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.certificate.IssuedCertificate;
import org.civicmesh.trustca.certificate.IssuedCertificateRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Cancels certificates before they expire (ADR-0016). */
@Service
public class RevocationService {

    private static final Logger LOG = LoggerFactory.getLogger(RevocationService.class);

    private final CertificateRevocationRepository revocations;
    private final IssuedCertificateRepository certificates;
    private final AgencyRepository agencies;
    private final Clock clock;

    RevocationService(
            CertificateRevocationRepository revocations,
            IssuedCertificateRepository certificates,
            AgencyRepository agencies,
            Clock clock) {
        this.revocations = revocations;
        this.certificates = certificates;
        this.agencies = agencies;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public boolean isRevoked(BigInteger serialNumber) {
        return revocations.existsById(serialNumber);
    }

    @Transactional(readOnly = true)
    public Optional<CertificateRevocation> find(BigInteger serialNumber) {
        return revocations.findById(serialNumber);
    }

    /**
     * Revokes a certificate and, if its key was compromised, every certificate renewed from it: the thief may be the one
     * who renewed.
     *
     * @param unrecorded the operator knows that the certificate is not an agency's, so is not in the registry
     * @param operator who decided it
     * @return the serial numbers revoked by this call
     * @throws ProblemException if the certificate is unknown or was already revoked
     */
    @Transactional
    public List<BigInteger> revoke(
            BigInteger serialNumber, RevocationReason reason, boolean unrecorded, String operator) {
        Optional<IssuedCertificate> recorded = certificates.findById(serialNumber);
        List<BigInteger> revoked;
        if (recorded.isPresent()) {
            // Waits for any issuance to this agency in progress, and holds back new ones, so that no renewal is missed.
            agencies.findByIdForUpdate(recorded.get().agencyId()).orElseThrow();
            List<IssuedCertificate> affected = reason == RevocationReason.KEY_COMPROMISE
                    ? certificates.findWithRenewals(serialNumber)
                    : List.of(recorded.get());
            if (!canBeRevoked(serialNumber, reason)) {
                throw alreadyRevoked();
            }
            revoked = revokeAll(affected, reason, operator);
        } else if (unrecorded) {
            // The expiry is unknown: assume the longest lifetime we issue.
            Instant expiresAt = clock.instant().plus(EndEntityCertificates.OPERATOR_LIFETIME);
            if (!revokeOne(serialNumber, expiresAt, reason, operator)) {
                throw alreadyRevoked();
            }
            revoked = List.of(serialNumber);
        } else {
            throw new ProblemException(
                    CommonProblemType.NOT_FOUND,
                    "No agency certificate has this serial number. To revoke another kind, such as an operator's,"
                            + " check the number and send \"unrecorded\": true.");
        }
        return revoked;
    }

    /** Revokes every unexpired certificate of an agency. The caller must hold an exclusive lock on the agency. */
    @Transactional(propagation = Propagation.MANDATORY)
    public List<BigInteger> revokeAllOf(Agency agency, RevocationReason reason, String operator) {
        return revokeAll(certificates.findUnexpired(agency.id(), clock.instant()), reason, operator);
    }

    private List<BigInteger> revokeAll(List<IssuedCertificate> affected, RevocationReason reason, String operator) {
        List<BigInteger> revoked = new ArrayList<>();
        for (IssuedCertificate certificate : affected) {
            if (revokeOne(certificate.serialNumber(), certificate.notAfter(), reason, operator)) {
                revoked.add(certificate.serialNumber());
            }
        }
        return revoked;
    }

    private boolean canBeRevoked(BigInteger serialNumber, RevocationReason reason) {
        return revocations
                .findById(serialNumber)
                .map(existing -> reason == RevocationReason.KEY_COMPROMISE
                        && existing.reason() != RevocationReason.KEY_COMPROMISE)
                .orElse(true);
    }

    /** Returns false if there was nothing left to do. */
    private boolean revokeOne(BigInteger serialNumber, Instant expiresAt, RevocationReason reason, String operator) {
        Optional<CertificateRevocation> existing = revocations.findById(serialNumber);
        if (existing.isPresent()) {
            return existing.get().changeReasonTo(reason);
        }
        try {
            revocations.saveAndFlush(
                    new CertificateRevocation(serialNumber, reason, clock.instant(), operator, expiresAt));
        } catch (DataIntegrityViolationException e) {
            throw alreadyRevoked(); // by a concurrent request; only possible for certificates outside the registry
        }
        // The operator's name is in the database, not here (rule 7).
        LOG.info("Revoked certificate {}: {}", serialNumber.toString(16).toUpperCase(Locale.ROOT), reason);
        return true;
    }

    private static ProblemException alreadyRevoked() {
        return new ProblemException(
                TrustCaProblemType.CERTIFICATE_ALREADY_REVOKED, "This certificate was already revoked.");
    }
}
