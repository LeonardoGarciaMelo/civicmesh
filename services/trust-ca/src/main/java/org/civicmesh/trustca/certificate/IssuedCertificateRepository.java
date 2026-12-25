package org.civicmesh.trustca.certificate;

import java.math.BigInteger;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface IssuedCertificateRepository extends JpaRepository<IssuedCertificate, BigInteger> {

    /** Whether a key was ever certified: renewal must use a new key (ADR-0008). */
    boolean existsByPublicKeySha256(byte[] publicKeySha256);

    /** The certificate a one-time token was exchanged for, if any. */
    Optional<IssuedCertificate> findByEnrollmentTokenId(UUID enrollmentTokenId);

    /** An agency's certificates, newest first. */
    List<IssuedCertificate> findByAgencyIdOrderByNotBeforeDesc(UUID agencyId);
}
