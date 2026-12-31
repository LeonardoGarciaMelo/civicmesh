package org.civicmesh.trustca.certificate;

import jakarta.persistence.LockModeType;
import java.math.BigInteger;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

public interface IssuedCertificateRepository extends JpaRepository<IssuedCertificate, BigInteger> {

    /** Whether a key was ever certified: renewal must use a new key (ADR-0008). */
    boolean existsByPublicKeySha256(byte[] publicKeySha256);

    Optional<IssuedCertificate> findByPublicKeySha256(byte[] publicKeySha256);

    /** Holds an exclusive lock on the row until the transaction ends, so that renewals of one certificate take turns. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from IssuedCertificate c where c.serialNumber = :serialNumber")
    Optional<IssuedCertificate> findBySerialNumberForUpdate(BigInteger serialNumber);

    /** The certificate a one-time token was exchanged for, if any. */
    Optional<IssuedCertificate> findByEnrollmentTokenId(UUID enrollmentTokenId);

    /** An agency's certificates, newest first. */
    List<IssuedCertificate> findByAgencyIdOrderByNotBeforeDesc(UUID agencyId);

    /** An agency's certificates that have not expired yet, newest first. */
    @Query("""
            select c from IssuedCertificate c
            where c.agencyId = :agencyId and c.notAfter > :now
            order by c.createdAt desc""")
    List<IssuedCertificate> findUnexpired(UUID agencyId, Instant now);

    /** A certificate and every one renewed from it, directly or through others. */
    @Query(nativeQuery = true, value = """
            WITH RECURSIVE family (serial_number) AS (
                SELECT serial_number FROM issued_certificate WHERE serial_number = :serialNumber
                UNION
                SELECT c.serial_number FROM issued_certificate c JOIN family f ON c.renewed_from = f.serial_number
            )
            SELECT c.* FROM issued_certificate c JOIN family USING (serial_number)""")
    List<IssuedCertificate> findWithRenewals(BigInteger serialNumber);
}
