package org.civicmesh.trustca.revocation;

import java.math.BigInteger;
import java.time.Instant;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CertificateRevocationRepository extends JpaRepository<CertificateRevocation, BigInteger> {

    List<CertificateRevocation> findByExpiresAtAfterOrderBySerialNumber(Instant limit);
}
