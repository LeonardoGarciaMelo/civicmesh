package org.civicmesh.trustca.revocation;

import java.math.BigInteger;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CertificateRevocationRepository extends JpaRepository<CertificateRevocation, BigInteger> {}
