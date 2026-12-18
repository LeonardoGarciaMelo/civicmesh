package org.civicmesh.trustca.enrollment;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface EnrollmentTokenRepository extends JpaRepository<EnrollmentToken, UUID> {

    /** Looks a token up by the hash of what the agency presents; the token itself is never stored. */
    Optional<EnrollmentToken> findByTokenHash(byte[] tokenHash);
}
