package org.civicmesh.trustca.enrollment;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

public interface EnrollmentTokenRepository extends JpaRepository<EnrollmentToken, UUID> {

    /** Looks a token up by the hash of what the agency presents; the token itself is never stored. */
    Optional<EnrollmentToken> findByTokenHash(byte[] tokenHash);

    @Modifying
    @Query("delete from EnrollmentToken t where t.agencyId = :agencyId and t.usedAt is null")
    void deleteUnused(UUID agencyId);

    /**
     * Uses a token up, atomically (rule 5). "Is it unused?" and "mark it used" are one statement, so of any number of
     * concurrent requests PostgreSQL lets exactly one change the row.
     *
     * @return 1 if this call consumed the token, 0 if it was already used or has expired
     */
    @Modifying(clearAutomatically = true)
    @Query("""
            update EnrollmentToken t set t.usedAt = :now
            where t.id = :id and t.usedAt is null and t.expiresAt > :now""")
    int consume(UUID id, Instant now);
}
