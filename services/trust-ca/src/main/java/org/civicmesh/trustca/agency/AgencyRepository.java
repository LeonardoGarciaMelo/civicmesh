package org.civicmesh.trustca.agency;

import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

/** Spring Data derives the SQL from the method names. */
public interface AgencyRepository extends JpaRepository<Agency, UUID> {

    Optional<Agency> findByCode(String code);

    /**
     * As {@link #findByCode}, holding a shared lock ({@code SELECT ... FOR SHARE}) until the transaction ends: the agency
     * cannot be suspended between checking its status and issuing it a certificate (rule 5).
     */
    @Lock(LockModeType.PESSIMISTIC_READ)
    @Query("select a from Agency a where a.code = :code")
    Optional<Agency> findByCodeForShare(String code);

    /** Holds an exclusive lock until the transaction ends: no certificate is being issued to the agency meanwhile. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select a from Agency a where a.code = :code")
    Optional<Agency> findByCodeForUpdate(String code);

    /** As {@link #findByCodeForUpdate}, by identifier. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select a from Agency a where a.id = :id")
    Optional<Agency> findByIdForUpdate(UUID id);

    /** As {@link #findByCodeForShare}, by identifier. */
    @Lock(LockModeType.PESSIMISTIC_READ)
    @Query("select a from Agency a where a.id = :id")
    Optional<Agency> findByIdForShare(UUID id);
}
