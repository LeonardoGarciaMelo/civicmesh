package org.civicmesh.trustca.revocation;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import java.math.BigInteger;
import java.time.Instant;
import org.springframework.data.domain.Persistable;

/** A certificate that must no longer be accepted, although it has not expired (ADR-0016). Never undone. */
@Entity
@Table(name = "certificate_revocation")
public class CertificateRevocation implements Persistable<BigInteger> {

    @Id
    @Column(name = "serial_number", precision = 39, scale = 0)
    private BigInteger serialNumber;

    @Enumerated(EnumType.STRING)
    @Column(name = "reason", nullable = false, length = 32)
    private RevocationReason reason;

    @Column(name = "revoked_at", nullable = false, updatable = false)
    private Instant revokedAt;

    @Column(name = "revoked_by", nullable = false, updatable = false, length = 200)
    private String revokedBy;

    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    /** The id is set by us, not the database, so Spring Data cannot tell a new row by its missing id. */
    @Transient
    private boolean isNew = true;

    /** For JPA only. */
    protected CertificateRevocation() {}

    CertificateRevocation(
            BigInteger serialNumber, RevocationReason reason, Instant revokedAt, String revokedBy, Instant expiresAt) {
        this.serialNumber = serialNumber;
        this.reason = reason;
        this.revokedAt = revokedAt;
        this.revokedBy = revokedBy;
        this.expiresAt = expiresAt;
    }

    /**
     * Records a later discovery that the key was compromised, the only change a revocation allows.
     *
     * @return whether that is news
     */
    boolean changeReasonTo(RevocationReason newReason) {
        if (newReason != RevocationReason.KEY_COMPROMISE || reason == RevocationReason.KEY_COMPROMISE) {
            return false;
        }
        reason = newReason;
        return true;
    }

    public BigInteger serialNumber() {
        return serialNumber;
    }

    public RevocationReason reason() {
        return reason;
    }

    public Instant revokedAt() {
        return revokedAt;
    }

    public String revokedBy() {
        return revokedBy;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    @Override
    public BigInteger getId() {
        return serialNumber;
    }

    @Override
    public boolean isNew() {
        return isNew;
    }

    @PostPersist
    @PostLoad
    void markNotNew() {
        this.isNew = false;
    }
}
