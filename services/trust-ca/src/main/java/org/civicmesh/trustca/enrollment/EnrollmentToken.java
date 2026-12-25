package org.civicmesh.trustca.enrollment;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.UuidGenerator;
import org.jspecify.annotations.Nullable;

/**
 * A one-time enrollment token (ADR-0008). Only the SHA-256 hash of the token is stored: whoever reads the database
 * cannot use what they find.
 *
 * <p>Consuming a token is a read-then-write on shared state (rule 5). It is done in one atomic conditional UPDATE
 * ({@link EnrollmentTokenRepository#consume}), not by loading this entity and
 * setting {@code usedAt}, so this entity has no setter for it.
 */
@Entity
@Table(name = "enrollment_token")
public class EnrollmentToken {

    static final int HASH_LENGTH = 32; // SHA-256

    @Id
    @GeneratedValue
    @UuidGenerator(style = UuidGenerator.Style.VERSION_7)
    private UUID id;

    /** The agency, referenced by identifier rather than mapped as an object (ADR-0010 guard rail). */
    @Column(name = "agency_id", nullable = false, updatable = false)
    private UUID agencyId;

    @Column(name = "token_hash", nullable = false, updatable = false)
    private byte[] tokenHash;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    @Column(name = "used_at")
    private @Nullable Instant usedAt;

    /** For JPA only. */
    protected EnrollmentToken() {}

    private EnrollmentToken(UUID agencyId, byte[] tokenHash, Instant createdAt, Instant expiresAt) {
        this.agencyId = agencyId;
        this.tokenHash = tokenHash;
        this.createdAt = createdAt;
        this.expiresAt = expiresAt;
    }

    /**
     * @param tokenHash SHA-256 of the token handed to the agency
     * @param lifetime how long the token stays usable (ADR-0008: 4 hours)
     */
    public static EnrollmentToken issue(UUID agencyId, byte[] tokenHash, Instant now, Duration lifetime) {
        if (tokenHash == null || tokenHash.length != HASH_LENGTH) {
            throw new IllegalArgumentException("Token hash must be a " + HASH_LENGTH + "-byte SHA-256 digest.");
        }
        if (lifetime.isNegative() || lifetime.isZero()) {
            throw new IllegalArgumentException("Token lifetime must be positive.");
        }
        return new EnrollmentToken(agencyId, tokenHash.clone(), now, now.plus(lifetime));
    }

    /** Usable means: never used, and not yet expired at {@code now}. */
    public boolean isUsable(Instant now) {
        return usedAt == null && now.isBefore(expiresAt);
    }

    public UUID id() {
        return id;
    }

    public UUID agencyId() {
        return agencyId;
    }

    /** A copy: callers cannot change the stored hash through the returned array. */
    public byte[] tokenHash() {
        return tokenHash.clone();
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public @Nullable Instant usedAt() {
        return usedAt;
    }
}
