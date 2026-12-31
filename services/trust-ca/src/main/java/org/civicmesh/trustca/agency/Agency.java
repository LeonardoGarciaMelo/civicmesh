package org.civicmesh.trustca.agency;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;
import java.util.regex.Pattern;
import org.hibernate.annotations.UuidGenerator;

/**
 * An agency registered by an operator (ADR-0008). The registry is the only source of certificate subjects: an
 * agency's {@link #code()} becomes its DNS name, {@code <code>.agencies.civicmesh.test} (ADR-0007).
 *
 * <p>State changes go through methods that enforce the rules ({@link #suspend()}, ...); there are no setters. The
 * database checks the same rules again (V1 migration), as the last line of defence.
 */
@Entity
@Table(name = "agency")
public class Agency {

    /** RFC 1035 DNS label: lowercase letters, digits and inner hyphens. Mirrors agency_code_is_dns_label. */
    static final String CODE_REGEX = "^[a-z]([a-z0-9-]*[a-z0-9])?$";

    private static final Pattern CODE_FORMAT = Pattern.compile(CODE_REGEX);

    static final int CODE_MAX_LENGTH = 63;
    static final int DISPLAY_NAME_MAX_LENGTH = 200;

    /** UUID version 7: starts with a timestamp, so new rows land at the end of the index instead of at random places. */
    @Id
    @GeneratedValue
    @UuidGenerator(style = UuidGenerator.Style.VERSION_7)
    private UUID id;

    @Column(name = "code", nullable = false, updatable = false, length = CODE_MAX_LENGTH)
    private String code;

    @Column(name = "display_name", nullable = false, length = DISPLAY_NAME_MAX_LENGTH)
    private String displayName;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private AgencyStatus status;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    /**
     * Optimistic locking (rule 5): every UPDATE becomes {@code ... WHERE id = ? AND version = ?}. If someone changed the
     * row since it was read, nothing is updated and Hibernate throws instead of silently overwriting their change.
     */
    @Version
    @Column(name = "version", nullable = false)
    private Long version;

    /** For JPA only. */
    protected Agency() {}

    private Agency(String code, String displayName, Instant now) {
        this.code = code;
        this.displayName = displayName;
        this.status = AgencyStatus.ACTIVE;
        this.createdAt = now;
    }

    /**
     * @throws IllegalArgumentException if the code is not a DNS label or the display name is blank or too long
     */
    public static Agency register(String code, String displayName, Instant now) {
        return new Agency(requireValidCode(code), requireValidDisplayName(displayName), now);
    }

    public void rename(String newDisplayName) {
        this.displayName = requireValidDisplayName(newDisplayName);
    }

    /** A suspended agency cannot obtain certificates. The ones it has are revoked by {@code SuspensionService}. */
    public void suspend() {
        if (status == AgencyStatus.SUSPENDED) {
            throw new IllegalStateException("Agency " + code + " is already suspended.");
        }
        status = AgencyStatus.SUSPENDED;
    }

    public void reactivate() {
        if (status == AgencyStatus.ACTIVE) {
            throw new IllegalStateException("Agency " + code + " is already active.");
        }
        status = AgencyStatus.ACTIVE;
    }

    public UUID id() {
        return id;
    }

    public String code() {
        return code;
    }

    public String displayName() {
        return displayName;
    }

    public AgencyStatus status() {
        return status;
    }

    public Instant createdAt() {
        return createdAt;
    }

    /** Null until the agency is first saved. */
    public Long version() {
        return version;
    }

    private static String requireValidCode(String code) {
        if (code == null
                || code.length() > CODE_MAX_LENGTH
                || !CODE_FORMAT.matcher(code).matches()) {
            throw new IllegalArgumentException("Agency code must be a DNS label (lowercase letters, digits and inner"
                    + " hyphens, at most " + CODE_MAX_LENGTH + " characters): '" + code + "'.");
        }
        return code;
    }

    private static String requireValidDisplayName(String displayName) {
        if (displayName == null || displayName.isBlank()) {
            throw new IllegalArgumentException("Agency display name must not be blank.");
        }
        String trimmed = displayName.strip();
        if (trimmed.length() > DISPLAY_NAME_MAX_LENGTH) {
            throw new IllegalArgumentException(
                    "Agency display name must have at most " + DISPLAY_NAME_MAX_LENGTH + " characters.");
        }
        return trimmed;
    }
}
