-- trust-ca schema, version 1 (ADR-0007, ADR-0008, ADR-0010).
--
-- Rules that must always hold are enforced HERE, by the database, and not only in Java: they then also protect
-- against code paths that skip validation, manual fixes and future services.
-- Revocation columns are added by a later migration (step 1.7).

-- Agencies registered by an operator. The registry is the ONLY source of certificate subjects (ADR-0007).
CREATE TABLE agency (
    id           uuid         PRIMARY KEY,
    -- Becomes a DNS label in the certificate SAN: <code>.agencies.civicmesh.test.
    -- RFC 1035: lowercase letters, digits and inner hyphens, at most 63 characters.
    code         varchar(63)  NOT NULL,
    display_name varchar(200) NOT NULL,
    status       varchar(16)  NOT NULL,
    created_at   timestamptz  NOT NULL,
    version      bigint       NOT NULL,  -- optimistic locking (rule 5)

    CONSTRAINT agency_code_unique UNIQUE (code),
    CONSTRAINT agency_code_is_dns_label CHECK (code ~ '^[a-z]([a-z0-9-]*[a-z0-9])?$'),
    CONSTRAINT agency_display_name_not_blank CHECK (length(btrim(display_name)) > 0),
    CONSTRAINT agency_status_known CHECK (status IN ('ACTIVE', 'SUSPENDED'))
);

-- One-time enrollment tokens (ADR-0008). The token itself is never stored, only its SHA-256 hash.
CREATE TABLE enrollment_token (
    id          uuid        PRIMARY KEY,
    agency_id   uuid        NOT NULL REFERENCES agency (id),
    token_hash  bytea       NOT NULL,
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,             -- NULL until consumed; set exactly once

    CONSTRAINT enrollment_token_hash_unique UNIQUE (token_hash),
    CONSTRAINT enrollment_token_hash_is_sha256 CHECK (octet_length(token_hash) = 32),
    CONSTRAINT enrollment_token_expires_after_creation CHECK (expires_at > created_at),
    CONSTRAINT enrollment_token_used_while_valid
        CHECK (used_at IS NULL OR (used_at >= created_at AND used_at <= expires_at))
);

CREATE INDEX enrollment_token_agency_idx ON enrollment_token (agency_id);

-- Every certificate the issuing CA has signed.
CREATE TABLE issued_certificate (
    -- 128-bit positive serial (ADR-0007): at most 39 decimal digits.
    serial_number     numeric(39, 0) PRIMARY KEY,
    agency_id         uuid           NOT NULL REFERENCES agency (id),
    subject_dn        varchar(500)   NOT NULL,
    not_before        timestamptz    NOT NULL,
    not_after         timestamptz    NOT NULL,
    -- SHA-256 of the SubjectPublicKeyInfo. A key may be certified only once: renewal requires a new key (ADR-0008).
    public_key_sha256 bytea          NOT NULL,
    certificate_der   bytea          NOT NULL,
    created_at        timestamptz    NOT NULL,

    CONSTRAINT issued_certificate_serial_positive CHECK (serial_number > 0),
    CONSTRAINT issued_certificate_validity_order CHECK (not_after > not_before),
    CONSTRAINT issued_certificate_key_hash_is_sha256 CHECK (octet_length(public_key_sha256) = 32),
    CONSTRAINT issued_certificate_public_key_unique UNIQUE (public_key_sha256)
);

CREATE INDEX issued_certificate_agency_idx ON issued_certificate (agency_id);
