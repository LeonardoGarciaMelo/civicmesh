-- The latest signed list of revoked certificates (CRL, ADR-0016). One row: only the newest CRL matters, but its number
-- must keep growing across restarts (RFC 5280 §5.2.3).
CREATE TABLE certificate_revocation_list (
    id             smallint    PRIMARY KEY DEFAULT 1,
    crl_number     bigint      NOT NULL,
    signed_at      timestamptz NOT NULL,
    content_sha256 bytea       NOT NULL,  -- over the CA and the entries: tells whether anything changed
    crl_der        bytea       NOT NULL,

    CONSTRAINT certificate_revocation_list_single_row CHECK (id = 1),
    CONSTRAINT certificate_revocation_list_number_positive CHECK (crl_number > 0),
    CONSTRAINT certificate_revocation_list_hash_is_sha256 CHECK (octet_length(content_sha256) = 32)
);
