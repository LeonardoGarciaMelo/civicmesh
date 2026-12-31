-- Certificates cancelled before they expire (ADR-0016). A row is never deleted: revocation is final.
-- No foreign key to issued_certificate: operators' certificates are issued by ca-cli and are not recorded there.
CREATE TABLE certificate_revocation (
    serial_number numeric(39, 0) PRIMARY KEY,
    reason        varchar(32)    NOT NULL,
    revoked_at    timestamptz    NOT NULL,
    revoked_by    varchar(200)   NOT NULL,
    expires_at    timestamptz    NOT NULL,  -- when the certificate expires anyway and may leave the CRL

    CONSTRAINT certificate_revocation_serial_positive CHECK (serial_number > 0),
    CONSTRAINT certificate_revocation_reason_known CHECK (reason IN (
        'KEY_COMPROMISE', 'AFFILIATION_CHANGED', 'SUPERSEDED', 'CESSATION_OF_OPERATION', 'PRIVILEGE_WITHDRAWN'))
);

CREATE INDEX certificate_revocation_expires_idx ON certificate_revocation (expires_at);
