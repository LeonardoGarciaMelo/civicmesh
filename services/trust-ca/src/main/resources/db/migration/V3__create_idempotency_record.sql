-- Answers already given to requests carrying an Idempotency-Key (rule 4, ADR-0015). Written in the same transaction as
-- the change they describe, so the two can never disagree. Deleted after a day.
CREATE TABLE idempotency_record (
    caller          varchar(200) NOT NULL,  -- keys are chosen by callers: one caller's never clash with another's
    idempotency_key varchar(255) NOT NULL,
    request_hash    bytea        NOT NULL,  -- SHA-256; the same key with another request is a caller's mistake
    response        text,                   -- NULL when the answer contained a secret and must not be stored
    created_at      timestamptz  NOT NULL,

    PRIMARY KEY (caller, idempotency_key),
    CONSTRAINT idempotency_record_hash_is_sha256 CHECK (octet_length(request_hash) = 32)
);

CREATE INDEX idempotency_record_created_idx ON idempotency_record (created_at);
