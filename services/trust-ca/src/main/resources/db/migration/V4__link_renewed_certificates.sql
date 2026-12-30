-- Which certificate a renewal was requested with (ADR-0011). Lets a repeated request get the same answer, and shows where
-- every certificate came from: a chain of renewals ends at the enrollment token of the first one.
ALTER TABLE issued_certificate
    ADD COLUMN renewed_from numeric(39, 0) REFERENCES issued_certificate (serial_number),
    ADD CONSTRAINT issued_certificate_single_origin CHECK (enrollment_token_id IS NULL OR renewed_from IS NULL),
    ADD CONSTRAINT issued_certificate_not_renewed_from_itself CHECK (renewed_from <> serial_number);

CREATE INDEX issued_certificate_renewed_from_idx ON issued_certificate (renewed_from);
