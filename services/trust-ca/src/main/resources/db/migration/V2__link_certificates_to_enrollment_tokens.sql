-- Which one-time token a certificate was issued for (ADR-0008, ADR-0011). NULL for renewals, which use no token.
--
-- UNIQUE is the database's own guarantee that a token never yields two certificates, whatever the application does.
-- The link also lets an agency whose connection dropped retry with the same token and key, and get the same certificate.
ALTER TABLE issued_certificate
    ADD COLUMN enrollment_token_id uuid REFERENCES enrollment_token (id),
    ADD CONSTRAINT issued_certificate_token_unique UNIQUE (enrollment_token_id);
