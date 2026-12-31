package org.civicmesh.trustca.publication;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509CRL;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.civicmesh.pki.RevocationLists;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.revocation.CertificateRevocation;
import org.civicmesh.trustca.revocation.CertificateRevocationRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Keeps the issuing CA's certificate revocation list current (ADR-0016).
 *
 * <p>Checks every minute, separately from the act of revoking: if the HSM fails, the revocation is still recorded, and the
 * list is signed at the next attempt.
 */
@Component
public class RevocationListPublisher {

    /** How long relying parties may keep using a list. Also how long trust-ca can be down before they must refuse. */
    static final Duration LIFETIME = Duration.ofHours(2);

    /** Signed again this often even if nothing changed, so that the published list is always far from its end. */
    static final Duration REFRESH = Duration.ofMinutes(30);

    /** @param signedAt when it was signed, to the second */
    public record PublishedList(byte[] der, Instant signedAt) {}

    private record Latest(long number, Instant signedAt, byte[] contentSha256) {}

    private static final Logger LOG = LoggerFactory.getLogger(RevocationListPublisher.class);
    private static final long LOCK = 0x43524C; // "CRL": any constant, the same in every instance

    private final CertificateRevocationRepository revocations;
    private final IssuingCa issuingCa;
    private final JdbcClient jdbc;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    RevocationListPublisher(
            CertificateRevocationRepository revocations, IssuingCa issuingCa, JdbcClient jdbc, Clock clock) {
        this.revocations = revocations;
        this.issuingCa = issuingCa;
        this.jdbc = jdbc;
        this.clock = clock;
    }

    /** The list to hand out; empty only in the first moments of a new installation. */
    @Transactional(readOnly = true)
    public Optional<PublishedList> latest() {
        return jdbc.sql("SELECT crl_der, signed_at FROM certificate_revocation_list")
                .query((row, number) -> new PublishedList(
                        row.getBytes("crl_der"), row.getTimestamp("signed_at").toInstant()))
                .optional();
    }

    /** Signs a new list if a certificate was revoked since the last one, or the last one is getting old. */
    @Scheduled(fixedDelayString = "PT1M")
    @Transactional
    public void publishIfDue() {
        // One at a time, across all instances of the service: each list needs its own, higher number.
        jdbc.sql("SELECT pg_advisory_xact_lock(:lock)")
                .param("lock", LOCK)
                .query((row, number) -> 1)
                .single();
        Instant now = clock.instant();
        // Expired certificates leave the list, but only after appearing on one signed past their expiry (RFC 5280
        // §3.3).
        List<RevocationLists.Entry> entries =
                revocations.findByExpiresAtAfterOrderBySerialNumber(now.minus(LIFETIME)).stream()
                        .map(RevocationListPublisher::entry)
                        .toList();
        byte[] contentSha256 = sha256(entries);
        Optional<Latest> latest = jdbc.sql(
                        "SELECT crl_number, signed_at, content_sha256 FROM certificate_revocation_list")
                .query((row, number) -> new Latest(
                        row.getLong("crl_number"),
                        row.getTimestamp("signed_at").toInstant(),
                        row.getBytes("content_sha256")))
                .optional();
        boolean current = latest.filter(list -> Arrays.equals(list.contentSha256(), contentSha256))
                .filter(list -> now.isBefore(list.signedAt().plus(REFRESH)))
                .isPresent();
        if (current) {
            return;
        }

        long number = latest.map(Latest::number).orElse(0L) + 1;
        X509CRL crl = RevocationLists.sign(
                issuingCa.certificate(), issuingCa.privateKey(), number, entries, now, LIFETIME, random);
        try {
            jdbc.sql("""
                            INSERT INTO certificate_revocation_list (crl_number, signed_at, content_sha256, crl_der)
                            VALUES (:number, :signedAt, :hash, :der)
                            ON CONFLICT (id) DO UPDATE SET crl_number = EXCLUDED.crl_number,
                                signed_at = EXCLUDED.signed_at, content_sha256 = EXCLUDED.content_sha256,
                                crl_der = EXCLUDED.crl_der
                            """)
                    .param("number", number)
                    .param("signedAt", Timestamp.from(now))
                    .param("hash", contentSha256)
                    .param("der", crl.getEncoded())
                    .update();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("The signed CRL cannot be encoded.", e);
        }
        LOG.info("Published CRL {} with {} revoked certificates", number, entries.size());
    }

    private static RevocationLists.Entry entry(CertificateRevocation revocation) {
        return new RevocationLists.Entry(
                revocation.serialNumber(),
                revocation.revokedAt(),
                revocation.reason().code());
    }

    private byte[] sha256(List<RevocationLists.Entry> entries) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(issuingCa.certificate().getEncoded()); // a new issuing CA needs a list of its own
            for (RevocationLists.Entry entry : entries) {
                digest.update((entry.serialNumber() + ":" + entry.reasonCode() + ";").getBytes());
            }
            return digest.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
