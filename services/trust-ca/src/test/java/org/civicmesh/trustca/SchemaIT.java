package org.civicmesh.trustca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.Arrays;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.annotation.Transactional;

/**
 * The schema created by Flyway, on a real PostgreSQL: every rule the database is supposed to enforce is tried and
 * must be refused. Each test runs in a transaction that is rolled back, so tests do not see each other's rows.
 */
@SpringBootTest // mock web environment: the service's security configuration needs a web context to load
@Transactional
class SchemaIT {

    private static final Instant NOW = Instant.parse("2026-12-07T12:00:00Z");
    private static final byte[] HASH_A = sha256Sized((byte) 1);
    private static final byte[] HASH_B = sha256Sized((byte) 2);

    @Autowired
    private JdbcClient jdbc;

    @DynamicPropertySource
    static void environment(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
        TestIssuingCaKeystore.register(registry);
    }

    @Test
    void flywayAppliedTheFirstMigration() {
        var applied = jdbc.sql("SELECT version FROM flyway_schema_history WHERE success ORDER BY installed_rank")
                .query(String.class)
                .list();

        assertThat(applied).startsWith("1");
    }

    // --- agency -------------------------------------------------------------------------------------------------

    @Test
    void acceptsAValidAgency() {
        insertAgency("traffic-department");

        assertThat(jdbc.sql("SELECT count(*) FROM agency").query(Long.class).single())
                .isEqualTo(1);
    }

    @Test
    void agencyCodeIsUnique() {
        insertAgency("civil-registry");

        assertRejectedBy("agency_code_unique", () -> insertAgency("civil-registry"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "Traffic", // uppercase
                "-traffic", // leading hyphen
                "traffic-", // trailing hyphen
                "traffic_department", // underscore
                "9traffic", // starts with a digit
                "traffic department", // space
                ""
            })
    void agencyCodeMustBeADnsLabel(String code) {
        assertRejectedBy("agency_code_is_dns_label", () -> insertAgency(code));
    }

    @Test
    void agencyCodeIsLimitedTo63Characters() {
        insertAgency("a".repeat(63));

        assertThatThrownBy(() -> insertAgency("b".repeat(64))).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void agencyStatusMustBeKnown() {
        assertRejectedBy(
                "agency_status_known",
                () -> jdbc.sql("""
                                INSERT INTO agency (id, code, display_name, status, created_at, version)
                                VALUES (:id, 'revenue-service', 'Revenue Service', 'DELETED', :now, 0)
                                """)
                        .param("id", UUID.randomUUID())
                        .param("now", Timestamp.from(NOW))
                        .update());
    }

    // --- enrollment_token ---------------------------------------------------------------------------------------

    @Test
    void tokenHashMustBeASha256() {
        UUID agency = insertAgency("business-registry");

        assertRejectedBy(
                "enrollment_token_hash_is_sha256",
                () -> insertToken(agency, new byte[16], NOW.plusSeconds(3_600), null));
    }

    @Test
    void tokenHashIsUnique() {
        UUID agency = insertAgency("business-registry");
        insertToken(agency, HASH_A, NOW.plusSeconds(3_600), null);

        assertRejectedBy(
                "enrollment_token_hash_unique", () -> insertToken(agency, HASH_A, NOW.plusSeconds(3_600), null));
    }

    @Test
    void tokenMustExpireAfterItIsCreated() {
        UUID agency = insertAgency("business-registry");

        assertRejectedBy("enrollment_token_expires_after_creation", () -> insertToken(agency, HASH_A, NOW, null));
    }

    @Test
    void tokenCannotBeMarkedUsedAfterItExpired() {
        UUID agency = insertAgency("business-registry");
        Instant expiry = NOW.plusSeconds(3_600);

        assertRejectedBy(
                "enrollment_token_used_while_valid", () -> insertToken(agency, HASH_A, expiry, expiry.plusSeconds(1)));
    }

    @Test
    void tokenMustBelongToAnExistingAgency() {
        assertThatThrownBy(() -> insertToken(UUID.randomUUID(), HASH_A, NOW.plusSeconds(3_600), null))
                .isInstanceOf(DataIntegrityViolationException.class)
                .rootCause()
                .hasMessageContaining("foreign key");
    }

    // --- issued_certificate -------------------------------------------------------------------------------------

    @Test
    void acceptsTheLargest128BitSerial() {
        UUID agency = insertAgency("traffic-department");
        BigInteger largest = BigInteger.TWO.pow(128).subtract(BigInteger.ONE);

        insertCertificate(agency, largest, HASH_A, NOW, NOW.plusSeconds(86_400));

        assertThat(jdbc.sql("SELECT serial_number FROM issued_certificate")
                        .query(BigDecimal.class)
                        .single()
                        .toBigIntegerExact())
                .isEqualTo(largest);
    }

    @Test
    void serialMustBePositive() {
        UUID agency = insertAgency("traffic-department");

        assertRejectedBy(
                "issued_certificate_serial_positive",
                () -> insertCertificate(agency, BigInteger.ZERO, HASH_A, NOW, NOW.plusSeconds(86_400)));
    }

    @Test
    void validityMustEndAfterItStarts() {
        UUID agency = insertAgency("traffic-department");

        assertRejectedBy(
                "issued_certificate_validity_order", () -> insertCertificate(agency, BigInteger.TEN, HASH_A, NOW, NOW));
    }

    @Test
    void aPublicKeyCanBeCertifiedOnlyOnce() {
        // ADR-0008: renewal requires a new key, so the same key never appears in two certificates.
        UUID agency = insertAgency("traffic-department");
        insertCertificate(agency, BigInteger.ONE, HASH_A, NOW, NOW.plusSeconds(86_400));

        assertRejectedBy(
                "issued_certificate_public_key_unique",
                () -> insertCertificate(agency, BigInteger.TWO, HASH_A, NOW, NOW.plusSeconds(86_400)));
    }

    @Test
    void serialNumberIsUnique() {
        UUID agency = insertAgency("traffic-department");
        insertCertificate(agency, BigInteger.ONE, HASH_A, NOW, NOW.plusSeconds(86_400));

        assertRejectedBy(
                "issued_certificate_pkey",
                () -> insertCertificate(agency, BigInteger.ONE, HASH_B, NOW, NOW.plusSeconds(86_400)));
    }

    // --- helpers ------------------------------------------------------------------------------------------------

    private UUID insertAgency(String code) {
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                        INSERT INTO agency (id, code, display_name, status, created_at, version)
                        VALUES (:id, :code, 'Test Agency', 'ACTIVE', :now, 0)
                        """)
                .param("id", id)
                .param("code", code)
                .param("now", Timestamp.from(NOW))
                .update();
        return id;
    }

    private void insertToken(UUID agency, byte[] hash, Instant expiresAt, Instant usedAt) {
        jdbc.sql("""
                        INSERT INTO enrollment_token (id, agency_id, token_hash, created_at, expires_at, used_at)
                        VALUES (:id, :agency, :hash, :created, :expires, :used)
                        """)
                .param("id", UUID.randomUUID())
                .param("agency", agency)
                .param("hash", hash)
                .param("created", Timestamp.from(NOW))
                .param("expires", Timestamp.from(expiresAt))
                .param("used", usedAt == null ? null : Timestamp.from(usedAt), Types.TIMESTAMP)
                .update();
    }

    private void insertCertificate(
            UUID agency, BigInteger serial, byte[] keyHash, Instant notBefore, Instant notAfter) {
        jdbc.sql("""
                        INSERT INTO issued_certificate (serial_number, agency_id, subject_dn, not_before, not_after,
                                                        public_key_sha256, certificate_der, created_at)
                        VALUES (:serial, :agency, 'CN=test', :nb, :na, :key, :der, :now)
                        """)
                .param("serial", new BigDecimal(serial))
                .param("agency", agency)
                .param("nb", Timestamp.from(notBefore))
                .param("na", Timestamp.from(notAfter))
                .param("key", keyHash)
                .param("der", new byte[] {0x30, 0x00})
                .param("now", Timestamp.from(NOW))
                .update();
    }

    /** Asserts that the statement is refused by the named constraint — not by some other, unintended one. */
    private static void assertRejectedBy(String constraint, Runnable statement) {
        assertThatThrownBy(statement::run)
                .isInstanceOf(DataIntegrityViolationException.class)
                .rootCause()
                .hasMessageContaining("\"" + constraint + "\"");
    }

    private static byte[] sha256Sized(byte fill) {
        byte[] hash = new byte[32];
        Arrays.fill(hash, fill);
        return hash;
    }
}
