package org.civicmesh.trustca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import jakarta.persistence.EntityManager;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.agency.AgencyStatus;
import org.civicmesh.trustca.ca.TestPki;
import org.civicmesh.trustca.certificate.IssuedCertificate;
import org.civicmesh.trustca.certificate.IssuedCertificateRepository;
import org.civicmesh.trustca.enrollment.EnrollmentToken;
import org.civicmesh.trustca.enrollment.EnrollmentTokenRepository;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Entities and repositories against the real schema. {@code @DataJpaTest} starts only the persistence layer (JPA,
 * Flyway, repositories) and rolls each test back. Every round trip flushes and clears the persistence context, so
 * values are really read back from PostgreSQL, not from Hibernate's in-memory cache.
 */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE) // our PostgreSQL, not an embedded one
class PersistenceIT {

    private static final Instant NOW = Instant.parse("2026-12-18T10:00:00Z");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static TestPki pki;

    @Autowired
    private AgencyRepository agencies;

    @Autowired
    private EnrollmentTokenRepository tokens;

    @Autowired
    private IssuedCertificateRepository certificates;

    @Autowired
    private EntityManager entityManager;

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
    }

    @BeforeAll
    static void createPki() {
        pki = TestPki.createdAt(NOW.minus(Duration.ofDays(30)));
    }

    @Test
    void agencyRoundTripsWithATimeOrderedIdAndAnInitialVersion() {
        UUID id = agencies.save(Agency.register("traffic-department", "Traffic Department", NOW))
                .id();
        clearCache();

        Agency loaded = agencies.findByCode("traffic-department").orElseThrow();

        assertThat(loaded.id()).isEqualTo(id);
        assertThat(id.version()).as("UUID version 7").isEqualTo(7);
        assertThat(loaded.displayName()).isEqualTo("Traffic Department");
        assertThat(loaded.status()).isEqualTo(AgencyStatus.ACTIVE);
        assertThat(loaded.createdAt()).isEqualTo(NOW);
        assertThat(loaded.version()).isZero();
    }

    @Test
    void savingAChangeIncrementsTheVersion() {
        Agency agency = agencies.saveAndFlush(Agency.register("civil-registry", "Civil Registry", NOW));

        agency.suspend();
        agencies.saveAndFlush(agency);
        clearCache();

        Agency loaded = agencies.findById(agency.id()).orElseThrow();
        assertThat(loaded.status()).isEqualTo(AgencyStatus.SUSPENDED);
        assertThat(loaded.version()).isEqualTo(1);
    }

    @Test
    void tokenIsFoundByTheHashOfWhatTheAgencyPresents() {
        UUID agency = agencies.save(Agency.register("revenue-service", "Revenue Service", NOW))
                .id();
        byte[] hash = sha256Sized(7);
        tokens.save(EnrollmentToken.issue(agency, hash, NOW, Duration.ofHours(4)));
        clearCache();

        EnrollmentToken loaded = tokens.findByTokenHash(hash.clone()).orElseThrow();

        assertThat(loaded.agencyId()).isEqualTo(agency);
        assertThat(loaded.expiresAt()).isEqualTo(NOW.plus(Duration.ofHours(4)));
        assertThat(loaded.usedAt()).isNull();
        assertThat(tokens.findByTokenHash(sha256Sized(8))).isEmpty();
    }

    @Test
    void issuedCertificateRoundTripsExactlyIncludingA128BitSerial() {
        UUID agency = agencies.save(Agency.register("business-registry", "Business Registry", NOW))
                .id();
        BigInteger largestSerial = BigInteger.TWO.pow(128).subtract(BigInteger.ONE);
        X509Certificate certificate = pki.endEntitySignedByRoot(newKeys(), largestSerial, NOW);
        certificates.save(IssuedCertificate.record(certificate, agency, NOW));
        clearCache();

        IssuedCertificate loaded = certificates.findById(largestSerial).orElseThrow();

        assertThat(loaded.certificate()).isEqualTo(certificate);
        assertThat(loaded.agencyId()).isEqualTo(agency);
        assertThat(loaded.notBefore()).isEqualTo(certificate.getNotBefore().toInstant());
        assertThat(certificates.existsByPublicKeySha256(IssuedCertificate.publicKeySha256(certificate.getPublicKey())))
                .isTrue();
    }

    @Test
    void certificatesOfAnAgencyComeNewestFirst() {
        UUID agency = agencies.save(Agency.register("traffic-department", "Traffic Department", NOW))
                .id();
        for (int day : new int[] {2, 0, 1}) {
            Instant notBefore = NOW.minus(Duration.ofDays(day));
            certificates.save(IssuedCertificate.record(
                    pki.endEntitySignedByRoot(newKeys(), BigInteger.valueOf(100 + day), notBefore), agency, NOW));
        }
        clearCache();

        assertThat(certificates.findByAgencyIdOrderByNotBeforeDesc(agency))
                .extracting(IssuedCertificate::serialNumber)
                .containsExactly(BigInteger.valueOf(100), BigInteger.valueOf(101), BigInteger.valueOf(102));
    }

    @Test
    void theSameKeyCannotBeCertifiedTwice() {
        UUID agency = agencies.save(Agency.register("traffic-department", "Traffic Department", NOW))
                .id();
        KeyPair reusedKey = newKeys();
        certificates.saveAndFlush(IssuedCertificate.record(pki.endEntitySignedByRoot(reusedKey), agency, NOW));

        assertThatThrownBy(() -> certificates.saveAndFlush(
                        IssuedCertificate.record(pki.endEntitySignedByRoot(reusedKey), agency, NOW)))
                .isInstanceOf(DataIntegrityViolationException.class)
                .rootCause()
                .hasMessageContaining("issued_certificate_public_key_unique");
    }

    @Test
    void aNewCertificateWithAnExistingSerialFailsInsteadOfOverwritingTheRecord() {
        // Without Persistable.isNew(), save() would MERGE: the second agency's certificate would silently replace
        // the first one's row.
        UUID first = agencies.save(Agency.register("civil-registry", "Civil Registry", NOW))
                .id();
        UUID second = agencies.save(Agency.register("revenue-service", "Revenue Service", NOW))
                .id();
        BigInteger serial = BigInteger.valueOf(4242);
        X509Certificate original = pki.endEntitySignedByRoot(newKeys(), serial, NOW);
        certificates.saveAndFlush(IssuedCertificate.record(original, first, NOW));
        // As if the second certificate arrived in another request: Hibernate's first-level cache no longer knows the
        // first one, so only the INSERT-vs-MERGE decision (Persistable.isNew) stands between us and an overwrite.
        clearCache();

        assertThatThrownBy(() -> certificates.saveAndFlush(
                        IssuedCertificate.record(pki.endEntitySignedByRoot(newKeys(), serial, NOW), second, NOW)))
                .isInstanceOf(DataIntegrityViolationException.class)
                .rootCause()
                .hasMessageContaining("issued_certificate_pkey");
    }

    private void clearCache() {
        entityManager.flush();
        entityManager.clear();
    }

    private static KeyPair newKeys() {
        return KeyPairs.generate(EcCurve.P256, RANDOM);
    }

    private static byte[] sha256Sized(int fill) {
        byte[] hash = new byte[32];
        java.util.Arrays.fill(hash, (byte) fill);
        return hash;
    }
}
