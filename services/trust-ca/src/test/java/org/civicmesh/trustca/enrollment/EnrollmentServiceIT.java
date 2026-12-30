package org.civicmesh.trustca.enrollment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.InvalidCertificateRequestException;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TestIssuingCaToken;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.certificate.KeyAlreadyCertifiedException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Enrollment with the real database and the issuing CA key in a real token. Every call commits, as requests do. */
@SpringBootTest
class EnrollmentServiceIT {

    private static final String AGENCY = "traffic-department";
    private static final int THREADS = 8; // below the connection pool size, so all of them really overlap
    private static final SecureRandom RANDOM = new SecureRandom();

    @Autowired
    private EnrollmentService enrollment;

    @Autowired
    private AgencyRepository agencies;

    @Autowired
    private IssuingCa issuingCa;

    @Autowired
    private JdbcClient jdbc;

    @DynamicPropertySource
    static void environment(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
        TestIssuingCaToken.register(registry);
    }

    @BeforeEach
    void registerAgencies() {
        agencies.save(Agency.register(AGENCY, "Traffic Department", Instant.now()));
        agencies.save(Agency.register("civil-registry", "Civil Registry", Instant.now()));
    }

    @AfterEach
    void cleanUp() {
        jdbc.sql("TRUNCATE agency CASCADE").update();
    }

    @Test
    void aTokenAndACsrBuyACertificateForTheRegisteredAgency() throws Exception {
        KeyPair keys = newKeys();
        String token = enrollment.createToken(AGENCY).value();

        // The CSR asks for another agency's name: the CA must ignore it.
        X509Certificate certificate = enrollment.enroll(
                AGENCY, token, CertificateRequests.create(keys, new X500Name("CN=revenue-service"), RANDOM));

        certificate.verify(issuingCa.certificate().getPublicKey());
        assertThat(certificate.getPublicKey()).isEqualTo(keys.getPublic());
        assertThat(certificate.getSubjectX500Principal().getName()).startsWith("CN=traffic-department,");
        assertThat(issuedCertificates()).isEqualTo(1);
    }

    @Test
    void onlyTheHashOfATokenIsStoredAndItIsNeverPrinted() {
        NewEnrollmentToken token = enrollment.createToken(AGENCY);

        assertThat(token.value()).hasSize(43); // 256 bits in base64url
        assertThat(token.toString()).doesNotContain(token.value());
        assertThat(jdbc.sql("SELECT encode(token_hash, 'hex') = encode(sha256(:token), 'hex') FROM enrollment_token")
                        .param("token", token.value().getBytes())
                        .query(Boolean.class)
                        .single())
                .isTrue();
    }

    // --- one token, one certificate (rule 5) -------------------------------------------------------------------

    @Test
    void ofManyConcurrentRequestsWithOneTokenExactlyOneGetsACertificate() throws Exception {
        String token = enrollment.createToken(AGENCY).value();

        List<X509Certificate> issued = concurrently(() -> enrollment.enroll(AGENCY, token, csr(newKeys())));

        assertThat(issued).hasSize(1);
        assertThat(issuedCertificates()).isEqualTo(1);
    }

    @Test
    void concurrentRetriesOfTheSameRequestAllGetTheSameCertificate() throws Exception {
        String token = enrollment.createToken(AGENCY).value();
        PKCS10CertificationRequest request = csr(newKeys());

        List<X509Certificate> issued = concurrently(() -> enrollment.enroll(AGENCY, token, request));

        assertThat(issued).hasSize(THREADS);
        assertThat(issued).containsOnly(issued.getFirst());
        assertThat(issuedCertificates()).isEqualTo(1);
    }

    @Test
    void aUsedTokenIsRefusedForAnotherKey() {
        String token = enrollment.createToken(AGENCY).value();
        enrollment.enroll(AGENCY, token, csr(newKeys()));

        assertRefused(AGENCY, token, csr(newKeys()));
    }

    // --- refusals ------------------------------------------------------------------------------------------------

    @Test
    void anExpiredTokenIsRefusedEvenForARetry() {
        String unused = enrollment.createToken(AGENCY).value();
        String used = enrollment.createToken(AGENCY).value();
        PKCS10CertificationRequest request = csr(newKeys());
        enrollment.enroll(AGENCY, used, request);
        jdbc.sql("""
                        UPDATE enrollment_token SET created_at = created_at - interval '5 hours',
                            expires_at = expires_at - interval '5 hours', used_at = used_at - interval '5 hours'
                        """).update();

        assertRefused(AGENCY, unused, csr(newKeys()));
        assertRefused(AGENCY, used, request);
    }

    @Test
    void aTokenOnlyWorksForItsOwnAgency() {
        String token = enrollment.createToken(AGENCY).value();

        assertRefused("civil-registry", token, csr(newKeys()));
        assertRefused("no-such-agency", token, csr(newKeys()));
        assertRefused(AGENCY, "not-a-token", csr(newKeys()));
    }

    @Test
    void aSuspendedAgencyGetsNeitherTokenNorCertificate() {
        String token = enrollment.createToken(AGENCY).value();
        Agency agency = agencies.findByCode(AGENCY).orElseThrow();
        agency.suspend();
        agencies.save(agency);

        assertRefused(AGENCY, token, csr(newKeys()));
        assertThatThrownBy(() -> enrollment.createToken(AGENCY)).isInstanceOf(ProblemException.class);
    }

    @Test
    void aRejectedRequestDoesNotUseUpTheToken() {
        KeyPair certified = newKeys();
        enrollment.enroll(AGENCY, enrollment.createToken(AGENCY).value(), csr(certified));
        String token = enrollment.createToken(AGENCY).value();

        assertThatThrownBy(() -> enrollment.enroll(AGENCY, token, csr(certified)))
                .as("a key is certified only once")
                .isInstanceOf(KeyAlreadyCertifiedException.class);
        assertThatThrownBy(() -> enrollment.enroll(AGENCY, token, csr(KeyPairs.generate(EcCurve.P384, RANDOM))))
                .isInstanceOf(InvalidCertificateRequestException.class);

        assertThat(enrollment.enroll(AGENCY, token, csr(newKeys()))).isNotNull();
    }

    // --- helpers -------------------------------------------------------------------------------------------------

    private void assertRefused(String agency, String token, PKCS10CertificationRequest request) {
        assertThatThrownBy(() -> enrollment.enroll(agency, token, request))
                .isInstanceOf(EnrollmentRefusedException.class);
    }

    /** Runs the call in every thread at once; returns the successes, and fails on anything but a clean refusal. */
    private static List<X509Certificate> concurrently(Callable<X509Certificate> call) throws Exception {
        CyclicBarrier start = new CyclicBarrier(THREADS);
        Callable<Optional<X509Certificate>> attempt = () -> {
            start.await(30, TimeUnit.SECONDS);
            try {
                return Optional.of(call.call());
            } catch (EnrollmentRefusedException refused) {
                return Optional.empty();
            }
        };
        List<X509Certificate> successes = new ArrayList<>();
        try (var pool = Executors.newFixedThreadPool(THREADS)) {
            for (var result : pool.invokeAll(Collections.nCopies(THREADS, attempt))) {
                result.get().ifPresent(successes::add);
            }
        }
        return successes;
    }

    private long issuedCertificates() {
        return jdbc.sql("SELECT count(*) FROM issued_certificate")
                .query(Long.class)
                .single();
    }

    private static KeyPair newKeys() {
        return KeyPairs.generate(EcCurve.P256, RANDOM);
    }

    private static PKCS10CertificationRequest csr(KeyPair keys) {
        return CertificateRequests.create(keys, new X500Name("CN=ignored"), RANDOM);
    }
}
