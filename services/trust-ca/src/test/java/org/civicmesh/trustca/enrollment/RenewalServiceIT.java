package org.civicmesh.trustca.enrollment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.InvalidCertificateRequestException;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.PkiEndpoints;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TestIssuingCaToken;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.certificate.IssuedCertificate;
import org.civicmesh.trustca.certificate.IssuedCertificateRepository;
import org.civicmesh.trustca.certificate.KeyAlreadyCertifiedException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Renewal with the real database and the issuing CA key in a real token. */
@SpringBootTest
class RenewalServiceIT {

    private static final String AGENCY = "traffic-department";
    private static final int THREADS = 8; // below the connection pool size, so all of them really overlap
    private static final SecureRandom RANDOM = new SecureRandom();

    @Autowired
    private RenewalService renewal;

    @Autowired
    private EnrollmentService enrollment;

    @Autowired
    private AgencyRepository agencies;

    @Autowired
    private IssuedCertificateRepository certificates;

    @Autowired
    private IssuingCa issuingCa;

    @Autowired
    private JdbcClient jdbc;

    private X509Certificate current;

    @DynamicPropertySource
    static void environment(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
        TestIssuingCaToken.register(registry);
    }

    @BeforeEach
    void enrollAnAgency() {
        agencies.save(Agency.register(AGENCY, "Traffic Department", Instant.now()));
        current = enrollment.enroll(AGENCY, enrollment.createToken(AGENCY).value(), csr(newKeys()));
    }

    @AfterEach
    void cleanUp() {
        jdbc.sql("TRUNCATE agency CASCADE").update();
    }

    @Test
    void theCurrentCertificateBuysOneWithTheSameNameAndANewKey() {
        KeyPair newKeys = newKeys();

        X509Certificate renewed = renewal.renew(current, csr(newKeys));

        assertThat(renewed.getSubjectX500Principal()).isEqualTo(current.getSubjectX500Principal());
        assertThat(renewed.getPublicKey()).isEqualTo(newKeys.getPublic());
        assertThat(renewed.getSerialNumber()).isNotEqualTo(current.getSerialNumber());
        assertThat(certificates
                        .findById(renewed.getSerialNumber())
                        .orElseThrow()
                        .renewedFrom())
                .isEqualTo(current.getSerialNumber());
        // And so on, day after day.
        assertThat(renewal.renew(renewed, csr(newKeys()))).isNotNull();
    }

    @Test
    void concurrentRetriesOfOneRequestAllGetTheSameCertificate() throws Exception {
        PKCS10CertificationRequest request = csr(newKeys());
        CyclicBarrier start = new CyclicBarrier(THREADS);
        Callable<X509Certificate> attempt = () -> {
            start.await(30, TimeUnit.SECONDS);
            return renewal.renew(current, request);
        };

        try (var pool = Executors.newFixedThreadPool(THREADS)) {
            var results = pool.invokeAll(Collections.nCopies(THREADS, attempt));
            X509Certificate first = results.getFirst().get();
            for (var result : results) {
                assertThat(result.get()).isEqualTo(first);
            }
        }
        assertThat(certificates.count())
                .as("the first certificate and one renewal")
                .isEqualTo(2);
    }

    @Test
    void aKeyThatWasCertifiedBeforeIsRefused() {
        KeyPair reused = newKeys();
        X509Certificate renewed = renewal.renew(current, csr(reused));

        assertThatThrownBy(() -> renewal.renew(renewed, csr(reused)))
                .as("the certificate's own key")
                .isInstanceOf(KeyAlreadyCertifiedException.class);
    }

    @Test
    void anUnsuitableRequestIsRefused() {
        assertThatThrownBy(() -> renewal.renew(current, csr(KeyPairs.generate(EcCurve.P384, RANDOM))))
                .isInstanceOf(InvalidCertificateRequestException.class);
    }

    @Test
    void aSuspendedAgencyCannotRenew() {
        Agency agency = agencies.findByCode(AGENCY).orElseThrow();
        agency.suspend();
        agencies.save(agency);

        assertRefused(current);
    }

    @Test
    void anExpiredCertificateCannotBeRenewedEvenIfItsConnectionIsStillOpen() {
        X509Certificate expired = signedAt(Instant.now().minus(Duration.ofHours(25)));
        var agencyId = agencies.findByCode(AGENCY).orElseThrow().id();
        certificates.save(IssuedCertificate.record(expired, agencyId, Instant.now()));

        assertRefused(expired);
    }

    @Test
    void aCertificateMissingFromTheRegistryCannotBeRenewed() {
        assertRefused(signedAt(Instant.now()));
    }

    private void assertRefused(X509Certificate certificate) {
        assertThatThrownBy(() -> renewal.renew(certificate, csr(newKeys())))
                .isInstanceOf(RenewalRefusedException.class);
    }

    /** Signed by the real issuing CA, behind the registry's back. */
    private X509Certificate signedAt(Instant when) {
        return EndEntityCertificates.agency(
                issuingCa.certificate(),
                issuingCa.privateKey(),
                newKeys().getPublic(),
                AGENCY,
                PkiEndpoints.under(URI.create("http://pki.civicmesh.test")),
                when,
                RANDOM);
    }

    private static KeyPair newKeys() {
        return KeyPairs.generate(EcCurve.P256, RANDOM);
    }

    private static PKCS10CertificationRequest csr(KeyPair keys) {
        return CertificateRequests.create(keys, new X500Name("CN=ignored"), RANDOM);
    }
}
