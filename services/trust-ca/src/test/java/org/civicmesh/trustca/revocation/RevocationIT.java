package org.civicmesh.trustca.revocation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TestIssuingCaToken;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.certificate.IssuedCertificateRepository;
import org.civicmesh.trustca.enrollment.EnrollmentRefusedException;
import org.civicmesh.trustca.enrollment.EnrollmentService;
import org.civicmesh.trustca.enrollment.RenewalRefusedException;
import org.civicmesh.trustca.enrollment.RenewalService;
import org.civicmesh.trustca.enrollment.SuspensionService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** What revoking and suspending do to an agency's certificates, with the real database and a real token. */
@SpringBootTest
class RevocationIT {

    private static final String AGENCY = "traffic-department";
    private static final String OPERATOR = "alice";
    private static final SecureRandom RANDOM = new SecureRandom();

    @Autowired
    private RevocationService revocation;

    @Autowired
    private SuspensionService suspension;

    @Autowired
    private EnrollmentService enrollment;

    @Autowired
    private RenewalService renewal;

    @Autowired
    private AgencyRepository agencies;

    @Autowired
    private IssuedCertificateRepository certificates;

    @Autowired
    private JdbcClient jdbc;

    private X509Certificate first;

    @DynamicPropertySource
    static void environment(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
        TestIssuingCaToken.register(registry);
    }

    @BeforeEach
    void enrollAnAgency() {
        agencies.save(Agency.register(AGENCY, "Traffic Department", Instant.now()));
        first = enroll();
    }

    @AfterEach
    void cleanUp() {
        jdbc.sql("TRUNCATE agency, certificate_revocation CASCADE").update();
    }

    // --- one certificate -------------------------------------------------------------------------------------------

    @Test
    void aRevokedCertificateCannotBeRenewed() {
        revoke(first, RevocationReason.CESSATION_OF_OPERATION);

        assertThatThrownBy(() -> renew(first)).isInstanceOf(RenewalRefusedException.class);
    }

    @Test
    void aCompromisedKeyTakesEverythingRenewedFromItButNothingElse() {
        X509Certificate second = renew(first);
        X509Certificate third = renew(second);
        X509Certificate separate = enroll();

        assertThat(revoke(second, RevocationReason.KEY_COMPROMISE))
                .containsExactlyInAnyOrder(second.getSerialNumber(), third.getSerialNumber());

        assertThat(isRevoked(first)).as("the certificate before it").isFalse();
        assertThat(isRevoked(separate)).as("one obtained with another token").isFalse();
    }

    @Test
    void anyOtherReasonLeavesTheRenewedCertificateWorking() {
        X509Certificate second = renew(first);

        assertThat(revoke(first, RevocationReason.SUPERSEDED)).containsExactly(first.getSerialNumber());

        assertThat(isRevoked(second)).isFalse();
    }

    @Test
    void revocationIsFinalExceptThatACompromiseMayBeDiscoveredLater() {
        X509Certificate second = renew(first);
        revoke(first, RevocationReason.SUPERSEDED);
        assertProblem(() -> revoke(first, RevocationReason.CESSATION_OF_OPERATION), "already revoked");

        revoke(first, RevocationReason.KEY_COMPROMISE);

        assertThat(revocation.find(first.getSerialNumber()).orElseThrow().reason())
                .isEqualTo(RevocationReason.KEY_COMPROMISE);
        assertThat(isRevoked(second)).isTrue();
        assertProblem(() -> revoke(first, RevocationReason.KEY_COMPROMISE), "already revoked");
    }

    @Test
    void anUnknownSerialNumberIsOnlyAcceptedWhenTheOperatorInsists() {
        BigInteger operatorsCertificate = new BigInteger("ABCDEF", 16);

        assertProblem(
                () -> revocation.revoke(operatorsCertificate, RevocationReason.KEY_COMPROMISE, false, OPERATOR),
                "No agency certificate has this serial number");
        assertThat(revocation.revoke(operatorsCertificate, RevocationReason.KEY_COMPROMISE, true, OPERATOR))
                .containsExactly(operatorsCertificate);
        assertThat(revocation.isRevoked(operatorsCertificate)).isTrue();
    }

    @Test
    void retryingAnEnrollmentDoesNotHandOutARevokedCertificate() {
        String token = enrollment.createToken(AGENCY).value();
        PKCS10CertificationRequest request = csr();
        revoke(enrollment.enroll(AGENCY, token, request), RevocationReason.KEY_COMPROMISE);

        assertThatThrownBy(() -> enrollment.enroll(AGENCY, token, request))
                .isInstanceOf(EnrollmentRefusedException.class);
    }

    // --- the whole agency ------------------------------------------------------------------------------------------

    @Test
    void suspendingAnAgencyEndsAllItsAccess() {
        X509Certificate second = renew(first);
        String unusedToken = enrollment.createToken(AGENCY).value();

        var suspended = suspension.suspend(AGENCY, RevocationReason.PRIVILEGE_WITHDRAWN, OPERATOR);

        assertThat(suspended.revoked()).containsExactlyInAnyOrder(first.getSerialNumber(), second.getSerialNumber());
        assertProblem(
                () -> suspension.suspend(AGENCY, RevocationReason.PRIVILEGE_WITHDRAWN, OPERATOR), "already suspended");

        suspension.reactivate(AGENCY);

        assertThatThrownBy(() -> renew(second)).as("still revoked").isInstanceOf(RenewalRefusedException.class);
        assertThatThrownBy(() -> enrollment.enroll(AGENCY, unusedToken, csr()))
                .as("the old token is gone")
                .isInstanceOf(EnrollmentRefusedException.class);
        assertThat(isRevoked(enroll())).as("a new token starts afresh").isFalse();
        assertProblem(() -> suspension.reactivate(AGENCY), "not suspended");
    }

    // --- concurrency (rule 5) --------------------------------------------------------------------------------------

    @RepeatedTest(10)
    void aRenewalRacingWithARevocationNeverSurvivesIt() throws Exception {
        race(() -> revoke(first, RevocationReason.KEY_COMPROMISE));
    }

    @RepeatedTest(10)
    void aRenewalRacingWithASuspensionNeverSurvivesIt() throws Exception {
        race(() -> suspension.suspend(AGENCY, RevocationReason.PRIVILEGE_WITHDRAWN, OPERATOR));
    }

    /** Whichever goes first, no unrevoked certificate may be left. */
    private void race(Callable<?> cutOff) throws Exception {
        CyclicBarrier start = new CyclicBarrier(5);
        Callable<Void> renewing = () -> {
            start.await(30, TimeUnit.SECONDS);
            try {
                renew(first);
            } catch (RenewalRefusedException tooLate) {
                // fine: the revocation went first
            }
            return null;
        };
        Callable<Void> cuttingOff = () -> {
            start.await(30, TimeUnit.SECONDS);
            cutOff.call();
            return null;
        };
        try (var pool = Executors.newFixedThreadPool(5)) {
            for (var result : pool.invokeAll(List.of(renewing, renewing, cuttingOff, renewing, renewing))) {
                result.get();
            }
        }
        assertThat(certificates.findAll())
                .allSatisfy(certificate -> assertThat(revocation.isRevoked(certificate.serialNumber()))
                        .isTrue());
    }

    // --- helpers -------------------------------------------------------------------------------------------------

    private X509Certificate enroll() {
        return enrollment.enroll(AGENCY, enrollment.createToken(AGENCY).value(), csr());
    }

    private X509Certificate renew(X509Certificate current) {
        return renewal.renew(current, csr());
    }

    private List<BigInteger> revoke(X509Certificate certificate, RevocationReason reason) {
        return revocation.revoke(certificate.getSerialNumber(), reason, false, OPERATOR);
    }

    private boolean isRevoked(X509Certificate certificate) {
        return revocation.isRevoked(certificate.getSerialNumber());
    }

    private static void assertProblem(Runnable call, String detail) {
        assertThatThrownBy(call::run)
                .isInstanceOfSatisfying(
                        ProblemException.class,
                        problem -> assertThat(problem.getBody().getDetail()).contains(detail));
    }

    private static PKCS10CertificationRequest csr() {
        KeyPair keys = KeyPairs.generate(EcCurve.P256, RANDOM);
        return CertificateRequests.create(keys, new X500Name("CN=ignored"), RANDOM);
    }
}
