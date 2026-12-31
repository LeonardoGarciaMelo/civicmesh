package org.civicmesh.trustca.publication;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.OCSPReqBuilder;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.PkiEndpoints;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TestHttps;
import org.civicmesh.trustca.TestIssuingCaToken;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.enrollment.EnrollmentService;
import org.civicmesh.trustca.revocation.RevocationReason;
import org.civicmesh.trustca.revocation.RevocationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The OCSP responder, questioned over HTTP by the JDK's own certificate validator, as agencies will do. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class OcspIT {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final HttpClient http = HttpClient.newHttpClient();

    @Autowired
    private OcspService ocsp;

    @Autowired
    private RevocationService revocation;

    @Autowired
    private EnrollmentService enrollment;

    @Autowired
    private AgencyRepository agencies;

    @Autowired
    private IssuingCa issuingCa;

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private ServletWebServerApplicationContext context;

    @LocalServerPort
    private int httpsPort;

    private X509Certificate certificate;

    @DynamicPropertySource
    static void environment(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
        TestIssuingCaToken.register(registry);
    }

    @BeforeEach
    void enrollAnAgency() {
        agencies.save(Agency.register("traffic-department", "Traffic Department", Instant.now()));
        certificate = enroll();
    }

    @AfterEach
    void cleanUp() {
        jdbc.sql("TRUNCATE agency, certificate_revocation CASCADE").update();
    }

    @Test
    void aRelyingPartyLearnsOfARevocationAtOnce() throws Exception {
        validate(certificate);

        revocation.revoke(certificate.getSerialNumber(), RevocationReason.KEY_COMPROMISE, false, "alice");

        assertRefused(certificate, BasicReason.REVOKED);
    }

    @Test
    void aCertificateWeHaveNoRecordOfIsNotVouchedFor() {
        X509Certificate unrecorded = EndEntityCertificates.agency(
                issuingCa.certificate(),
                issuingCa.privateKey(),
                KeyPairs.generate(EcCurve.P256, RANDOM).getPublic(),
                "traffic-department",
                PkiEndpoints.under(URI.create("http://pki.civicmesh.test")),
                Instant.now(),
                RANDOM);

        assertRefused(unrecorded, BasicReason.UNDETERMINED_REVOCATION_STATUS);
    }

    @Test
    void bothWaysOfAskingWorkIncludingAnAddressWithEncodedSlashes() throws Exception {
        byte[] request;
        String base64;
        do { // serial numbers are random: enroll until the request has a slash in it
            request = request(enroll());
            base64 = Base64.getEncoder().encodeToString(request);
        } while (!base64.contains("/"));

        var get = send(HttpRequest.newBuilder(uri("/ocsp/" + URLEncoder.encode(base64, StandardCharsets.UTF_8))));
        var post = send(post(request));

        for (var response : List.of(get, post)) {
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.headers().firstValue("Content-Type")).hasValue("application/ocsp-response");
            assertThat(new OCSPResp(response.body()).getStatus()).isEqualTo(OCSPResp.SUCCESSFUL);
        }
    }

    @Test
    void garbageGetsTheProtocolsOwnError() throws Exception {
        for (var request : List.of(
                post(new byte[] {1, 2, 3}), post(new byte[5000]), HttpRequest.newBuilder(uri("/ocsp/not-base64!")))) {
            assertThat(new OCSPResp(send(request).body()).getStatus()).isEqualTo(OCSPResp.MALFORMED_REQUEST);
        }
    }

    /** The exception to the URL rules made for OCSP must not open a way around the access rules. */
    @Test
    void encodedSlashesDoNotLeadAnywhereElse() throws Exception {
        // Whatever follows /ocsp/ is only ever read as an OCSP request.
        var climbing = send(HttpRequest.newBuilder(uri("/ocsp/..%2Fv1%2Fagencies")));
        assertThat(new OCSPResp(climbing.body()).getStatus()).isEqualTo(OCSPResp.MALFORMED_REQUEST);

        // Elsewhere the firewall refuses them. The error page is denied like everything else, hence 401.
        assertThat(send(HttpRequest.newBuilder(uri("/crl%2Fissuing-ca.crl"))).statusCode())
                .isEqualTo(401);
        try (var https = TestHttps.anonymous(TestIssuingCaToken.pki().root)) {
            var overTls = https.send(
                    HttpRequest.newBuilder(URI.create("https://localhost:" + httpsPort + "/ocsp/a%2Fb"))
                            .build(),
                    HttpResponse.BodyHandlers.discarding());
            assertThat(overTls.statusCode()).isGreaterThanOrEqualTo(400);
        }
    }

    @Test
    void theRespondersCertificateIsDueForRenewalAfterTwoThirdsOfItsDay() {
        Instant now = Instant.now();

        assertThat(ocsp.isDue(now.plus(Duration.ofHours(15)))).isFalse();
        assertThat(ocsp.isDue(now.plus(Duration.ofHours(16).plusMinutes(1)))).isTrue();
    }

    private X509Certificate enroll() {
        KeyPair keys = KeyPairs.generate(EcCurve.P256, RANDOM);
        String token = enrollment.createToken("traffic-department").value();
        return enrollment.enroll(
                "traffic-department", token, CertificateRequests.create(keys, new X500Name("CN=ignored"), RANDOM));
    }

    private void assertRefused(X509Certificate subject, CertPathValidatorException.Reason reason) {
        assertThatThrownBy(() -> validate(subject))
                .isInstanceOfSatisfying(
                        CertPathValidatorException.class,
                        refused -> assertThat(refused.getReason()).isEqualTo(reason));
    }

    private void validate(X509Certificate subject) throws Exception {
        CertPathValidator validator = CertPathValidator.getInstance("PKIX");
        PKIXRevocationChecker checker = (PKIXRevocationChecker) validator.getRevocationChecker();
        checker.setOcspResponder(uri("/ocsp")); // the certificate says pki.civicmesh.test, which does not resolve here
        checker.setOptions(Set.of(
                PKIXRevocationChecker.Option.NO_FALLBACK, // OCSP or nothing
                PKIXRevocationChecker.Option.ONLY_END_ENTITY)); // the issuing CA is covered by the root's CRL
        PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(issuingCa.rootCertificate(), null)));
        parameters.addCertPathChecker(checker);
        validator.validate(
                CertificateFactory.getInstance("X.509").generateCertPath(List.of(subject, issuingCa.certificate())),
                parameters);
    }

    private byte[] request(X509Certificate subject) throws Exception {
        var digests = new JcaDigestCalculatorProviderBuilder().build();
        return new OCSPReqBuilder()
                .addRequest(new CertificateID(
                        digests.get(CertificateID.HASH_SHA1),
                        new JcaX509CertificateHolder(issuingCa.certificate()),
                        subject.getSerialNumber()))
                .build()
                .getEncoded();
    }

    private HttpRequest.Builder post(byte[] request) {
        return HttpRequest.newBuilder(uri("/ocsp"))
                .header("Content-Type", "application/ocsp-request")
                .POST(BodyPublishers.ofByteArray(request));
    }

    private HttpResponse<byte[]> send(HttpRequest.Builder request) throws Exception {
        return http.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private URI uri(String path) {
        return PlainHttpPort.uri(context, path);
    }
}
