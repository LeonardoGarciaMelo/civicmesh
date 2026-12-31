package org.civicmesh.trustca.publication;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.bouncycastle.asn1.x500.X500Name;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.RevocationLists;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TestIssuingCaToken;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.ca.TestPki;
import org.civicmesh.trustca.enrollment.EnrollmentService;
import org.civicmesh.trustca.revocation.RevocationReason;
import org.civicmesh.trustca.revocation.RevocationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The published CRL as a relying party uses it: downloaded over HTTP, judged by the JDK's certificate validator. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RevocationListIT {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final HttpClient http = HttpClient.newHttpClient();

    @Autowired
    private RevocationListPublisher publisher;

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

    private X509Certificate certificate;

    @TempDir
    static Path dir;

    @DynamicPropertySource
    static void environment(DynamicPropertyRegistry registry) throws Exception {
        Path rootCrl = rootCrl();
        registry.add("civicmesh.trust-ca.root-crl", rootCrl::toString);
        TestDatabase.register(registry);
        TestIssuingCaToken.register(registry);
    }

    @BeforeEach
    void enrollAnAgency() {
        agencies.save(Agency.register("traffic-department", "Traffic Department", Instant.now()));
        KeyPair keys = KeyPairs.generate(EcCurve.P256, RANDOM);
        String token = enrollment.createToken("traffic-department").value();
        certificate = enrollment.enroll(
                "traffic-department", token, CertificateRequests.create(keys, new X500Name("CN=ignored"), RANDOM));
        publisher.publishIfDue();
    }

    @AfterEach
    void cleanUp() {
        jdbc.sql("TRUNCATE agency, certificate_revocation CASCADE").update();
    }

    @Test
    void aRelyingPartyAcceptsTheCertificateUntilItIsRevoked() throws Exception {
        validate(certificate, download("/crl/issuing-ca.crl"));

        revoke();
        publisher.publishIfDue();

        assertThatThrownBy(() -> validate(certificate, download("/crl/issuing-ca.crl")))
                .isInstanceOfSatisfying(
                        CertPathValidatorException.class,
                        refused -> assertThat(refused.getReason()).isEqualTo(BasicReason.REVOKED));
    }

    @Test
    void signsANewListOnlyWhenSomethingChangedOrTheLastOneIsOld() {
        long first = number();
        publisher.publishIfDue();
        assertThat(number()).as("nothing changed").isEqualTo(first);

        revoke();
        publisher.publishIfDue();
        assertThat(number()).as("a revocation").isEqualTo(first + 1);

        jdbc.sql("UPDATE certificate_revocation_list SET signed_at = signed_at - interval '31 minutes'")
                .update();
        publisher.publishIfDue();
        assertThat(number()).as("old").isEqualTo(first + 2);
    }

    @Test
    void concurrentPublishersSignOneListBetweenThem() throws Exception {
        long before = number();
        revoke();
        Callable<Void> publish = () -> {
            publisher.publishIfDue();
            return null;
        };
        try (var pool = Executors.newFixedThreadPool(6)) {
            for (var result : pool.invokeAll(Collections.nCopies(6, publish))) {
                result.get();
            }
        }
        assertThat(number()).isEqualTo(before + 1);
    }

    @Test
    void aClientThatHasTheLatestListIsNotSentItAgain() throws Exception {
        var first = get("/crl/issuing-ca.crl");
        assertThat(first.headers().firstValue("Content-Type")).hasValue("application/pkix-crl");
        String modified = first.headers().firstValue("Last-Modified").orElseThrow();

        var second = http.send(
                HttpRequest.newBuilder(uri("/crl/issuing-ca.crl"))
                        .header("If-Modified-Since", modified)
                        .build(),
                HttpResponse.BodyHandlers.ofByteArray());

        assertThat(second.statusCode()).isEqualTo(304);
    }

    @Test
    void theIssuingCaCertificateIsPublishedNextToIt() throws Exception {
        var response = get("/ca/issuing-ca.crt");

        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/pkix-cert");
        assertThat(response.body()).isEqualTo(issuingCa.certificate().getEncoded());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "/",
                "/v1/agencies/x",
                "/.well-known/est/cacerts",
                "/.well-known/est/simplereenroll",
                "/actuator/health"
            })
    void nothingElseIsServedWithoutTls(String path) throws Exception {
        assertThat(get(path).statusCode()).isEqualTo(401);
    }

    /** What {@code ca-cli root-crl} creates at a ceremony. */
    private static Path rootCrl() throws Exception {
        TestPki pki = TestIssuingCaToken.pki();
        X509CRL crl = RevocationLists.sign(
                pki.root, pki.rootKeys.getPrivate(), 1, List.of(), Instant.now(), Duration.ofDays(365), RANDOM);
        return Files.writeString(dir.resolve("root-ca.crl"), RevocationLists.toPem(crl));
    }

    private void revoke() {
        revocation.revoke(certificate.getSerialNumber(), RevocationReason.KEY_COMPROMISE, false, "alice");
    }

    private X509CRL download(String path) throws Exception {
        var response = get(path);
        assertThat(response.statusCode()).isEqualTo(200);
        return (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(new ByteArrayInputStream(response.body()));
    }

    /** Checks the whole chain up to the root, the only certificate a relying party trusts beforehand. */
    private void validate(X509Certificate subject, X509CRL crl) throws Exception {
        PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(issuingCa.rootCertificate(), null)));
        parameters.setRevocationEnabled(true);
        parameters.addCertStore(CertStore.getInstance(
                "Collection", new CollectionCertStoreParameters(List.of(crl, download("/crl/root-ca.crl")))));
        CertPathValidator.getInstance("PKIX")
                .validate(
                        CertificateFactory.getInstance("X.509")
                                .generateCertPath(List.of(subject, issuingCa.certificate())),
                        parameters);
    }

    private long number() {
        return jdbc.sql("SELECT crl_number FROM certificate_revocation_list")
                .query(Long.class)
                .single();
    }

    private HttpResponse<byte[]> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(uri(path)).build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private URI uri(String path) {
        var connectors = ((TomcatWebServer) context.getWebServer())
                .getTomcat()
                .getService()
                .findConnectors();
        for (var connector : connectors) {
            if (!connector.getSecure()) {
                return URI.create("http://localhost:" + connector.getLocalPort() + path);
            }
        }
        throw new AssertionError("no plain HTTP port");
    }
}
