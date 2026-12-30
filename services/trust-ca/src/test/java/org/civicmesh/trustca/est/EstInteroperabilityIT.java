package org.civicmesh.trustca.est;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.DistinguishedNames;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TestIssuingCaToken;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.enrollment.EnrollmentService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.Testcontainers;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * Enrolls with GlobalSign's EST client, which knows nothing about CivicMesh. Our other tests could share a
 * misunderstanding of RFC 7030 with our code; this one cannot.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class EstInteroperabilityIT {

    private static final String AGENCY = "traffic-department";
    /** The name under which Testcontainers makes this machine reachable from a container. */
    private static final String HOST = "host.testcontainers.internal";

    @LocalServerPort
    private int port;

    @Autowired
    private EnrollmentService enrollment;

    @Autowired
    private AgencyRepository agencies;

    @Autowired
    private IssuingCa issuingCa;

    @Autowired
    private JdbcClient jdbc;

    private final KeyPair keys = KeyPairs.generate(EcCurve.P256, new SecureRandom());
    private GenericContainer<?> client;

    @DynamicPropertySource
    static void environment(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
        TestIssuingCaToken.register(registry);
        // The client checks the server's name, as it should: the HTTPS certificate must contain it.
        registry.add("civicmesh.trust-ca.server-names", () -> HOST);
    }

    @BeforeEach
    void startClient() {
        agencies.save(Agency.register(AGENCY, "Traffic Department", Instant.now()));
        Testcontainers.exposeHostPorts(port);
        client = new GenericContainer<>(new ImageFromDockerfile("civicmesh-test/estclient", false)
                        .withFileFromPath(".", Path.of("src/test/docker/estclient")))
                .withCopyToContainer(
                        Transferable.of(CertificateEncoding.toPem(TestIssuingCaToken.pki().root)), "/est/root.pem")
                .withCopyToContainer(Transferable.of(privateKeyPem()), "/est/agency.key");
        client.start();
    }

    @AfterEach
    void cleanUp() {
        client.stop();
        jdbc.sql("TRUNCATE agency CASCADE").update();
    }

    @Test
    void downloadsTheCaCertificates() throws Exception {
        ExecResult result = estclient("cacerts");

        assertThat(result.getExitCode()).as(result.getStderr()).isZero();
        assertThat(certificates(result)).containsExactlyInAnyOrderElementsOf(issuingCa.chain());
    }

    @Test
    void enrollsWithTheTokenAndGetsACertificateForItsKey() throws Exception {
        ExecResult result = enroll(enrollment.createToken(AGENCY).value());

        assertThat(result.getExitCode()).as(result.getStderr()).isZero();
        List<X509Certificate> issued = certificates(result);
        assertThat(issued).hasSize(1);
        assertThat(issued.getFirst().getPublicKey()).isEqualTo(keys.getPublic());
        issued.getFirst().verify(issuingCa.certificate().getPublicKey());
    }

    @Test
    void understandsARefusal() throws Exception {
        ExecResult result = enroll("not-the-token");

        assertThat(result.getExitCode()).isNotZero();
        // The client shows the operator our plain-text explanation, not just a status code.
        assertThat(result.getStderr()).contains("a valid agency code and enrollment token is required");
    }

    @Test
    void asksWhichAttributesTheRequestNeeds() throws Exception {
        ExecResult result = estclient("csrattrs");

        assertThat(result.getExitCode()).as(result.getStderr()).isZero();
        assertThat(result.getStdout())
                .contains("1.2.840.10045.2.1") // elliptic curve key
                .contains("1.2.840.10045.3.1.7") // on P-256
                .contains("1.2.840.10045.4.3.2"); // signing with ECDSA and SHA-256
    }

    @Test
    void renewsWithItsCertificateAndANewKey() throws Exception {
        X509Certificate current =
                certificates(enroll(enrollment.createToken(AGENCY).value())).getFirst();
        copy(CertificateEncoding.toPem(current) + CertificateEncoding.toPem(issuingCa.certificate()), "/est/chain.pem");
        KeyPair newKeys = KeyPairs.generate(EcCurve.P256, new SecureRandom());
        // The client copies the subject from the certificate only when it reuses the key, so the request is made here.
        copy(
                CertificateRequests.toPem(
                        CertificateRequests.create(newKeys, DistinguishedNames.agency(AGENCY), new SecureRandom())),
                "/est/new.csr");

        ExecResult renewed =
                estclient("reenroll", "-certs", "/est/chain.pem", "-key", "/est/agency.key", "-csr", "/est/new.csr");
        // Without a request of its own, the client asks for the same key again, which CivicMesh does not allow.
        ExecResult sameKey = estclient("reenroll", "-certs", "/est/chain.pem", "-key", "/est/agency.key");

        assertThat(renewed.getExitCode()).as(renewed.getStderr()).isZero();
        assertThat(certificates(renewed).getFirst().getPublicKey()).isEqualTo(newKeys.getPublic());
        assertThat(sameKey.getExitCode()).isNotZero();
        assertThat(sameKey.getStderr()).contains("Generate a new key pair");
    }

    private void copy(String content, String path) {
        client.copyFileToContainer(Transferable.of(content), path);
    }

    private ExecResult enroll(String token) throws Exception {
        return estclient("enroll", "-user", AGENCY, "-pass", token, "-key", "/est/agency.key", "-cn", AGENCY);
    }

    private ExecResult estclient(String command, String... options) throws Exception {
        List<String> line = new ArrayList<>(
                List.of("estclient", command, "-server", HOST + ":" + port, "-explicit", "/est/root.pem"));
        line.addAll(List.of(options));
        return client.execInContainer(line.toArray(String[]::new));
    }

    private String privateKeyPem() {
        return "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(keys.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n";
    }

    private static List<X509Certificate> certificates(ExecResult result) throws Exception {
        return CertificateFactory.getInstance("X.509")
                .generateCertificates(
                        new ByteArrayInputStream(result.getStdout().getBytes(StandardCharsets.UTF_8)))
                .stream()
                .map(X509Certificate.class::cast)
                .toList();
    }
}
