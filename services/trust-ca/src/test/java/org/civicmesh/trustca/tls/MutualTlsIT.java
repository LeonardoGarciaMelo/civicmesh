package org.civicmesh.trustca.tls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.PkiEndpoints;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TestHttps;
import org.civicmesh.trustca.TestIssuingCaToken;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.ca.TestPki;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Who gets in, over real TLS connections. Clients trust only the root, as real ones will. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(MutualTlsIT.WhoAmIController.class)
class MutualTlsIT {

    private static final X509Certificate ROOT = TestIssuingCaToken.pki().root;
    private static final PkiEndpoints ENDPOINTS = PkiEndpoints.under(URI.create("http://pki.civicmesh.test"));
    private static final SecureRandom RANDOM = new SecureRandom();

    private final KeyPair clientKeys = KeyPairs.generate(EcCurve.P256, RANDOM);

    @LocalServerPort
    private int port;

    @Autowired
    private IssuingCa issuingCa;

    @Autowired
    private ServerCertificate serverCertificate;

    @DynamicPropertySource
    static void environment(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
        TestIssuingCaToken.register(registry);
    }

    @Test
    void anOperatorCertificateOpensTheManagementApi() throws Exception {
        HttpResponse<String> response = get(presenting(operator(Instant.now())));

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("alice");
    }

    @Test
    void anAgencyCertificateIsRecognisedButNotAllowed() throws Exception {
        X509Certificate agency = EndEntityCertificates.agency(
                issuingCa.certificate(),
                issuingCa.privateKey(),
                clientKeys.getPublic(),
                "traffic-department",
                ENDPOINTS,
                Instant.now(),
                RANDOM);

        HttpResponse<String> response = get(presenting(agency));

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("/access-denied");
    }

    @Test
    void withoutACertificateTheConnectionWorksButTheApiIsClosed() throws Exception {
        HttpResponse<String> response = get(TestHttps.anonymous(ROOT));

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).contains("/unauthenticated");
    }

    @Test
    void anExpiredOperatorCertificateCannotEvenConnect() {
        X509Certificate expired = operator(Instant.now().minus(Duration.ofDays(8)));

        assertThatThrownBy(() -> get(presenting(expired))).isInstanceOf(IOException.class);
    }

    @Test
    void anOperatorCertificateFromAnImpostorCaCannotConnect() {
        // Same names all the way up, different keys.
        TestPki impostor = TestPki.createdAt(Instant.now().minus(Duration.ofDays(1)));
        X509Certificate forged = EndEntityCertificates.operator(
                impostor.issuing,
                impostor.issuingKeys.getPrivate(),
                clientKeys.getPublic(),
                "alice",
                ENDPOINTS,
                Instant.now(),
                RANDOM);

        assertThatThrownBy(
                        () -> get(TestHttps.withCertificate(ROOT, clientKeys.getPrivate(), forged, impostor.issuing)))
                .isInstanceOf(IOException.class);
    }

    @Test
    void tls12IsRefused() {
        HttpClient old = TestHttps.client(TestHttps.context(ROOT, null), "TLSv1.2");

        assertThatThrownBy(() -> get(old)).isInstanceOf(IOException.class);
    }

    @Test
    void aRenewedServerCertificateIsServedWithoutARestart() throws Exception {
        X509Certificate before = servedCertificate();

        serverCertificate.renew();

        X509Certificate after = servedCertificate();
        assertThat(after.getSerialNumber()).isNotEqualTo(before.getSerialNumber());
        assertThat(after.getPublicKey()).as("a new key every time").isNotEqualTo(before.getPublicKey());
    }

    @Test
    void theServerCertificateIsDueForRenewalAfterTwoThirdsOfItsDay() {
        Instant now = Instant.now();

        assertThat(serverCertificate.isDue(now.plus(Duration.ofHours(15)))).isFalse();
        assertThat(serverCertificate.isDue(now.plus(Duration.ofHours(16).plusMinutes(1))))
                .isTrue();
    }

    private X509Certificate operator(Instant issuedAt) {
        return EndEntityCertificates.operator(
                issuingCa.certificate(),
                issuingCa.privateKey(),
                clientKeys.getPublic(),
                "alice",
                ENDPOINTS,
                issuedAt,
                RANDOM);
    }

    private HttpClient presenting(X509Certificate certificate) {
        return TestHttps.withCertificate(ROOT, clientKeys.getPrivate(), certificate, issuingCa.certificate());
    }

    private X509Certificate servedCertificate() throws Exception {
        return (X509Certificate)
                get(TestHttps.anonymous(ROOT)).sslSession().orElseThrow().getPeerCertificates()[0];
    }

    private HttpResponse<String> get(HttpClient client) throws Exception {
        return client.send(
                HttpRequest.newBuilder(URI.create("https://localhost:" + port + "/v1/whoami"))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @RestController
    static class WhoAmIController {

        @GetMapping("/v1/whoami")
        String name(java.security.Principal caller) {
            return caller.getName();
        }
    }
}
