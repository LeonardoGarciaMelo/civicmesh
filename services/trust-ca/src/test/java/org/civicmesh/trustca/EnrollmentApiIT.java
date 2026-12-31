package org.civicmesh.trustca;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Executors;
import org.bouncycastle.asn1.x500.X500Name;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.PkiEndpoints;
import org.civicmesh.trustca.ca.IssuingCa;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Onboarding an agency through the real HTTPS endpoints: the operator's API, then EST as the agency. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class EnrollmentApiIT {

    private static final String AGENCIES = "/v1/agencies";
    private static final String TOKENS = "/v1/agencies/traffic-department/enrollment-tokens";
    private static final String ENROLL = "/.well-known/est/simpleenroll";
    private static final String AGENCY = """
            {"code": "traffic-department", "displayName": "Traffic Department"}""";
    private static final X509Certificate ROOT = TestIssuingCaToken.pki().root;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final JsonMapper json = JsonMapper.builder().build();
    private final HttpClient agency = TestHttps.anonymous(ROOT);
    private HttpClient operator;
    private X509Certificate operatorCertificate;

    @LocalServerPort
    private int port;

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
    void connectAsOperator() {
        KeyPair keys = newKeys();
        X509Certificate badge = EndEntityCertificates.operator(
                issuingCa.certificate(),
                issuingCa.privateKey(),
                keys.getPublic(),
                "alice",
                PkiEndpoints.under(URI.create("http://pki.civicmesh.test")),
                Instant.now(),
                RANDOM);
        operatorCertificate = badge;
        operator = TestHttps.withCertificate(ROOT, keys.getPrivate(), badge, issuingCa.certificate());
    }

    @AfterEach
    void cleanUp() {
        jdbc.sql("TRUNCATE agency, idempotency_record, certificate_revocation CASCADE")
                .update();
    }

    // --- the whole story -----------------------------------------------------------------------------------------

    @Test
    void anAgencyGoesFromRegistrationToAWorkingCertificate() throws Exception {
        HttpResponse<String> registered = post(operator, AGENCIES, AGENCY);
        assertThat(registered.statusCode()).isEqualTo(201);
        String location = registered.headers().firstValue("Location").orElseThrow();
        assertThat(field(send(operator, request(location).GET()), "status")).isEqualTo("ACTIVE");
        String token = field(post(operator, TOKENS, ""), "token");

        KeyPair keys = newKeys();
        HttpResponse<String> enrolled = enroll("traffic-department", token, csr(keys));

        assertThat(enrolled.statusCode()).as(enrolled.body()).isEqualTo(200);
        assertThat(enrolled.headers().firstValue("Content-Type"))
                .hasValue("application/pkcs7-mime; smime-type=certs-only");
        List<X509Certificate> issued = certificates(enrolled);
        assertThat(issued).hasSize(1);
        assertThat(issued.getFirst().getPublicKey()).isEqualTo(keys.getPublic());
        // The certificate works: trust-ca recognises the agency over mTLS, and keeps it out of the operators' API.
        HttpClient withNewCertificate =
                TestHttps.withCertificate(ROOT, keys.getPrivate(), issued.getFirst(), issuingCa.certificate());
        assertThat(send(withNewCertificate, request(AGENCIES + "/x").GET()).statusCode())
                .isEqualTo(403);
    }

    @Test
    void anyoneCanDownloadTheCaCertificates() throws Exception {
        HttpResponse<String> response =
                send(agency, request("/.well-known/est/cacerts").GET());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Content-Transfer-Encoding")).hasValue("base64");
        assertThat(certificates(response)).containsExactlyInAnyOrder(issuingCa.certificate(), ROOT);
    }

    // --- management API ------------------------------------------------------------------------------------------

    @Test
    void invalidAndDuplicateAgenciesAreRefused() throws Exception {
        assertProblem(
                post(operator, AGENCIES, "{\"code\": \"Not Valid\", \"displayName\": \"\"}"), 400, "validation-failed");
        post(operator, AGENCIES, AGENCY);
        assertProblem(post(operator, AGENCIES, AGENCY), 409, "agency-already-exists");
        assertProblem(post(operator, "/v1/agencies/nobody/enrollment-tokens", ""), 404, "not-found");
    }

    @Test
    void aBrowserRequestFromAnotherSiteIsRefusedEvenWithTheOperatorsCertificate() throws Exception {
        var forged = request(AGENCIES)
                .header("Content-Type", "application/json")
                .header("Sec-Fetch-Site", "cross-site")
                .POST(BodyPublishers.ofString(AGENCY));

        assertProblem(send(operator, forged), 403, "access-denied");
    }

    // --- Idempotency-Key (rule 4) ----------------------------------------------------------------------------------

    @Test
    void repeatingARegistrationGivesTheSameAnswerOnce() throws Exception {
        HttpResponse<String> first = post(operator, AGENCIES, AGENCY, "key-1");
        HttpResponse<String> second = post(operator, AGENCIES, AGENCY, "key-1");

        assertThat(second.statusCode()).isEqualTo(201);
        assertThat(json.readTree(second.body())).isEqualTo(json.readTree(first.body()));
        assertThat(count("agency")).isEqualTo(1);
    }

    @Test
    void concurrentDuplicatesAllSucceedButRegisterOneAgency() throws Exception {
        try (var pool = Executors.newFixedThreadPool(6)) {
            var results = pool.invokeAll(Collections.nCopies(
                    6, () -> post(operator, AGENCIES, AGENCY, "key-1").statusCode()));
            for (var result : results) {
                assertThat(result.get()).isEqualTo(201);
            }
        }
        assertThat(count("agency")).isEqualTo(1);
    }

    @Test
    void aKeyCannotBeReusedForSomethingElseAndAFailureDoesNotUseItUp() throws Exception {
        post(operator, AGENCIES, AGENCY);
        assertThat(post(operator, AGENCIES, AGENCY, "key-1").statusCode()).isEqualTo(409);

        String other = AGENCY.replace("traffic-department", "civil-registry");
        assertThat(post(operator, AGENCIES, other, "key-1").statusCode()).isEqualTo(201);
        assertProblem(post(operator, AGENCIES, other.replace("civil", "land"), "key-1"), 422, "idempotency-key-reused");
        assertProblem(post(operator, AGENCIES, other, "has space"), 400, "idempotency-key-invalid");
    }

    @Test
    void aTokenIsShownOnceAndNeverStored() throws Exception {
        post(operator, AGENCIES, AGENCY);
        String token = field(post(operator, TOKENS, "", "key-1"), "token");

        assertProblem(post(operator, TOKENS, "", "key-1"), 409, "secret-already-shown");
        assertThat(count("enrollment_token")).isEqualTo(1);
        assertThat(jdbc.sql("SELECT row_to_json(r)::text FROM idempotency_record r")
                        .query(String.class)
                        .single())
                .doesNotContain(token)
                .contains("\"response\":null");
    }

    // --- EST refusals, in plain text (RFC 7030 §4.2.3) -------------------------------------------------------------

    @Test
    void enrollmentRequiresAValidCodeAndToken() throws Exception {
        String token = registerAndCreateToken();

        HttpResponse<String> noCredentials = send(
                agency,
                request(ENROLL).header("Content-Type", "application/pkcs10").POST(BodyPublishers.ofString("x")));
        assertThat(noCredentials.statusCode()).isEqualTo(401);
        assertThat(noCredentials.headers().firstValue("WWW-Authenticate").orElseThrow())
                .startsWith("Basic");
        assertPlainText(noCredentials);
        assertThat(enroll("traffic-department", "wrong", csr(newKeys())).statusCode())
                .isEqualTo(401);
        // A token only works for its own agency, even when the other one exists.
        post(operator, AGENCIES, AGENCY.replace("traffic-department", "civil-registry"));
        assertThat(enroll("civil-registry", token, csr(newKeys())).statusCode()).isEqualTo(401);
    }

    @Test
    void aRetryGetsTheSameCertificateButAnotherKeyIsRefused() throws Exception {
        String token = registerAndCreateToken();
        String csr = csr(newKeys());

        List<X509Certificate> first = certificates(enroll("traffic-department", token, csr));
        List<X509Certificate> retry = certificates(enroll("traffic-department", token, csr));
        HttpResponse<String> otherKey = enroll("traffic-department", token, csr(newKeys()));

        assertThat(retry).isEqualTo(first);
        assertThat(otherKey.statusCode()).isEqualTo(403);
        assertPlainText(otherKey);
    }

    @Test
    void unusableRequestsAreExplainedAndDoNotUseUpTheToken() throws Exception {
        String token = registerAndCreateToken();
        KeyPair wrongCurve = KeyPairs.generate(EcCurve.P384, RANDOM);

        HttpResponse<String> garbage = enroll("traffic-department", token, "not a CSR");
        assertThat(garbage.statusCode()).isEqualTo(400);
        assertPlainText(garbage);
        assertThat(enroll("traffic-department", token, csr(wrongCurve)).body()).contains("secp256r1");
        assertThat(enroll("traffic-department", token, "A".repeat(20_000)).statusCode())
                .isEqualTo(413);

        assertThat(enroll("traffic-department", token, csr(newKeys())).statusCode())
                .isEqualTo(200);
    }

    // --- renewal (RFC 7030 §4.2.2) -----------------------------------------------------------------------------------

    @Test
    void anAgencyRenewsWithItsCertificateAndNothingElse() throws Exception {
        String token = registerAndCreateToken();
        KeyPair keys = newKeys();
        X509Certificate current =
                certificates(enroll("traffic-department", token, csr(keys))).getFirst();
        HttpClient withCertificate =
                TestHttps.withCertificate(ROOT, keys.getPrivate(), current, issuingCa.certificate());
        KeyPair newKeys = newKeys();

        HttpResponse<String> renewed = send(withCertificate, renewal(csr(newKeys)));

        assertThat(renewed.statusCode()).as(renewed.body()).isEqualTo(200);
        assertThat(certificates(renewed).getFirst().getPublicKey()).isEqualTo(newKeys.getPublic());
        HttpResponse<String> sameKey = send(withCertificate, renewal(csr(keys)));
        assertThat(sameKey.statusCode()).isEqualTo(409);
        assertThat(sameKey.body()).contains("Generate a new key pair");

        for (HttpClient other : List.of(agency, operator)) {
            HttpResponse<String> refused = send(other, renewal(csr(newKeys())));
            assertThat(refused.statusCode()).isEqualTo(403);
            assertPlainText(refused);
        }
        String secondToken = field(post(operator, TOKENS, ""), "token");
        assertThat(send(agency, basic(renewal(csr(newKeys())), "traffic-department", secondToken))
                        .statusCode())
                .as("a token is for the first certificate only")
                .isEqualTo(403);
        assertThat(send(withCertificate, basic(est(ENROLL, csr(newKeys())), "traffic-department", secondToken))
                        .statusCode())
                .as("a token still works while a certificate is presented")
                .isEqualTo(200);
    }

    // --- revocation (ADR-0016) -------------------------------------------------------------------------------------

    @Test
    void anOperatorFindsAndRevokesACertificateWhichStopsWorkingAtOnce() throws Exception {
        String token = registerAndCreateToken();
        KeyPair keys = newKeys();
        X509Certificate issued =
                certificates(enroll("traffic-department", token, csr(keys))).getFirst();
        HttpClient withCertificate =
                TestHttps.withCertificate(ROOT, keys.getPrivate(), issued, issuingCa.certificate());
        assertThat(send(withCertificate, renewal(csr(newKeys()))).statusCode()).isEqualTo(200);

        JsonNode listed = json.readTree(send(
                        operator,
                        request(AGENCIES + "/traffic-department/certificates").GET())
                .body());
        String serial = listed.get(1).get("serialNumber").asString();
        assertThat(serial).isEqualToIgnoringCase(issued.getSerialNumber().toString(16));
        assertThat(listed.get(0).get("renewedFrom").asString()).isEqualTo(serial);

        String path = "/v1/certificates/" + serial + "/revocation";
        HttpResponse<String> revoked = post(operator, path, "{\"reason\": \"KEY_COMPROMISE\"}", "key-1");

        assertThat(revoked.statusCode()).as(revoked.body()).isEqualTo(200);
        assertThat(json.readTree(revoked.body()).get("serialNumbers").size()).isEqualTo(2);
        assertThat(post(operator, path, "{\"reason\": \"KEY_COMPROMISE\"}", "key-1")
                        .body())
                .isEqualTo(revoked.body());
        assertProblem(post(operator, path, "{\"reason\": \"KEY_COMPROMISE\"}"), 409, "certificate-already-revoked");
        // The same, still open, connection.
        assertThat(send(withCertificate, renewal(csr(newKeys()))).statusCode()).isEqualTo(403);
    }

    @Test
    void aRevokedOperatorIsLockedOutAtOnce() throws Exception {
        String path =
                "/v1/certificates/" + operatorCertificate.getSerialNumber().toString(16) + "/revocation";
        assertProblem(post(operator, path, "{\"reason\": \"KEY_COMPROMISE\"}"), 404, "not-found");

        assertThat(post(operator, path, "{\"reason\": \"KEY_COMPROMISE\", \"unrecorded\": true}")
                        .statusCode())
                .isEqualTo(200);

        assertProblem(send(operator, request(AGENCIES + "/x").GET()), 401, "unauthenticated");
    }

    @Test
    void anOperatorSuspendsAndReactivatesAnAgency() throws Exception {
        String token = registerAndCreateToken();
        enroll("traffic-department", token, csr(newKeys()));
        String path = AGENCIES + "/traffic-department/suspension";

        HttpResponse<String> suspended = post(operator, path, "{\"reason\": \"PRIVILEGE_WITHDRAWN\"}");

        assertThat(suspended.statusCode()).as(suspended.body()).isEqualTo(200);
        assertThat(json.readTree(suspended.body()).get("revokedCertificates").size())
                .isEqualTo(1);
        assertProblem(post(operator, TOKENS, ""), 409, "agency-suspended");
        assertThat(field(send(operator, request(path).DELETE()), "status")).isEqualTo("ACTIVE");
        assertThat(post(operator, TOKENS, "").statusCode()).isEqualTo(201);
    }

    @Test
    void malformedRevocationsAreRefused() throws Exception {
        assertProblem(
                post(operator, "/v1/certificates/XYZ/revocation", "{\"reason\": \"SUPERSEDED\"}"),
                400,
                "malformed-request");
        assertProblem(post(operator, "/v1/certificates/1/revocation", "{}"), 400, "validation-failed");
    }

    // --- helpers -------------------------------------------------------------------------------------------------

    private String registerAndCreateToken() throws Exception {
        post(operator, AGENCIES, AGENCY);
        return field(post(operator, TOKENS, ""), "token");
    }

    private HttpResponse<String> enroll(String user, String password, String body) throws Exception {
        return send(agency, basic(est(ENROLL, body), user, password));
    }

    private HttpRequest.Builder renewal(String body) {
        return est("/.well-known/est/simplereenroll", body);
    }

    private HttpRequest.Builder est(String path, String body) {
        return request(path).header("Content-Type", "application/pkcs10").POST(BodyPublishers.ofString(body));
    }

    private static HttpRequest.Builder basic(HttpRequest.Builder request, String user, String password) {
        String credentials =
                Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
        return request.header("Authorization", "Basic " + credentials);
    }

    private HttpResponse<String> post(HttpClient client, String path, String body, String... idempotencyKey)
            throws Exception {
        var request = request(path).header("Content-Type", "application/json").POST(BodyPublishers.ofString(body));
        for (String key : idempotencyKey) {
            request.header("Idempotency-Key", key);
        }
        return send(client, request);
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("https://localhost:" + port + path));
    }

    private static HttpResponse<String> send(HttpClient client, HttpRequest.Builder request) throws Exception {
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String field(HttpResponse<String> response, String name) {
        JsonNode value = json.readTree(response.body()).get(name);
        assertThat(value).as("%s in %s", name, response.body()).isNotNull();
        return value.asString();
    }

    private void assertProblem(HttpResponse<String> response, int status, String type) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
        assertThat(field(response, "type")).isEqualTo("https://problems.civicmesh.example/" + type);
    }

    private static void assertPlainText(HttpResponse<String> response) {
        assertThat(response.headers().firstValue("Content-Type").orElseThrow()).startsWith("text/plain");
    }

    /** Parsed by the JDK, independently of the BouncyCastle code that wrote the message. */
    private static List<X509Certificate> certificates(HttpResponse<String> response) throws Exception {
        byte[] cms = Base64.getMimeDecoder().decode(response.body());
        return CertificateFactory.getInstance("X.509")
                .generateCertificates(new java.io.ByteArrayInputStream(cms))
                .stream()
                .map(X509Certificate.class::cast)
                .toList();
    }

    private long count(String table) {
        return jdbc.sql("SELECT count(*) FROM " + table).query(Long.class).single();
    }

    private static KeyPair newKeys() {
        return KeyPairs.generate(EcCurve.P256, RANDOM);
    }

    private static String csr(KeyPair keys) throws Exception {
        return Base64.getMimeEncoder()
                .encodeToString(CertificateRequests.create(keys, new X500Name("CN=ignored"), RANDOM)
                        .getEncoded());
    }
}
