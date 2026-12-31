package org.civicmesh.securityserver.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import org.civicmesh.securityserver.TestCa;
import org.civicmesh.securityserver.TestCa.Credentials;
import org.civicmesh.securityserver.TestServers;
import org.civicmesh.securityserver.exchange.Peer;
import org.civicmesh.securityserver.exchange.PeerClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;

/** A security server looking after its own certificate, from the first token on. */
@ExtendWith(OutputCaptureExtension.class)
class EnrollmentIT {

    private static final String AGENCY = "traffic-department";

    @TempDir
    private Path files;

    private TestCa ca;
    private Path identity;

    @BeforeEach
    void start() {
        ca = new TestCa(files);
        identity = files.resolve("agency/identity.pem"); // the folder does not exist yet either
    }

    @AfterEach
    void stop() {
        ca.close();
    }

    @Test
    void enrollsOnceAndThenNeedsNoToken() throws Exception {
        X509Certificate enrolled;
        try (var server = startWithToken(ca.enrollmentToken(AGENCY))) {
            enrolled = served(server);
            assertThatCode(() -> callItself(server)).doesNotThrowAnyException();
        }

        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(identity)))
                .isEqualTo("rw-------");
        assertThat(files.resolve("agency")).isDirectoryContaining(identity::equals);
        try (var server = startWithoutToken()) {
            assertThat(served(server)).isEqualTo(enrolled);
        }
    }

    @Test
    void aLostAnswerDoesNotCostTheToken() throws Exception {
        String token = ca.enrollmentToken(AGENCY);
        ca.loseNextAnswer();
        assertThatThrownBy(() -> startWithToken(token)).hasStackTraceContaining("Could not enroll");

        try (var server = startWithToken(token)) {
            assertThat(server.getBean(AgencyIdentity.class).code()).isEqualTo(AGENCY);
        }
    }

    @Test
    void aKeyCertifiedUnderAnEarlierTokenIsReplaced() throws Exception {
        ca.loseNextAnswer();
        assertThatThrownBy(() -> startWithToken(ca.enrollmentToken(AGENCY)))
                .hasStackTraceContaining("Could not enroll");
        String token = ca.enrollmentToken(AGENCY); // the operator hands out another one

        assertThatThrownBy(() -> startWithToken(token)).hasStackTraceContaining("answered 409");
        try (var server = startWithToken(token)) {
            assertThat(server.getBean(AgencyIdentity.class).code()).isEqualTo(AGENCY);
        }
    }

    @Test
    void doesNotStartWithAnInvalidToken() {
        assertThatThrownBy(() -> startWithToken("wrong")).hasStackTraceContaining("trust-ca answered 403");
        assertThat(identity).doesNotExist();
    }

    @Test
    void aMissingTokenIsExplainedWithoutAStackTrace(CapturedOutput output) {
        assertThatThrownBy(() -> startWithToken("")).isInstanceOf(Exception.class);

        assertThat(output)
                .contains("APPLICATION FAILED TO START", "SECURITY_SERVER_ENROLLMENT_TOKEN is empty")
                .doesNotContain("\tat org.springframework");
    }

    /** Above all, it must not write a private key to some other place. */
    @Test
    void missingSettingsAreNamed(CapturedOutput output) {
        assertThatThrownBy(() -> TestServers.start(Path.of(""), ca.rootFile())).isInstanceOf(Exception.class);
        assertThatThrownBy(() -> TestServers.start(identity, Path.of(""))).isInstanceOf(Exception.class);

        assertThat(output)
                .contains("SECURITY_SERVER_IDENTITY_FILE is not set", "SECURITY_SERVER_ROOT_CERTIFICATE is not set")
                .doesNotContain("\tat org.springframework");
    }

    @Test
    void acceptsNoCertificateButTheOneItAskedFor() {
        ca.deliverInstead(ca.agency(AGENCY).certificate()); // right agency, somebody else's key

        assertThatThrownBy(() -> startWithToken(ca.enrollmentToken(AGENCY)))
                .hasStackTraceContaining("not for this key and agency");
        assertThat(identity).doesNotExist();
    }

    @Test
    void onlyEnrollsWithTheCaOfItsOwnRoot() {
        try (TestCa impostor = new TestCa(files)) {
            assertThatThrownBy(() -> TestServers.start(
                            identity,
                            ca.rootFile(),
                            "--SECURITY_SERVER_TRUST_CA_URL=" + impostor.estUrl(),
                            "--SECURITY_SERVER_AGENCY=" + AGENCY,
                            "--SECURITY_SERVER_ENROLLMENT_TOKEN=" + impostor.enrollmentToken(AGENCY)))
                    .hasStackTraceContaining("No connection to");
        }
    }

    @Test
    void anExpiredCertificateNeedsANewToken() throws Exception {
        identity = ca.agency(AGENCY, Instant.now().minus(Duration.ofDays(2))).identity();

        assertThatThrownBy(this::startWithoutToken).hasStackTraceContaining("There is no valid certificate");
        try (var server = startWithToken(ca.enrollmentToken(AGENCY))) {
            assertThat(served(server).getNotAfter()).isInTheFuture();
        }
    }

    @Test
    void renewsWithoutARestart() throws Exception {
        try (var server = startWithToken(ca.enrollmentToken(AGENCY))) {
            X509Certificate before = served(server);

            server.getBean(AgencyIdentity.class).renew();

            X509Certificate after = served(server);
            assertThat(after.getPublicKey()).as("a new key every time").isNotEqualTo(before.getPublicKey());
            // The old certificate no longer works, so this shows that calls to others present the new one too.
            ca.revoke(before);
            assertThatCode(() -> callItself(server)).doesNotThrowAnyException();
            try (var restarted = startWithoutToken()) {
                assertThat(served(restarted)).isEqualTo(after);
            }
        }
    }

    @Test
    void aFailedRenewalIsTriedAgainWithTheSameKey() throws Exception {
        try (var server = startWithToken(ca.enrollmentToken(AGENCY))) {
            X509Certificate before = served(server);
            AgencyIdentity self = server.getBean(AgencyIdentity.class);
            ca.loseNextAnswer();

            self.renew();
            assertThat(served(server)).as("keeps working with the current one").isEqualTo(before);
            self.renew(); // the test CA, like trust-ca, would refuse another key

            assertThat(served(server)).isNotEqualTo(before);
        }
    }

    @Test
    void renewsOnlyWhenTwoThirdsOfTheLifetimeHavePassed() throws Exception {
        for (int hours : new int[] {15, 17}) {
            Credentials saved = ca.agency(AGENCY, Instant.now().minus(Duration.ofHours(hours)));
            identity = saved.identity();
            try (var server = startWithoutToken()) {
                server.getBean(AgencyIdentity.class).renewIfDue();

                assertThat(served(server).equals(saved.certificate())).isEqualTo(hours == 15);
            }
        }
    }

    @Test
    void refusesAKeyOtherUsersCanRead() throws Exception {
        identity = ca.agency(AGENCY).identity();
        Files.setPosixFilePermissions(identity, PosixFilePermissions.fromString("rw-r--r--"));

        assertThatThrownBy(this::startWithoutToken).hasStackTraceContaining("chmod 600");
    }

    @Test
    void refusesACertificateThatIsNotAnAgencys() {
        identity = ca.operator("alice").identity();

        assertThatThrownBy(this::startWithoutToken).hasStackTraceContaining("The certificate is not an agency's");
    }

    @Test
    void refusesAFileWithoutTheIssuingCa() throws Exception {
        identity = ca.agency(AGENCY).identity();
        String complete = Files.readString(identity);
        Files.writeString(identity, complete.substring(0, complete.lastIndexOf("-----BEGIN CERTIFICATE")));

        assertThatThrownBy(this::startWithoutToken).hasStackTraceContaining("followed by the issuing CA's");
    }

    private ConfigurableApplicationContext startWithToken(String token) {
        return TestServers.start(
                identity,
                ca.rootFile(),
                "--SECURITY_SERVER_TRUST_CA_URL=" + ca.estUrl(),
                "--SECURITY_SERVER_AGENCY=" + AGENCY,
                "--SECURITY_SERVER_ENROLLMENT_TOKEN=" + token);
    }

    private ConfigurableApplicationContext startWithoutToken() {
        return TestServers.start(identity, ca.rootFile(), "--SECURITY_SERVER_TRUST_CA_URL=" + ca.estUrl());
    }

    private static Peer itself(ConfigurableApplicationContext server) {
        return Peer.at(URI.create("https://" + AGENCY + ".agencies.civicmesh.test:"
                + server.getEnvironment().getProperty("local.server.port")));
    }

    private static void callItself(ConfigurableApplicationContext server) {
        server.getBean(PeerClient.class).identityOf(itself(server));
    }

    /** The certificate other agencies see. */
    private X509Certificate served(ConfigurableApplicationContext server) throws Exception {
        Credentials visitor = ca.agency("civil-registry");
        var response = TestServers.client(visitor.root(), visitor, "TLSv1.3")
                .send(
                        HttpRequest.newBuilder(itself(server).url().resolve("/v1/identity"))
                                .build(),
                        HttpResponse.BodyHandlers.discarding());
        assertThat(response.statusCode()).isEqualTo(200);
        return (X509Certificate) response.sslSession().orElseThrow().getPeerCertificates()[0];
    }
}
