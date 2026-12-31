package org.civicmesh.securityserver.exchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.civicmesh.securityserver.TestCa;
import org.civicmesh.securityserver.TestCa.Credentials;
import org.civicmesh.securityserver.TestServers;
import org.civicmesh.securityserver.identity.AgencyIdentity;
import org.civicmesh.securityserver.identity.AgencyTrust;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Certificates that are perfectly valid except that the CA took them back. The traffic department's server is both called
 * by the civil registry and, through its own client, the one that calls itself: one server shows both directions.
 */
class RevocationIT {

    private static final String REVOKED = "Certificate has been revoked";

    @TempDir
    private Path files;

    private TestCa ca; // a new one each time: the JDK remembers downloaded CRLs for a while
    private Credentials serverCredentials;
    private Credentials caller;
    private ConfigurableApplicationContext server;
    private HttpClient callerHttp;

    @BeforeEach
    void start() {
        ca = new TestCa(files);
        serverCredentials = ca.agency("traffic-department");
        server = TestServers.start(serverCredentials);
        caller = ca.agency("civil-registry");
        callerHttp = TestServers.client(caller.root(), caller, "TLSv1.3");
    }

    @AfterEach
    void stop() {
        server.close();
        ca.close();
    }

    @Test
    void aRevokedCallerIsRefusedEvenOnAConnectionItAlreadyHad() throws Exception {
        assertThat(call().statusCode()).isEqualTo(200);

        ca.revoke(caller.certificate());

        assertThat(call().statusCode()).isEqualTo(401);
        assertThat(call().body()).contains("/unauthenticated");
    }

    @Test
    void aRevokedServerIsNotCalled() {
        assertThatCode(this::callAsTheServerDoes).doesNotThrowAnyException();

        ca.revoke(serverCredentials.certificate());

        assertThatThrownBy(() -> newPeerClient().identityOf(peer())).hasStackTraceContaining(REVOKED);
    }

    @Test
    void aNewConnectionDoesNotRelyOnAnEarlierCheck() throws Exception {
        SSLContext tls = server.getBean(AgencyTrust.class)
                .clientContext(server.getBean(SslBundles.class)
                        .getBundle(AgencyIdentity.SSL_BUNDLE)
                        .getManagers()
                        .getKeyManagers());
        connect(tls);
        ca.revoke(serverCredentials.certificate());
        Thread.sleep(1500); // longer than a TLS session may be resumed

        assertThatThrownBy(() -> connect(tls)).hasStackTraceContaining(REVOKED);
    }

    @Test
    void withoutOcspTheRevocationListDecides() throws Exception {
        ca.stopOcsp();
        ca.revoke(ca.agency("somebody-else").certificate());

        assertThat(call().statusCode()).isEqualTo(200);
        assertThatCode(this::callAsTheServerDoes).doesNotThrowAnyException();
    }

    @Test
    void withoutOcspARevokedCertificateIsFoundInTheList() throws Exception {
        ca.stopOcsp();
        ca.revoke(caller.certificate());
        ca.revoke(serverCredentials.certificate());

        assertThat(call().statusCode()).isEqualTo(401);
        assertThatThrownBy(this::callAsTheServerDoes).hasStackTraceContaining(REVOKED);
    }

    @Test
    void whenNothingAnswersNobodyIsTrusted() throws Exception {
        ca.stopOcsp();
        ca.stopIssuingCaCrl();

        assertThat(call().statusCode()).isEqualTo(401);
        assertThatThrownBy(this::callAsTheServerDoes).hasStackTraceContaining("Unable to determine revocation status");
    }

    /** OCSP only answers about agencies. That the issuing CA itself is still good is for the root to say. */
    @Test
    void withoutTheRootsListNobodyIsTrustedEither() throws Exception {
        ca.stopRootCaCrl();

        assertThat(call().statusCode()).isEqualTo(401);
        assertThatThrownBy(this::callAsTheServerDoes).hasStackTraceContaining("Could not determine revocation status");
    }

    @Test
    void aRevokedIssuingCaTakesAllItsCertificatesWithIt() throws Exception {
        ca.revokeIssuingCa();

        assertThat(call().statusCode()).isEqualTo(401);
        assertThatThrownBy(this::callAsTheServerDoes).hasStackTraceContaining(REVOKED);
    }

    private HttpResponse<String> call() throws Exception {
        return callerHttp.send(
                HttpRequest.newBuilder(peer().url().resolve("/v1/identity")).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private void callAsTheServerDoes() {
        assertThat(server.getBean(PeerClient.class).identityOf(peer()).agency()).isEqualTo("traffic-department");
    }

    /** Without connections left open by earlier calls. */
    private PeerClient newPeerClient() {
        return new PeerClient(server.getBean(AgencyTrust.class), server.getBean(SslBundles.class));
    }

    private Peer peer() {
        return Peer.at(URI.create("https://traffic-department.agencies.civicmesh.test:" + port()));
    }

    private int port() {
        return server.getEnvironment().getRequiredProperty("local.server.port", Integer.class);
    }

    /** One request on a connection of its own. Reading the answer also receives the ticket for resuming the session. */
    private void connect(SSLContext tls) throws IOException {
        String host = peer().url().getHost();
        try (SSLSocket socket = (SSLSocket) tls.getSocketFactory().createSocket(host, port())) {
            socket.getOutputStream()
                    .write(("GET /v1/identity HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")
                            .getBytes(StandardCharsets.US_ASCII));
            socket.getInputStream().readAllBytes();
        }
    }
}
