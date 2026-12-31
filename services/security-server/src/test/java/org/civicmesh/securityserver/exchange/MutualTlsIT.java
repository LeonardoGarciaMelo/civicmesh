package org.civicmesh.securityserver.exchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.SSLParameters;
import org.civicmesh.securityserver.SecurityServerApplication;
import org.civicmesh.securityserver.TestCa;
import org.civicmesh.securityserver.TestCa.Credentials;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.pem.PemSslStoreBundle;
import org.springframework.boot.ssl.pem.PemSslStoreDetails;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.web.client.RestClientException;

/** Two real security servers, each speaking for an agency, and those who try to get in between. */
class MutualTlsIT {

    @TempDir
    private static Path files;

    private static TestCa ca;
    private static ConfigurableApplicationContext trafficDepartment;
    private static ConfigurableApplicationContext civilRegistry;

    @BeforeAll
    static void startBoth() {
        ca = new TestCa(files);
        trafficDepartment = start(ca.agency("traffic-department"));
        civilRegistry = start(
                ca.agency("civil-registry"),
                "--civicmesh.security-server.peers=" + addressOf("traffic-department") + ","
                        + addressOf("business-registry"));
    }

    @AfterAll
    static void stopBoth() {
        civilRegistry.close();
        trafficDepartment.close();
    }

    @Test
    void eachAgencyKnowsWhoTheOtherIs() {
        Identity answer = client().identityOf(Peer.at(addressOf("traffic-department")));

        assertThat(answer).isEqualTo(new Identity("traffic-department", "civil-registry"));
    }

    /** The traffic department's server also answers at the business registry's address, with a perfectly good certificate. */
    @Test
    void anAgencyCannotPassForAnother() {
        assertThatThrownBy(() -> client().identityOf(Peer.at(addressOf("business-registry"))))
                .isInstanceOf(RestClientException.class)
                .hasStackTraceContaining("business-registry");
    }

    @Test
    void theMonitorTellsGoodConnectionsFromBadOnes() {
        PeerMonitor monitor = civilRegistry.getBean(PeerMonitor.class);

        monitor.check();

        assertThat(monitor.isConnected("traffic-department")).isTrue();
        assertThat(monitor.isConnected("business-registry")).isFalse();
    }

    @Test
    void nobodyConnectsWithoutACertificate() {
        assertRefusedByTls(client(null, "TLSv1.3"));
    }

    @Test
    void anExpiredCertificateIsRefused() {
        assertRefusedByTls(client(ca.agency("civil-registry", Instant.now().minus(Duration.ofDays(2))), "TLSv1.3"));
    }

    @Test
    void aCertificateFromAnImpostorCaIsRefused() {
        Credentials forged = new TestCa(files).agency("civil-registry");

        assertRefusedByTls(client(new Credentials(forged.chain(), forged.key(), root()), "TLSv1.3"));
    }

    @Test
    void olderTlsVersionsAreRefused() {
        assertRefusedByTls(client(ca.agency("civil-registry"), "TLSv1.2"));
    }

    @Test
    void anOperatorIsNotAnAgency() throws Exception {
        var response = get(client(ca.operator("alice"), "TLSv1.3"), exchange("/v1/identity"));

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).contains("/unauthenticated");
    }

    @Test
    void anAgencyMayDoNothingThatIsNotListed() throws Exception {
        HttpClient agency = client(ca.agency("civil-registry"), "TLSv1.3");

        for (String path : List.of("/", "/v1/anything", "/actuator/health", "/error")) {
            assertThat(get(agency, exchange(path)).statusCode()).as(path).isEqualTo(403);
        }
    }

    @Test
    void theManagementPortOnlyTellsWhetherTheServerIsHealthy() throws Exception {
        HttpClient anyone = HttpClient.newHttpClient();

        assertThat(get(anyone, management("/actuator/health")).statusCode()).isEqualTo(200);
        assertThat(get(anyone, management("/actuator/health/readiness")).statusCode())
                .isEqualTo(200);
        for (String path : List.of("/", "/actuator", "/actuator/env", "/v1/identity")) {
            assertThat(get(anyone, management(path)).statusCode()).as(path).isEqualTo(401);
        }
    }

    @Test
    void refusesToStartWithACertificateThatIsNotAnAgencys() {
        assertThatThrownBy(() -> start(ca.operator("alice")).close())
                .hasStackTraceContaining("The configured certificate is not an agency's");
    }

    @Test
    void refusesToStartWithoutTheIssuingCaInTheFile() throws Exception {
        Credentials complete = ca.agency("civil-registry");
        String chain = Files.readString(complete.chain());
        Path alone = Files.writeString(
                files.resolve("alone.crt"), chain.substring(0, chain.lastIndexOf("-----BEGIN CERTIFICATE")));

        assertThatThrownBy(() -> start(new Credentials(alone, complete.key(), complete.root()))
                        .close())
                .hasStackTraceContaining("followed by the issuing CA's");
    }

    private static ConfigurableApplicationContext start(Credentials credentials, String... more) {
        List<String> arguments = new ArrayList<>(List.of(
                "--SECURITY_SERVER_CERTIFICATE=" + credentials.chain(),
                "--SECURITY_SERVER_PRIVATE_KEY=" + credentials.key(),
                "--SECURITY_SERVER_ROOT_CERTIFICATE=" + credentials.root(),
                "--server.port=0",
                "--management.server.port=0"));
        arguments.addAll(List.of(more));
        return new SpringApplicationBuilder(SecurityServerApplication.class).run(arguments.toArray(String[]::new));
    }

    private static PeerClient client() {
        return civilRegistry.getBean(PeerClient.class);
    }

    /** Every agency name leads to this machine (src/test/resources/hosts), where the traffic department listens. */
    private static URI addressOf(String agency) {
        return URI.create("https://" + agency + ".agencies.civicmesh.test:"
                + trafficDepartment.getEnvironment().getProperty("local.server.port"));
    }

    private static URI exchange(String path) {
        return addressOf("traffic-department").resolve(path);
    }

    private static URI management(String path) {
        return URI.create(
                "http://localhost:" + trafficDepartment.getEnvironment().getProperty("local.management.port") + path);
    }

    private static Path root() {
        return ca.agency("civil-registry").root();
    }

    private static void assertRefusedByTls(HttpClient client) {
        assertThatThrownBy(() -> get(client, exchange("/v1/identity"))).isInstanceOf(IOException.class);
    }

    private static HttpResponse<String> get(HttpClient client, URI uri) throws Exception {
        return client.send(HttpRequest.newBuilder(uri).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpClient client(Credentials credentials, String protocol) {
        PemSslStoreDetails own = credentials == null
                ? null
                : PemSslStoreDetails.forCertificate("file:" + credentials.chain())
                        .withPrivateKey("file:" + credentials.key());
        PemSslStoreDetails trusted =
                PemSslStoreDetails.forCertificate("file:" + (credentials == null ? root() : credentials.root()));
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {protocol});
        return HttpClient.newBuilder()
                .sslContext(SslBundle.of(new PemSslStoreBundle(own, trusted)).createSslContext())
                .sslParameters(parameters)
                .build();
    }
}
