package org.civicmesh.securityserver;

import java.net.http.HttpClient;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.SSLParameters;
import org.civicmesh.securityserver.TestCa.Credentials;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.pem.PemSslStoreBundle;
import org.springframework.boot.ssl.pem.PemSslStoreDetails;
import org.springframework.context.ConfigurableApplicationContext;

/** Starts real security servers on random ports, and clients to connect to them. */
public final class TestServers {

    private TestServers() {}

    /** With a certificate obtained earlier. */
    public static ConfigurableApplicationContext start(Credentials credentials, String... more) {
        return start(credentials.identity(), credentials.root(), more);
    }

    public static ConfigurableApplicationContext start(Path identity, Path root, String... more) {
        List<String> arguments = new ArrayList<>(List.of(
                "--SECURITY_SERVER_IDENTITY_FILE=" + identity,
                "--SECURITY_SERVER_ROOT_CERTIFICATE=" + root,
                "--server.port=0",
                "--management.server.port=0"));
        arguments.addAll(List.of(more));
        return new SpringApplicationBuilder(SecurityServerApplication.class).run(arguments.toArray(String[]::new));
    }

    public static HttpClient client(Path root, Credentials credentials, String protocol) {
        PemSslStoreDetails own = credentials == null
                ? null
                : PemSslStoreDetails.forCertificate("file:" + credentials.chain())
                        .withPrivateKey("file:" + credentials.key());
        PemSslStoreDetails trusted = PemSslStoreDetails.forCertificate("file:" + root);
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {protocol});
        return HttpClient.newBuilder()
                .sslContext(SslBundle.of(new PemSslStoreBundle(own, trusted)).createSslContext())
                .sslParameters(parameters)
                .build();
    }
}
