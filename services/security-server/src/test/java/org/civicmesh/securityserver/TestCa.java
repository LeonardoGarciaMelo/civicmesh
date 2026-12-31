package org.civicmesh.securityserver;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CRLException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.CertificateSubject;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.IssuingCaCertificates;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.OcspAnswers;
import org.civicmesh.pki.PkiEndpoints;
import org.civicmesh.pki.RevocationLists;
import org.civicmesh.pki.RootCaCertificates;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.pem.PemSslStoreBundle;
import org.springframework.boot.ssl.pem.PemSslStoreDetails;

/**
 * A CivicMesh CA created for one test run, issuing certificates into PEM files like the ones an agency has. Like trust-ca,
 * it answers OCSP and publishes its CRLs over HTTP, and issues certificates over EST. All of it can be made to fail.
 */
public final class TestCa implements AutoCloseable {

    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * @param chain the certificate, followed by the issuing CA's
     * @param identity key and chain in one file, as security servers keep them
     */
    public record Credentials(Path chain, Path key, Path identity, Path root, X509Certificate certificate) {}

    private final Path directory;
    private final KeyPair issuingKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
    private final KeyPair rootKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
    private final KeyPair responderKeys = KeyPairs.generate(EcCurve.P256, RANDOM);
    private final Set<BigInteger> revoked = ConcurrentHashMap.newKeySet();
    private final Set<BigInteger> agencySerials = ConcurrentHashMap.newKeySet();
    private final Map<String, String> tokens = new ConcurrentHashMap<>();
    private final Map<String, X509Certificate> issuedFor = new ConcurrentHashMap<>();
    private final HttpServer publication;
    private final HttpsServer est;
    private volatile boolean loseNextAnswer;
    private volatile X509Certificate substitute;
    private final PkiEndpoints endpoints;
    private final X509Certificate root;
    private final X509Certificate issuing;

    public TestCa(Path directory) {
        this.directory = directory;
        try {
            publication = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        URI address = URI.create("http://localhost:" + publication.getAddress().getPort());
        endpoints = PkiEndpoints.under(address);
        Instant created = Instant.now().minus(Duration.ofDays(30));
        root = RootCaCertificates.selfSign(rootKeys, "Test Root", created, RANDOM);
        issuing = IssuingCaCertificates.sign(
                root,
                rootKeys.getPrivate(),
                issuingKeys.getPublic(),
                "Test Issuing",
                URI.create(address + "/crl/root-ca.crl"),
                created,
                RANDOM);
        publication.createContext("/ocsp", this::answerOcsp);
        publication.createContext("/crl/issuing-ca.crl", http -> send(http, crl(issuing, issuingKeys)));
        publication.createContext("/crl/root-ca.crl", http -> send(http, crl(root, rootKeys)));
        publication.start();
        est = startEst();
    }

    /** What trust-ca does at {@code /.well-known/est}; its own tests show that it does it according to the standard. */
    private HttpsServer startEst() {
        try {
            KeyPair keys = KeyPairs.generate(EcCurve.P256, RANDOM);
            Credentials own = write(
                    keys,
                    EndEntityCertificates.service(
                            issuing,
                            issuingKeys.getPrivate(),
                            keys.getPublic(),
                            "trust-ca",
                            List.of("localhost"),
                            endpoints,
                            Instant.now(),
                            RANDOM));
            var stores = new PemSslStoreBundle(
                    PemSslStoreDetails.forCertificate("file:" + own.chain()).withPrivateKey("file:" + own.key()),
                    PemSslStoreDetails.forCertificate("file:" + own.root()));
            HttpsServer server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.setHttpsConfigurator(
                    new HttpsConfigurator(SslBundle.of(stores).createSslContext()) {
                        @Override
                        public void configure(HttpsParameters connection) {
                            SSLParameters tls = getSSLContext().getDefaultSSLParameters();
                            tls.setWantClientAuth(true);
                            connection.setSSLParameters(tls);
                        }
                    });
            server.createContext(
                    "/.well-known/est/cacerts", http -> send(http, base64Cms(List.of(root, issuing)))); // root first
            server.createContext("/.well-known/est/simpleenroll", http -> issue(http, this::agencyWithToken));
            server.createContext("/.well-known/est/simplereenroll", http -> issue(http, TestCa::agencyWithCertificate));
            server.start();
            return server;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private void issue(HttpExchange http, Function<HttpExchange, String> authentication) throws IOException {
        PublicKey key = CertificateRequests.verifiedPublicKey(
                new PKCS10CertificationRequest(
                        Base64.getMimeDecoder().decode(http.getRequestBody().readAllBytes())),
                EcCurve.P256);
        String credential = authentication.apply(http);
        if (credential == null) {
            refuse(http, 403);
            return;
        }
        // One certificate per token or renewed certificate; asked again with the same key, the same one again.
        X509Certificate certificate = issuedFor.get(credential);
        if (certificate == null) {
            if (issuedFor.values().stream()
                    .anyMatch(earlier -> earlier.getPublicKey().equals(key))) {
                refuse(http, 409);
                return;
            }
            certificate = issueAgency(credential.split(" ")[0], key, Instant.now());
            issuedFor.put(credential, certificate);
        } else if (!certificate.getPublicKey().equals(key)) {
            refuse(http, 403);
            return;
        }
        if (loseNextAnswer) {
            loseNextAnswer = false;
            http.close();
            return;
        }
        send(http, base64Cms(List.of(substitute == null ? certificate : substitute)));
    }

    private String agencyWithToken(HttpExchange http) {
        String basic = http.getRequestHeaders().getFirst("Authorization").substring("Basic ".length());
        String[] codeAndToken = new String(Base64.getDecoder().decode(basic), StandardCharsets.UTF_8).split(":");
        return codeAndToken[0].equals(tokens.get(codeAndToken[1])) ? String.join(" ", codeAndToken) : null;
    }

    private static String agencyWithCertificate(HttpExchange http) {
        try {
            var current =
                    (X509Certificate) ((HttpsExchange) http).getSSLSession().getPeerCertificates()[0];
            return CertificateSubject.agencyCode(current).orElseThrow() + " " + current.getSerialNumber();
        } catch (SSLPeerUnverifiedException e) {
            return null;
        }
    }

    private static byte[] base64Cms(List<X509Certificate> certificates) {
        return Base64.getMimeEncoder().encode(CertificateEncoding.toCertsOnlyCms(certificates));
    }

    private static void refuse(HttpExchange http, int status) throws IOException {
        try (http) {
            byte[] reason = "Refused by the test CA.\n".getBytes(StandardCharsets.UTF_8);
            http.sendResponseHeaders(status, reason.length);
            http.getResponseBody().write(reason);
        }
    }

    public String estUrl() {
        return "https://localhost:" + est.getAddress().getPort();
    }

    public Path rootFile() {
        return operator("nobody").root();
    }

    public String enrollmentToken(String code) {
        String token = "token-" + tokens.size();
        tokens.put(token, code);
        return token;
    }

    /** Issues the next certificate but breaks the connection instead of delivering it. */
    public void loseNextAnswer() {
        loseNextAnswer = true;
    }

    /** From now on delivers this certificate, whatever was asked for. */
    public void deliverInstead(X509Certificate certificate) {
        substitute = certificate;
    }

    @Override
    public void close() {
        publication.stop(0);
        est.stop(0);
    }

    public void revoke(X509Certificate certificate) {
        revoked.add(certificate.getSerialNumber());
    }

    public void revokeIssuingCa() {
        revoke(issuing);
    }

    public void stopOcsp() {
        publication.removeContext("/ocsp");
    }

    public void stopIssuingCaCrl() {
        publication.removeContext("/crl/issuing-ca.crl");
    }

    public void stopRootCaCrl() {
        publication.removeContext("/crl/root-ca.crl");
    }

    private void answerOcsp(HttpExchange http) throws IOException {
        byte[] request = "GET".equals(http.getRequestMethod())
                ? Base64.getDecoder().decode(http.getRequestURI().getPath().substring("/ocsp/".length()))
                : http.getRequestBody().readAllBytes();
        Instant now = Instant.now();
        var responder = new OcspAnswers.Responder(
                EndEntityCertificates.ocspResponder(
                        issuing, issuingKeys.getPrivate(), responderKeys.getPublic(), now, RANDOM),
                responderKeys.getPrivate());
        send(
                http,
                OcspAnswers.answer(
                        request,
                        issuing,
                        responder,
                        serial -> revoked.contains(serial)
                                ? new OcspAnswers.Status.Revoked(now, 1)
                                : agencySerials.contains(serial)
                                        ? new OcspAnswers.Status.Good()
                                        : new OcspAnswers.Status.Unknown(),
                        now,
                        Duration.ofMinutes(10),
                        RANDOM));
    }

    private byte[] crl(X509Certificate issuer, KeyPair keys) {
        Instant now = Instant.now();
        List<RevocationLists.Entry> entries = revoked.stream()
                .map(serial -> new RevocationLists.Entry(serial, now, 1))
                .toList();
        try {
            return RevocationLists.sign(issuer, keys.getPrivate(), 1, entries, now, Duration.ofHours(1), RANDOM)
                    .getEncoded();
        } catch (CRLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void send(HttpExchange http, byte[] body) throws IOException {
        try (http) {
            http.sendResponseHeaders(200, body.length);
            http.getResponseBody().write(body);
        }
    }

    public Credentials agency(String code) {
        return agency(code, Instant.now());
    }

    public Credentials agency(String code, Instant issuedAt) {
        KeyPair keys = KeyPairs.generate(EcCurve.P256, RANDOM);
        return write(keys, issueAgency(code, keys.getPublic(), issuedAt));
    }

    private X509Certificate issueAgency(String code, PublicKey key, Instant issuedAt) {
        X509Certificate certificate =
                EndEntityCertificates.agency(issuing, issuingKeys.getPrivate(), key, code, endpoints, issuedAt, RANDOM);
        agencySerials.add(certificate.getSerialNumber());
        return certificate;
    }

    public Credentials operator(String name) {
        KeyPair keys = KeyPairs.generate(EcCurve.P256, RANDOM);
        return write(
                keys,
                EndEntityCertificates.operator(
                        issuing, issuingKeys.getPrivate(), keys.getPublic(), name, endpoints, Instant.now(), RANDOM));
    }

    private Credentials write(KeyPair keys, X509Certificate certificate) {
        try {
            Path folder = Files.createTempDirectory(directory, "credentials");
            Path identity = Files.createFile(
                    folder.resolve("identity.pem"),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            String key = "-----BEGIN PRIVATE KEY-----\n"
                    + Base64.getMimeEncoder().encodeToString(keys.getPrivate().getEncoded())
                    + "\n-----END PRIVATE KEY-----\n";
            String chain = CertificateEncoding.toPem(certificate) + CertificateEncoding.toPem(issuing);
            return new Credentials(
                    Files.writeString(folder.resolve("chain.crt"), chain),
                    Files.writeString(folder.resolve("agency.key"), key),
                    Files.writeString(identity, key + chain),
                    Files.writeString(folder.resolve("root.crt"), CertificateEncoding.toPem(root)),
                    certificate);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
