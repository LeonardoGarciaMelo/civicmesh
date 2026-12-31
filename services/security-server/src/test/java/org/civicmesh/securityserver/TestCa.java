package org.civicmesh.securityserver;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CRLException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.IssuingCaCertificates;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.OcspAnswers;
import org.civicmesh.pki.PkiEndpoints;
import org.civicmesh.pki.RevocationLists;
import org.civicmesh.pki.RootCaCertificates;

/**
 * A CivicMesh CA created for one test run, issuing certificates into PEM files like the ones an agency has. Like trust-ca,
 * it answers OCSP and publishes its CRLs over HTTP; both can be switched off.
 */
public final class TestCa implements AutoCloseable {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** @param chain the certificate, followed by the issuing CA's */
    public record Credentials(Path chain, Path key, Path root, X509Certificate certificate) {}

    private final Path directory;
    private final KeyPair issuingKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
    private final KeyPair rootKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
    private final KeyPair responderKeys = KeyPairs.generate(EcCurve.P256, RANDOM);
    private final Set<BigInteger> revoked = ConcurrentHashMap.newKeySet();
    private final HttpServer publication;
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
    }

    @Override
    public void close() {
        publication.stop(0);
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
                                : new OcspAnswers.Status.Good(),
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
        return write(
                keys,
                EndEntityCertificates.agency(
                        issuing, issuingKeys.getPrivate(), keys.getPublic(), code, endpoints, issuedAt, RANDOM));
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
            String key = "-----BEGIN PRIVATE KEY-----\n"
                    + Base64.getMimeEncoder().encodeToString(keys.getPrivate().getEncoded())
                    + "\n-----END PRIVATE KEY-----\n";
            return new Credentials(
                    Files.writeString(
                            folder.resolve("chain.crt"),
                            CertificateEncoding.toPem(certificate) + CertificateEncoding.toPem(issuing)),
                    Files.writeString(folder.resolve("agency.key"), key),
                    Files.writeString(folder.resolve("root.crt"), CertificateEncoding.toPem(root)),
                    certificate);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
