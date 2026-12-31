package org.civicmesh.securityserver;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.IssuingCaCertificates;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.PkiEndpoints;
import org.civicmesh.pki.RootCaCertificates;

/** A CivicMesh CA created for one test run, issuing certificates into PEM files like the ones an agency has. */
public final class TestCa {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final PkiEndpoints ENDPOINTS = PkiEndpoints.under(URI.create("http://pki.civicmesh.test"));

    /** @param chain the certificate, followed by the issuing CA's */
    public record Credentials(Path chain, Path key, Path root) {}

    private final Path directory;
    private final KeyPair issuingKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
    private final X509Certificate root;
    private final X509Certificate issuing;

    public TestCa(Path directory) {
        this.directory = directory;
        Instant created = Instant.now().minus(Duration.ofDays(30));
        KeyPair rootKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
        root = RootCaCertificates.selfSign(rootKeys, "Test Root", created, RANDOM);
        issuing = IssuingCaCertificates.sign(
                root,
                rootKeys.getPrivate(),
                issuingKeys.getPublic(),
                "Test Issuing",
                URI.create("http://pki.civicmesh.test/crl/root-ca.crl"),
                created,
                RANDOM);
    }

    public Credentials agency(String code) {
        return agency(code, Instant.now());
    }

    public Credentials agency(String code, Instant issuedAt) {
        KeyPair keys = KeyPairs.generate(EcCurve.P256, RANDOM);
        return write(
                keys,
                EndEntityCertificates.agency(
                        issuing, issuingKeys.getPrivate(), keys.getPublic(), code, ENDPOINTS, issuedAt, RANDOM));
    }

    public Credentials operator(String name) {
        KeyPair keys = KeyPairs.generate(EcCurve.P256, RANDOM);
        return write(
                keys,
                EndEntityCertificates.operator(
                        issuing, issuingKeys.getPrivate(), keys.getPublic(), name, ENDPOINTS, Instant.now(), RANDOM));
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
                    Files.writeString(folder.resolve("root.crt"), CertificateEncoding.toPem(root)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
