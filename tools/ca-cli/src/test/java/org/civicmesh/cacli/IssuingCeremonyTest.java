package org.civicmesh.cacli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS12PfxPdu;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.KeyPairs;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The issuing CA key ceremony, end to end, through the real command line:
 * {@code init-root → issuing-request → issuing-sign → issuing-install}.
 */
class IssuingCeremonyTest {

    private static final Instant ROOT_CREATED = Instant.parse("2026-12-01T10:00:00Z");
    private static final Instant CEREMONY = Instant.parse("2026-12-05T14:00:00Z");
    private static final String ROOT_PASSPHRASE = "root passphrase, long enough";
    private static final String ISSUING_PASSPHRASE = "issuing passphrase, long enough";
    private static final Map<String, String> ENVIRONMENT =
            Map.of("ROOT_PASS", ROOT_PASSPHRASE, "ISSUING_PASS", ISSUING_PASSPHRASE);

    @TempDir
    Path tempDir;

    private final CliRunner cli = new CliRunner();
    private Path rootDir; // offline root machine
    private Path hostDir; // trust-ca host
    private Path usbDir; // what travels between them

    @BeforeEach
    void createRootAndRequest() throws Exception {
        rootDir = tempDir.resolve("root");
        hostDir = tempDir.resolve("host");
        usbDir = Files.createDirectory(tempDir.resolve("usb"));
        succeed(ROOT_CREATED, "init-root", "--out-dir", rootDir.toString(), "--passphrase-env", "ROOT_PASS");
        succeed(CEREMONY, "issuing-request", "--out-dir", hostDir.toString(), "--passphrase-env", "ISSUING_PASS");
    }

    @Test
    void fullCeremonyInstallsAChainThatValidatesAgainstTheRoot() throws Exception {
        sign(hostDir.resolve("issuing-ca.csr"));
        install();

        KeyStore keyStore = load(hostDir.resolve("issuing-ca.p12"), ISSUING_PASSPHRASE);
        Certificate[] chain = keyStore.getCertificateChain("issuing-ca");
        X509Certificate root = read(rootDir.resolve("root-ca.crt"));

        assertThat(chain).hasSize(2);
        assertThat(chain[1]).isEqualTo(root);
        X509Certificate issuing = (X509Certificate) chain[0];
        assertThat(issuing.getSubjectX500Principal().getName())
                .isEqualTo("CN=CivicMesh Issuing CA 1,OU=Issuing CA,O=CivicMesh");
        assertValidChain(issuing, root, CEREMONY);
    }

    @Test
    void installedKeyIsTheKeyThatWasCertified() throws Exception {
        sign(hostDir.resolve("issuing-ca.csr"));
        install();
        KeyStore keyStore = load(hostDir.resolve("issuing-ca.p12"), ISSUING_PASSPHRASE);
        PrivateKey key = (PrivateKey) keyStore.getKey("issuing-ca", ISSUING_PASSPHRASE.toCharArray());

        Certificate certificate = keyStore.getCertificate("issuing-ca");

        byte[] message = "issue a certificate".getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance("SHA384withECDSA");
        signer.initSign(key);
        signer.update(message);
        Signature verifier = Signature.getInstance("SHA384withECDSA");
        // Verified with the bare public key: see the next test for why the certificate itself refuses.
        verifier.initVerify(certificate.getPublicKey());
        verifier.update(message);

        assertThat(verifier.verify(signer.sign())).isTrue();
    }

    @Test
    void jdkEnforcesTheKeyUsageOfTheIssuingCertificate() throws Exception {
        sign(hostDir.resolve("issuing-ca.csr"));
        install();
        Certificate certificate =
                load(hostDir.resolve("issuing-ca.p12"), ISSUING_PASSPHRASE).getCertificate("issuing-ca");

        // Key Usage = keyCertSign + cRLSign only (ADR-0007). The JDK therefore refuses to use this certificate for
        // general-purpose signatures: the extension is enforced, not decorative.
        assertThatThrownBy(() -> Signature.getInstance("SHA384withECDSA").initVerify(certificate))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining("key usage");
    }

    @Test
    void nothingThatTravelsContainsAPrivateKey() throws Exception {
        sign(hostDir.resolve("issuing-ca.csr"));

        try (Stream<Path> travelling =
                Stream.concat(Files.list(usbDir), Stream.of(hostDir.resolve("issuing-ca.csr")))) {
            for (Path file : travelling.toList()) {
                assertThat(Files.readString(file)).as(file.toString()).doesNotContain("PRIVATE KEY");
            }
        }
    }

    @Test
    void reinstalledKeystoreKeepsItsHardening() throws Exception {
        sign(hostDir.resolve("issuing-ca.csr"));
        install();
        Path keystore = hostDir.resolve("issuing-ca.p12");

        var pfx = new PKCS12PfxPdu(Files.readAllBytes(keystore));
        assertThat(pfx.toASN1Structure().getMacData().getIterationCount()).isEqualTo(BigInteger.valueOf(600_000));
        if (keystore.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertThat(Files.getPosixFilePermissions(keystore))
                    .containsExactlyInAnyOrder(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
        }
        try (Stream<Path> files = Files.list(hostDir)) {
            assertThat(files.map(path -> path.getFileName().toString()))
                    .as("no temporary file left behind")
                    .containsExactlyInAnyOrder("issuing-ca.p12", "issuing-ca.csr");
        }
    }

    @Test
    void signRejectsARequestThatDoesNotProveKeyPossession() throws Exception {
        // The issuing CA's public key, but a signature made with someone else's key.
        var genuine = CertificateRequests.fromPem(Files.readString(hostDir.resolve("issuing-ca.csr")))
                .toASN1Structure();
        var other = CertificateRequests.create(
                        KeyPairs.generate(EcCurve.P384, new SecureRandom()), new X500Name("CN=x"), new SecureRandom())
                .toASN1Structure();
        Path forged = usbDir.resolve("forged.csr");
        Files.writeString(
                forged,
                CertificateRequests.toPem(new PKCS10CertificationRequest(new CertificationRequest(
                        genuine.getCertificationRequestInfo(), other.getSignatureAlgorithm(), other.getSignature()))));

        int exitCode = signExpectingFailure(forged);

        assertThat(exitCode).isEqualTo(1);
        assertThat(cli.err()).contains("possession");
        assertThat(usbDir.resolve("issuing-ca.crt")).doesNotExist();
    }

    @Test
    void signRejectsARequestForAKeyOnTheWrongCurve() throws Exception {
        KeyPair p256 = KeyPairs.generate(EcCurve.P256, new SecureRandom());
        Path request = usbDir.resolve("p256.csr");
        Files.writeString(
                request,
                CertificateRequests.toPem(CertificateRequests.create(p256, new X500Name("CN=x"), new SecureRandom())));

        assertThat(signExpectingFailure(request)).isEqualTo(1);
        assertThat(cli.err()).contains("secp384r1");
    }

    @Test
    void signWithAWrongRootPassphraseFailsCleanly() {
        int exitCode = cli.run(
                Map.of("ROOT_PASS", "not the root passphrase"),
                CEREMONY,
                "issuing-sign",
                "--root-keystore",
                rootDir.resolve("root-ca.p12").toString(),
                "--csr",
                hostDir.resolve("issuing-ca.csr").toString(),
                "--out",
                usbDir.resolve("issuing-ca.crt").toString(),
                "--passphrase-env",
                "ROOT_PASS");

        assertThat(exitCode).isEqualTo(1);
        assertThat(cli.err()).contains("wrong passphrase").doesNotContain("Exception");
        assertThat(usbDir.resolve("issuing-ca.crt")).doesNotExist();
    }

    @Test
    void signRefusesAnHttpsCrlUrl() {
        int exitCode = cli.run(
                ENVIRONMENT,
                CEREMONY,
                "issuing-sign",
                "--root-keystore",
                rootDir.resolve("root-ca.p12").toString(),
                "--csr",
                hostDir.resolve("issuing-ca.csr").toString(),
                "--out",
                usbDir.resolve("issuing-ca.crt").toString(),
                "--root-crl-url",
                "https://pki.civicmesh.test/crl/root-ca.crl",
                "--passphrase-env",
                "ROOT_PASS");

        assertThat(exitCode).isEqualTo(1);
        assertThat(cli.err()).contains("http://");
    }

    @Test
    void installRejectsACertificateForAnotherKey() throws Exception {
        Path otherHost = tempDir.resolve("other-host");
        succeed(CEREMONY, "issuing-request", "--out-dir", otherHost.toString(), "--passphrase-env", "ISSUING_PASS");
        sign(otherHost.resolve("issuing-ca.csr")); // signed for the OTHER host's key
        byte[] before = Files.readAllBytes(hostDir.resolve("issuing-ca.p12"));

        int exitCode = installExpectingFailure(rootDir.resolve("root-ca.crt"), CEREMONY);

        assertThat(exitCode).isEqualTo(1);
        assertThat(cli.err()).contains("different key");
        assertThat(Files.readAllBytes(hostDir.resolve("issuing-ca.p12"))).isEqualTo(before);
    }

    @Test
    void installRejectsAChainToAnotherRoot() throws Exception {
        sign(hostDir.resolve("issuing-ca.csr"));
        Path impostorRoot = tempDir.resolve("impostor-root");
        succeed(ROOT_CREATED, "init-root", "--out-dir", impostorRoot.toString(), "--passphrase-env", "ROOT_PASS");
        byte[] before = Files.readAllBytes(hostDir.resolve("issuing-ca.p12"));

        // Same root NAME, different root KEY: must not be accepted.
        int exitCode = installExpectingFailure(impostorRoot.resolve("root-ca.crt"), CEREMONY);

        assertThat(exitCode).isEqualTo(1);
        assertThat(cli.err()).contains("does not validate");
        assertThat(Files.readAllBytes(hostDir.resolve("issuing-ca.p12"))).isEqualTo(before);
    }

    @Test
    void installRejectsAnExpiredCertificate() throws Exception {
        sign(hostDir.resolve("issuing-ca.csr"));

        int exitCode = installExpectingFailure(rootDir.resolve("root-ca.crt"), CEREMONY.plusSeconds(2 * 365 * 86_400L));

        assertThat(exitCode).isEqualTo(1);
        assertThat(cli.err()).contains("does not validate");
    }

    // --- helpers -----------------------------------------------------------------------------------------------

    private void succeed(Instant now, String... args) {
        int exitCode = cli.run(ENVIRONMENT, now, args);
        assertThat(exitCode)
                .as("%s failed: %s", Arrays.toString(args), cli.err())
                .isZero();
    }

    private void sign(Path request) {
        succeed(CEREMONY, signArguments(request));
    }

    private int signExpectingFailure(Path request) {
        return cli.run(ENVIRONMENT, CEREMONY, signArguments(request));
    }

    private String[] signArguments(Path request) {
        return new String[] {
            "issuing-sign",
            "--root-keystore",
            rootDir.resolve("root-ca.p12").toString(),
            "--csr",
            request.toString(),
            "--out",
            usbDir.resolve("issuing-ca.crt").toString(),
            "--passphrase-env",
            "ROOT_PASS"
        };
    }

    private void install() {
        succeed(CEREMONY, installArguments(rootDir.resolve("root-ca.crt")));
    }

    private int installExpectingFailure(Path rootCertificate, Instant now) {
        return cli.run(ENVIRONMENT, now, installArguments(rootCertificate));
    }

    private String[] installArguments(Path rootCertificate) {
        return new String[] {
            "issuing-install",
            "--keystore",
            hostDir.resolve("issuing-ca.p12").toString(),
            "--certificate",
            usbDir.resolve("issuing-ca.crt").toString(),
            "--root-certificate",
            rootCertificate.toString(),
            "--passphrase-env",
            "ISSUING_PASS"
        };
    }

    private static void assertValidChain(X509Certificate issuing, X509Certificate root, Instant at) throws Exception {
        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(issuing));
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false);
        parameters.setDate(Date.from(at));
        CertPathValidator.getInstance("PKIX").validate(path, parameters);
    }

    private static X509Certificate read(Path pem) throws Exception {
        return CertificateEncoding.fromPem(Files.readString(pem));
    }

    private static KeyStore load(Path file, String passphrase) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) {
            keyStore.load(in, passphrase.toCharArray());
        }
        return keyStore;
    }
}
