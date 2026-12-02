package org.civicmesh.cacli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.ContentInfo;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.pkcs.PKCS12PfxPdu;
import org.bouncycastle.pkcs.PKCS12SafeBag;
import org.bouncycastle.pkcs.PKCS12SafeBagFactory;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.civicmesh.pki.CertificateEncoding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class InitRootCommandTest {

    private static final String PASSPHRASE = "correct horse battery staple";
    private static final String PASSPHRASE_VARIABLE = "CIVICMESH_TEST_PASSPHRASE";
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

    @TempDir
    Path tempDir;

    private final StringWriter out = new StringWriter();
    private final StringWriter err = new StringWriter();

    @Test
    void createsAnEncryptedKeystoreAndAPublicCertificate() throws Exception {
        Path outDir = tempDir.resolve("root-ca");

        int exitCode = run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);

        assertThat(exitCode).as(err.toString()).isZero();
        X509Certificate pemCertificate = readPem(outDir.resolve("root-ca.crt"));
        KeyStore keyStore = loadKeyStore(outDir.resolve("root-ca.p12"), PASSPHRASE);

        assertThat(keyStore.aliases().nextElement()).isEqualTo("root-ca");
        assertThat(keyStore.getCertificate("root-ca")).isEqualTo(pemCertificate);
        assertThat(pemCertificate.getSubjectX500Principal().getName())
                .isEqualTo("CN=CivicMesh Root CA R1,OU=Root CA,O=CivicMesh");
        assertThat(pemCertificate.getNotBefore().toInstant()).isEqualTo(NOW.minusSeconds(300));
    }

    @Test
    void storedPrivateKeyBelongsToTheCertificate() throws Exception {
        Path outDir = tempDir.resolve("root-ca");
        run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);
        KeyStore keyStore = loadKeyStore(outDir.resolve("root-ca.p12"), PASSPHRASE);
        PrivateKey privateKey = (PrivateKey) keyStore.getKey("root-ca", PASSPHRASE.toCharArray());
        X509Certificate certificate = (X509Certificate) keyStore.getCertificate("root-ca");

        byte[] message = "key ceremony".getBytes();
        Signature signer = Signature.getInstance("SHA384withECDSA");
        signer.initSign(privateKey);
        signer.update(message);
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance("SHA384withECDSA");
        verifier.initVerify(certificate.getPublicKey());
        verifier.update(message);
        assertThat(verifier.verify(signature)).isTrue();
    }

    @Test
    void keystoreCannotBeOpenedWithAWrongPassphrase() {
        Path outDir = tempDir.resolve("root-ca");
        run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);

        assertThatThrownBy(() -> loadKeyStore(outDir.resolve("root-ca.p12"), "wrong passphrase, long enough"))
                .isInstanceOf(IOException.class);
    }

    @Test
    void keystoreIsHardenedAgainstOfflinePassphraseGuessing() throws Exception {
        Path outDir = tempDir.resolve("root-ca");
        run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);

        // Parsed with BouncyCastle, independently of the JDK code that wrote the file.
        PKCS12PfxPdu pfx = new PKCS12PfxPdu(Files.readAllBytes(outDir.resolve("root-ca.p12")));
        assertThat(pfx.toASN1Structure().getMacData().getIterationCount()).isEqualTo(BigInteger.valueOf(600_000));

        List<Long> keyBagIterations = new ArrayList<>();
        for (ContentInfo contentInfo : pfx.getContentInfos()) {
            assertThat(contentInfo.getContentType())
                    .as("no part encrypted with the weaker default settings")
                    .isNotEqualTo(PKCSObjectIdentifiers.encryptedData);
            for (PKCS12SafeBag bag : new PKCS12SafeBagFactory(contentInfo).getSafeBags()) {
                if (bag.getType().equals(PKCSObjectIdentifiers.pkcs8ShroudedKeyBag)) {
                    var encryption = ((PKCS8EncryptedPrivateKeyInfo) bag.getBagValue()).getEncryptionAlgorithm();
                    PBES2Parameters pbes2 = PBES2Parameters.getInstance(encryption.getParameters());
                    PBKDF2Params pbkdf2 = PBKDF2Params.getInstance(
                            pbes2.getKeyDerivationFunc().getParameters());
                    assertThat(pbes2.getEncryptionScheme().getAlgorithm())
                            .isEqualTo(NISTObjectIdentifiers.id_aes256_CBC);
                    keyBagIterations.add(pbkdf2.getIterationCount().longValueExact());
                }
            }
        }
        assertThat(keyBagIterations).containsExactly(600_000L);
    }

    @Test
    void certificateFileContainsNoPrivateKey() throws Exception {
        Path outDir = tempDir.resolve("root-ca");
        run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);

        assertThat(Files.readString(outDir.resolve("root-ca.crt"))).doesNotContain("PRIVATE KEY");
    }

    @Test
    void keyMaterialIsReadableOnlyByItsOwner() throws Exception {
        if (!tempDir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            return; // permissions are a POSIX concept
        }
        Path outDir = tempDir.resolve("root-ca");
        run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);

        assertThat(Files.getPosixFilePermissions(outDir))
                .containsExactlyInAnyOrder(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE,
                        PosixFilePermission.OWNER_EXECUTE);
        assertThat(Files.getPosixFilePermissions(outDir.resolve("root-ca.p12")))
                .containsExactlyInAnyOrder(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
    }

    @Test
    void printsTheFingerprintThatMatchesTheCertificate() throws Exception {
        Path outDir = tempDir.resolve("root-ca");
        run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);

        String fingerprint = CertificateEncoding.sha256Fingerprint(readPem(outDir.resolve("root-ca.crt")));
        assertThat(out.toString()).contains(fingerprint);
    }

    @Test
    void neverPrintsThePassphrase() {
        run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), tempDir.resolve("root-ca"));

        assertThat(out.toString() + err.toString()).doesNotContain(PASSPHRASE);
    }

    @Test
    void refusesToOverwriteAnExistingRoot() throws Exception {
        Path outDir = tempDir.resolve("root-ca");
        run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);
        byte[] original = Files.readAllBytes(outDir.resolve("root-ca.p12"));

        int exitCode = run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);

        assertThat(exitCode).isEqualTo(1);
        assertThat(err.toString()).contains("already exists");
        assertThat(Files.readAllBytes(outDir.resolve("root-ca.p12"))).isEqualTo(original);
    }

    @Test
    void refusesToWriteInsideAGitWorkingTree() throws Exception {
        Files.createDirectory(tempDir.resolve(".git"));
        Path outDir = tempDir.resolve("some/nested/dir");

        int exitCode = run(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), outDir);

        assertThat(exitCode).isEqualTo(1);
        assertThat(err.toString()).contains("git working tree");
        assertThat(outDir).doesNotExist();
    }

    @Test
    void refusesAShortPassphrase() {
        Path outDir = tempDir.resolve("root-ca");

        int exitCode = run(Map.of(PASSPHRASE_VARIABLE, "too-short"), outDir);

        assertThat(exitCode).isEqualTo(1);
        assertThat(err.toString()).contains("at least 16 characters");
        assertThat(outDir.resolve("root-ca.p12")).doesNotExist();
    }

    @Test
    void refusesWhenThePassphraseVariableIsMissing() {
        int exitCode = run(Map.of(), tempDir.resolve("root-ca"));

        assertThat(exitCode).isEqualTo(1);
        assertThat(err.toString()).contains(PASSPHRASE_VARIABLE + " is not set");
    }

    @Test
    void refusesToPromptWithoutAnInteractiveTerminal() {
        Path outDir = tempDir.resolve("root-ca");

        int exitCode = execute(Map.of(), "init-root", "--out-dir", outDir.toString());

        assertThat(exitCode).isEqualTo(1);
        assertThat(err.toString()).contains("--passphrase-env");
    }

    @Test
    void requiresAnOutputDirectory() {
        int exitCode = execute(Map.of(PASSPHRASE_VARIABLE, PASSPHRASE), "init-root");

        assertThat(exitCode).isEqualTo(2); // picocli: invalid usage
        assertThat(err.toString()).contains("--out-dir");
    }

    private int run(Map<String, String> environment, Path outDir) {
        return execute(
                environment, "init-root", "--out-dir", outDir.toString(), "--passphrase-env", PASSPHRASE_VARIABLE);
    }

    /** Runs the real command line, with a fixed clock and a fake environment and no terminal. */
    private int execute(Map<String, String> environment, String... args) {
        CommandLine.IFactory factory = new CommandLine.IFactory() {
            @Override
            public <K> K create(Class<K> type) throws Exception {
                if (type == InitRootCommand.class) {
                    return type.cast(new InitRootCommand(
                            new Passphrases(environment, () -> null),
                            Clock.fixed(NOW, ZoneOffset.UTC),
                            new SecureRandom()));
                }
                return CommandLine.defaultFactory().create(type);
            }
        };
        CommandLine commandLine = CaCli.commandLine(factory);
        commandLine.setOut(new PrintWriter(out, true));
        commandLine.setErr(new PrintWriter(err, true));
        return commandLine.execute(args);
    }

    private static X509Certificate readPem(Path file) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(Files.readAllBytes(file)));
    }

    private static KeyStore loadKeyStore(Path file, String passphrase) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(file)) {
            keyStore.load(in, passphrase.toCharArray());
        }
        return keyStore;
    }
}
