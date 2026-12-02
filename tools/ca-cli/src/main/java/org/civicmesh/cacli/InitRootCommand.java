package org.civicmesh.cacli;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import javax.crypto.spec.PBEParameterSpec;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.RootCaCertificates;
import org.jspecify.annotations.Nullable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code ca-cli init-root}: creates the root CA key pair and its self-signed certificate.
 *
 * <p>Outputs, in the chosen directory:
 *
 * <ul>
 *   <li>{@value #KEYSTORE_FILE} — the private key and certificate, in a passphrase-encrypted PKCS #12 file readable
 *       only by its owner. Keep it offline.
 *   <li>{@value #CERTIFICATE_FILE} — the certificate alone, in PEM. Public: it is distributed to every trust store.
 * </ul>
 */
@Command(
        name = "init-root",
        mixinStandardHelpOptions = true,
        description = "Create the root CA key pair and self-signed certificate.")
class InitRootCommand implements Callable<Integer> {

    static final String KEYSTORE_FILE = "root-ca.p12";
    static final String CERTIFICATE_FILE = "root-ca.crt";
    static final String KEY_ALIAS = "root-ca";

    @Spec
    private CommandSpec spec;

    @Option(
            names = "--out-dir",
            required = true,
            description = "Directory for the generated files. Must be outside any git repository.")
    private Path outDir;

    @Option(
            names = "--common-name",
            defaultValue = "CivicMesh Root CA R1",
            description = "Common name of the root CA (default: ${DEFAULT-VALUE}).")
    private String commonName;

    @Option(
            names = "--passphrase-env",
            paramLabel = "VARIABLE",
            description = "Read the keystore passphrase from this environment variable instead of prompting.")
    private @Nullable String passphraseEnvironmentVariable;

    private final Passphrases passphrases;
    private final Clock clock;
    private final SecureRandom random;

    /** Used by picocli when the tool runs for real. */
    InitRootCommand() {
        this(new Passphrases(System.getenv(), System::console), Clock.systemUTC(), new SecureRandom());
    }

    InitRootCommand(Passphrases passphrases, Clock clock, SecureRandom random) {
        this.passphrases = passphrases;
        this.clock = clock;
        this.random = random;
    }

    @Override
    public Integer call() throws IOException, GeneralSecurityException {
        Path keystoreFile = outDir.resolve(KEYSTORE_FILE);
        Path certificateFile = outDir.resolve(CERTIFICATE_FILE);

        // Validate everything that can fail BEFORE generating keys or asking for a passphrase.
        SecureFiles.requireOutsideGitWorkingTree(outDir);
        SecureFiles.createPrivateDirectory(outDir);
        SecureFiles.requireAbsent(List.of(keystoreFile, certificateFile));

        char[] passphrase = passphrases.newPassphrase(passphraseEnvironmentVariable);
        try {
            KeyPair keyPair = KeyPairs.generate(RootCaCertificates.KEY_CURVE, random);
            X509Certificate certificate = RootCaCertificates.selfSign(keyPair, commonName, clock.instant(), random);

            SecureFiles.writePrivate(keystoreFile, pkcs12(keyPair, certificate, passphrase));
            SecureFiles.writePublic(
                    certificateFile, CertificateEncoding.toPem(certificate).getBytes(StandardCharsets.US_ASCII));

            printSummary(certificate, keystoreFile, certificateFile);
            return 0;
        } finally {
            Arrays.fill(passphrase, '\0'); // do not leave the passphrase in memory longer than needed
        }
    }

    /**
     * A PKCS #12 keystore holding the private key and its certificate.
     *
     * <p>The key is encrypted with AES-256 under a key derived from the passphrase by PBKDF2-HMAC-SHA256 with
     * {@value CaCli#PBKDF2_ITERATIONS} iterations (OWASP's current recommendation), instead of the JDK default of
     * 10,000: every passphrase an attacker tries against a stolen file costs 60 times more. The file-level MAC uses the
     * same count, and the public certificate is stored unencrypted — see {@link CaCli#hardenPkcs12Defaults()}.
     */
    private byte[] pkcs12(KeyPair keyPair, X509Certificate certificate, char[] passphrase)
            throws IOException, GeneralSecurityException {
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        var protection = new KeyStore.PasswordProtection(
                passphrase, "PBEWithHmacSHA256AndAES_256", new PBEParameterSpec(salt, CaCli.PBKDF2_ITERATIONS));

        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setEntry(
                KEY_ALIAS,
                new KeyStore.PrivateKeyEntry(keyPair.getPrivate(), new Certificate[] {certificate}),
                protection);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        keyStore.store(out, passphrase);
        return out.toByteArray();
    }

    private void printSummary(X509Certificate certificate, Path keystoreFile, Path certificateFile) {
        PrintWriter out = spec.commandLine().getOut();
        out.println("Root CA created.");
        out.println();
        out.println("  Subject:      " + certificate.getSubjectX500Principal().getName());
        out.println(
                "  Serial:       " + certificate.getSerialNumber().toString(16).toUpperCase());
        out.println("  Valid from:   " + certificate.getNotBefore().toInstant());
        out.println("  Valid until:  " + certificate.getNotAfter().toInstant());
        out.println("  SHA-256:      " + CertificateEncoding.sha256Fingerprint(certificate));
        out.println();
        out.println("  Private key:  " + keystoreFile.toAbsolutePath() + "  (keep offline)");
        out.println("  Certificate:  " + certificateFile.toAbsolutePath() + "  (public)");
        out.println();
        out.println("Record the SHA-256 fingerprint in the key ceremony log. Anyone installing the root certificate");
        out.println("must compare it with this value.");
        out.flush();
    }
}
