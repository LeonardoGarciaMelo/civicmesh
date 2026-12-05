package org.civicmesh.cacli;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.Callable;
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
        description = "Create the root CA key pair and self-signed certificate (offline machine).")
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
            description = "Read the new keystore passphrase from this environment variable instead of prompting.")
    private @Nullable String passphraseEnvironmentVariable;

    private final CliContext context;

    InitRootCommand(CliContext context) {
        this.context = context;
    }

    @Override
    public Integer call() throws IOException, GeneralSecurityException {
        Path keystoreFile = outDir.resolve(KEYSTORE_FILE);
        Path certificateFile = outDir.resolve(CERTIFICATE_FILE);

        // Validate everything that can fail BEFORE generating keys or asking for a passphrase.
        SecureFiles.requireOutsideGitWorkingTree(outDir);
        SecureFiles.createPrivateDirectory(outDir);
        SecureFiles.requireAbsent(List.of(keystoreFile, certificateFile));

        char[] passphrase = context.passphrases().newPassphrase(passphraseEnvironmentVariable, "root CA keystore");
        try {
            KeyPair keyPair = KeyPairs.generate(RootCaCertificates.KEY_CURVE, context.random());
            X509Certificate certificate = RootCaCertificates.selfSign(
                    keyPair, commonName, context.clock().instant(), context.random());

            SecureFiles.writePrivate(
                    keystoreFile,
                    Keystores.write(
                            KEY_ALIAS, keyPair.getPrivate(), List.of(certificate), passphrase, context.random()));
            SecureFiles.writePublic(
                    certificateFile, CertificateEncoding.toPem(certificate).getBytes(StandardCharsets.US_ASCII));

            PrintWriter out = spec.commandLine().getOut();
            out.println("Root CA created.");
            out.println();
            Summaries.certificate(out, certificate);
            out.println();
            out.println("  Private key:  " + keystoreFile.toAbsolutePath() + "  (keep offline)");
            out.println("  Certificate:  " + certificateFile.toAbsolutePath() + "  (public)");
            out.println();
            out.println("Record the SHA-256 fingerprint in the key ceremony log. Anyone installing the root");
            out.println("certificate must compare it with this value.");
            out.flush();
            return 0;
        } finally {
            Passphrases.wipe(passphrase); // do not leave the passphrase in memory longer than needed
        }
    }
}
