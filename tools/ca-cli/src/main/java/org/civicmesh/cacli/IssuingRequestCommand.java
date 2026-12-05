package org.civicmesh.cacli;

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.Callable;
import org.bouncycastle.asn1.x500.X500Name;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.DistinguishedNames;
import org.civicmesh.pki.IssuingCaCertificates;
import org.civicmesh.pki.KeyPairs;
import org.jspecify.annotations.Nullable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code ca-cli issuing-request}: step 1 of 3 — runs on the trust-ca host.
 *
 * <p>Generates the issuing CA key pair where it will live, so the private key never travels. Writes:
 *
 * <ul>
 *   <li>{@value #KEYSTORE_FILE} — the private key with a placeholder certificate (stays on this host);
 *   <li>{@value #REQUEST_FILE} — the CSR, public, carried to the offline root machine for {@code issuing-sign}.
 * </ul>
 */
@Command(
        name = "issuing-request",
        mixinStandardHelpOptions = true,
        description = "Step 1/3 (trust-ca host): generate the issuing CA key and a certificate signing request.")
class IssuingRequestCommand implements Callable<Integer> {

    static final String KEYSTORE_FILE = "issuing-ca.p12";
    static final String REQUEST_FILE = "issuing-ca.csr";
    static final String KEY_ALIAS = "issuing-ca";

    /** The CSR subject is informational only: the root decides the real name when signing (ADR-0007). */
    static final X500Name PENDING_SUBJECT = DistinguishedNames.issuingCa("CivicMesh Issuing CA (pending signature)");

    @Spec
    private CommandSpec spec;

    @Option(
            names = "--out-dir",
            required = true,
            description = "Directory for the generated files. Must be outside any git repository.")
    private Path outDir;

    @Option(
            names = "--passphrase-env",
            paramLabel = "VARIABLE",
            description = "Read the new keystore passphrase from this environment variable instead of prompting.")
    private @Nullable String passphraseEnvironmentVariable;

    private final CliContext context;

    IssuingRequestCommand(CliContext context) {
        this.context = context;
    }

    @Override
    public Integer call() throws Exception {
        Path keystoreFile = outDir.resolve(KEYSTORE_FILE);
        Path requestFile = outDir.resolve(REQUEST_FILE);
        SecureFiles.requireOutsideGitWorkingTree(outDir);
        SecureFiles.createPrivateDirectory(outDir);
        SecureFiles.requireAbsent(List.of(keystoreFile, requestFile));

        char[] passphrase = context.passphrases().newPassphrase(passphraseEnvironmentVariable, "issuing CA keystore");
        try {
            KeyPair keyPair = KeyPairs.generate(IssuingCaCertificates.KEY_CURVE, context.random());
            X509Certificate placeholder = PendingCertificates.selfSigned(
                    keyPair, PENDING_SUBJECT, context.clock().instant(), context.random());
            String request =
                    CertificateRequests.toPem(CertificateRequests.create(keyPair, PENDING_SUBJECT, context.random()));

            SecureFiles.writePrivate(
                    keystoreFile,
                    Keystores.write(
                            KEY_ALIAS, keyPair.getPrivate(), List.of(placeholder), passphrase, context.random()));
            SecureFiles.writePublic(requestFile, request.getBytes(StandardCharsets.US_ASCII));

            PrintWriter out = spec.commandLine().getOut();
            out.println("Issuing CA key and certificate signing request created.");
            out.println();
            out.println("  Private key:  " + keystoreFile.toAbsolutePath() + "  (stays on this host)");
            out.println("  Request:      " + requestFile.toAbsolutePath() + "  (public)");
            out.println();
            out.println("Next: carry the request to the offline root machine and run 'ca-cli issuing-sign'.");
            out.flush();
            return 0;
        } finally {
            Passphrases.wipe(passphrase);
        }
    }
}
