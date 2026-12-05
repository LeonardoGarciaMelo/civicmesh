package org.civicmesh.cacli;

import java.io.PrintWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.Callable;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.InvalidCertificateRequestException;
import org.civicmesh.pki.IssuingCaCertificates;
import org.jspecify.annotations.Nullable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code ca-cli issuing-sign}: step 2 of 3 — runs on the offline root machine.
 *
 * <p>Checks the issuing CA's CSR (proof of possession, P-384 key), then signs a certificate for its key with the root
 * key. The name in the CSR is ignored: the subject comes from {@code --common-name} (ADR-0007).
 */
@Command(
        name = "issuing-sign",
        mixinStandardHelpOptions = true,
        description = "Step 2/3 (offline root machine): sign the issuing CA certificate with the root key.")
class IssuingSignCommand implements Callable<Integer> {

    /** Where relying parties will fetch the root CRL; served by trust-ca from step 1.7 on. */
    static final String DEFAULT_ROOT_CRL_URL = "http://pki.civicmesh.test/crl/root-ca.crl";

    @Spec
    private CommandSpec spec;

    @Option(names = "--root-keystore", required = true, description = "The root CA keystore (root-ca.p12).")
    private Path rootKeystore;

    @Option(names = "--csr", required = true, description = "The request created by 'issuing-request'.")
    private Path requestFile;

    @Option(
            names = "--out",
            required = true,
            description = "File for the signed certificate (PEM). Must be outside any git repository.")
    private Path certificateFile;

    @Option(
            names = "--common-name",
            defaultValue = "CivicMesh Issuing CA 1",
            description = "Common name of the issuing CA (default: ${DEFAULT-VALUE}).")
    private String commonName;

    @Option(
            names = "--root-crl-url",
            defaultValue = DEFAULT_ROOT_CRL_URL,
            description = "URL of the root CRL, written into the certificate (default: ${DEFAULT-VALUE}).")
    private URI rootCrlUrl;

    @Option(
            names = "--passphrase-env",
            paramLabel = "VARIABLE",
            description = "Read the root keystore passphrase from this environment variable instead of prompting.")
    private @Nullable String passphraseEnvironmentVariable;

    private final CliContext context;

    IssuingSignCommand(CliContext context) {
        this.context = context;
    }

    @Override
    public Integer call() throws Exception {
        Path outDir = certificateFile.toAbsolutePath().getParent();
        SecureFiles.requireOutsideGitWorkingTree(outDir);
        SecureFiles.requireAbsent(List.of(certificateFile));
        if (!"http".equals(rootCrlUrl.getScheme())) {
            // RFC 5280 §4.2.1.13 practice: CRLs are signed, so HTTP is safe — and HTTPS would make checking a
            // certificate depend on validating another certificate first.
            throw new CliException("--root-crl-url must be an http:// URL.");
        }

        // Check the request before touching the root key.
        PublicKey issuingKey;
        try {
            issuingKey = CertificateRequests.verifiedPublicKey(
                    PemFiles.readCertificateRequest(requestFile), IssuingCaCertificates.KEY_CURVE);
        } catch (InvalidCertificateRequestException e) {
            throw new CliException("Rejected request " + requestFile + ": " + e.getMessage());
        }

        char[] passphrase = context.passphrases().existingPassphrase(passphraseEnvironmentVariable, "root CA keystore");
        KeyStore.PrivateKeyEntry root;
        try {
            root = Keystores.readSingleKey(rootKeystore, passphrase);
        } finally {
            Passphrases.wipe(passphrase);
        }

        X509Certificate rootCertificate = (X509Certificate) root.getCertificate();
        X509Certificate issuing;
        try {
            issuing = IssuingCaCertificates.sign(
                    rootCertificate,
                    root.getPrivateKey(),
                    issuingKey,
                    commonName,
                    rootCrlUrl,
                    context.clock().instant(),
                    context.random());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new CliException(e.getMessage());
        }

        SecureFiles.writePublic(
                certificateFile, CertificateEncoding.toPem(issuing).getBytes(StandardCharsets.US_ASCII));

        PrintWriter out = spec.commandLine().getOut();
        out.println("Issuing CA certificate signed.");
        out.println();
        Summaries.certificate(out, issuing);
        out.println();
        out.println("  Certificate:  " + certificateFile.toAbsolutePath() + "  (public)");
        out.println();
        out.println("Record the serial and fingerprint in the key ceremony log. Next: carry the certificate");
        out.println("back to the trust-ca host and run 'ca-cli issuing-install'.");
        out.flush();
        return 0;
    }
}
