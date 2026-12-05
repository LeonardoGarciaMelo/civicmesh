package org.civicmesh.cacli;

import java.io.PrintWriter;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import org.civicmesh.pki.CertificateEncoding;
import org.jspecify.annotations.Nullable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code ca-cli issuing-install}: step 3 of 3 — runs on the trust-ca host.
 *
 * <p>Replaces the placeholder certificate in the issuing CA keystore with the chain {@code [issuing CA, root CA]},
 * after checking that the certificate belongs to the stored key and validates up to the given root.
 */
@Command(
        name = "issuing-install",
        mixinStandardHelpOptions = true,
        description = "Step 3/3 (trust-ca host): install the signed certificate chain into the issuing CA keystore.")
class IssuingInstallCommand implements Callable<Integer> {

    @Spec
    private CommandSpec spec;

    @Option(names = "--keystore", required = true, description = "The keystore created by 'issuing-request'.")
    private Path keystoreFile;

    @Option(names = "--certificate", required = true, description = "The certificate created by 'issuing-sign'.")
    private Path certificateFile;

    @Option(
            names = "--root-certificate",
            required = true,
            description = "The root CA certificate (root-ca.crt). Compare its fingerprint with the ceremony log.")
    private Path rootCertificateFile;

    @Option(
            names = "--passphrase-env",
            paramLabel = "VARIABLE",
            description = "Read the keystore passphrase from this environment variable instead of prompting.")
    private @Nullable String passphraseEnvironmentVariable;

    private final CliContext context;

    IssuingInstallCommand(CliContext context) {
        this.context = context;
    }

    @Override
    public Integer call() throws Exception {
        X509Certificate issuing = PemFiles.readCertificate(certificateFile);
        X509Certificate root = PemFiles.readCertificate(rootCertificateFile);

        char[] passphrase =
                context.passphrases().existingPassphrase(passphraseEnvironmentVariable, "issuing CA keystore");
        try {
            KeyStore.PrivateKeyEntry entry = Keystores.readSingleKey(keystoreFile, passphrase);

            // 1. The certificate must certify the key in this keystore — not some other key.
            if (!issuing.getPublicKey().equals(entry.getCertificate().getPublicKey())) {
                throw new CliException(certificateFile + " certifies a different key than the one in " + keystoreFile
                        + ". Was it signed from another request?");
            }
            // 2. It must be an issuing CA certificate: a CA that cannot create further CAs.
            if (issuing.getBasicConstraints() != 0) {
                throw new CliException(certificateFile + " is not an issuing CA certificate (expected pathLen 0).");
            }
            // 3. It must chain up to the root, validated as relying parties will (RFC 5280 §6).
            validateChain(issuing, root);

            SecureFiles.replacePrivate(
                    keystoreFile,
                    Keystores.write(
                            IssuingRequestCommand.KEY_ALIAS,
                            entry.getPrivateKey(),
                            List.of(issuing, root),
                            passphrase,
                            context.random()));
        } finally {
            Passphrases.wipe(passphrase);
        }

        PrintWriter out = spec.commandLine().getOut();
        out.println("Issuing CA certificate chain installed in " + keystoreFile.toAbsolutePath() + ".");
        out.println();
        Summaries.certificate(out, issuing);
        out.println();
        out.println("  Root SHA-256: " + CertificateEncoding.sha256Fingerprint(root));
        out.println();
        out.println("Check that the root fingerprint matches the key ceremony log.");
        out.flush();
        return 0;
    }

    private void validateChain(X509Certificate issuing, X509Certificate root) throws Exception {
        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(issuing));
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        // Revocation of the issuing CA (root CRL) is checked by relying parties from step 1.7 on.
        parameters.setRevocationEnabled(false);
        parameters.setDate(Date.from(context.clock().instant()));
        try {
            CertPathValidator.getInstance("PKIX").validate(path, parameters);
        } catch (CertPathValidatorException e) {
            throw new CliException(
                    certificateFile + " does not validate against " + rootCertificateFile + ": " + e.getMessage());
        }
    }
}
