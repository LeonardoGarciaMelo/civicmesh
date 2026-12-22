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
import org.civicmesh.pki.CaKeyAliases;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.IssuingCaCertificates;
import org.civicmesh.pki.Pkcs11Token;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code ca-cli issuing-install}: step 3 of 3 — runs on the trust-ca host.
 *
 * <p>Replaces the placeholder certificate in the issuing CA token with the chain {@code [issuing CA, root CA]},
 * after checking that the certificate belongs to the stored key and validates up to the given root.
 */
@Command(
        name = "issuing-install",
        mixinStandardHelpOptions = true,
        description = "Step 3/3 (trust-ca host): install the signed certificate chain into the issuing CA token.")
class IssuingInstallCommand implements Callable<Integer> {

    @Spec
    private CommandSpec spec;

    @Mixin
    private TokenOptions tokenOptions;

    @Option(names = "--certificate", required = true, description = "The certificate created by 'issuing-sign'.")
    private Path certificateFile;

    @Option(
            names = "--root-certificate",
            required = true,
            description = "The root CA certificate (root-ca.crt). Compare its fingerprint with the ceremony log.")
    private Path rootCertificateFile;

    private final CliContext context;

    IssuingInstallCommand(CliContext context) {
        this.context = context;
    }

    @Override
    public Integer call() throws Exception {
        X509Certificate issuing = PemFiles.readCertificate(certificateFile);
        X509Certificate root = PemFiles.readCertificate(rootCertificateFile);

        Pkcs11Token token = tokenOptions.open(context.pins(), "issuing CA");
        KeyStore.PrivateKeyEntry entry = token.find(CaKeyAliases.ISSUING_CA)
                .orElseThrow(() -> new CliException("The token in slot " + token.slot()
                        + " holds no issuing CA key. Was 'ca-cli issuing-request' run on it?"));

        // 1. The certificate must certify the key in this token — not some other key.
        if (!issuing.getPublicKey().equals(entry.getCertificate().getPublicKey())) {
            throw new CliException(certificateFile + " certifies a different key than the one in token slot "
                    + token.slot() + ". Was it signed from another request?");
        }
        // 2. It must be an issuing CA certificate: a CA that cannot create further CAs.
        if (issuing.getBasicConstraints() != IssuingCaCertificates.PATH_LENGTH) {
            throw new CliException(certificateFile + " is not an issuing CA certificate (expected pathLen 0).");
        }
        // 3. It must chain up to the root, validated as relying parties will (RFC 5280 §6).
        validateChain(issuing, root);

        // Only the certificates are replaced; the private key stays where it was generated.
        token.store(CaKeyAliases.ISSUING_CA, entry.getPrivateKey(), List.of(issuing, root));

        PrintWriter out = spec.commandLine().getOut();
        out.println("Issuing CA certificate chain installed in token slot " + token.slot() + ".");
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
