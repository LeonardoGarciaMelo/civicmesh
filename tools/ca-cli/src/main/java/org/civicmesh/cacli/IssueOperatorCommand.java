package org.civicmesh.cacli;

import java.io.PrintWriter;
import java.net.URI;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.concurrent.Callable;
import org.civicmesh.pki.CaKeyAliases;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.InvalidCertificateRequestException;
import org.civicmesh.pki.Pkcs11Token;
import org.civicmesh.pki.PkiEndpoints;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code ca-cli issue-operator}: certifies an operator's key, on the trust-ca host.
 *
 * <p>Bootstraps the first operator (ADR-0008): until one exists, nobody can be authorized through trust-ca's API. The
 * operator creates the key and CSR on their own machine; as everywhere, the private key never travels.
 */
@Command(
        name = "issue-operator",
        mixinStandardHelpOptions = true,
        description = "Issue a 7-day operator certificate from a CSR (trust-ca host, issuing token).")
class IssueOperatorCommand implements Callable<Integer> {

    @Spec
    private CommandSpec spec;

    @Mixin
    private TokenOptions tokenOptions;

    @Option(names = "--name", required = true, description = "The operator's name; the name in the CSR is ignored.")
    private String operatorName;

    @Option(names = "--csr", required = true, description = "The operator's certificate signing request (P-256 key).")
    private Path requestFile;

    @Option(
            names = "--out",
            required = true,
            description = "File for the certificate followed by the issuing CA's (PEM). Outside any git repository.")
    private Path certificateFile;

    @Option(
            names = "--pki-base-url",
            defaultValue = "http://pki.civicmesh.test",
            description = "Where the CRL and OCSP responder are published (default: ${DEFAULT-VALUE}).")
    private URI pkiBaseUrl;

    private final CliContext context;

    IssueOperatorCommand(CliContext context) {
        this.context = context;
    }

    @Override
    public Integer call() throws Exception {
        if (operatorName.isBlank()) {
            throw new CliException("--name must not be blank.");
        }
        OutputFiles.prepare(certificateFile);
        PublicKey operatorKey;
        try {
            operatorKey = CertificateRequests.verifiedPublicKey(
                    PemFiles.readCertificateRequest(requestFile), EndEntityCertificates.KEY_CURVE);
        } catch (InvalidCertificateRequestException e) {
            throw new CliException("Rejected request " + requestFile + ": " + e.getMessage());
        }

        Pkcs11Token token = tokenOptions.open(context.pins(), "issuing CA");
        KeyStore.PrivateKeyEntry issuing = token.find(CaKeyAliases.ISSUING_CA)
                .filter(entry -> entry.getCertificateChain().length == 2)
                .orElseThrow(() -> new CliException("The token in slot " + token.slot()
                        + " holds no installed issuing CA. Complete the ceremony first ('ca-cli issuing-install')."));
        X509Certificate issuingCertificate = (X509Certificate) issuing.getCertificate();
        X509Certificate certificate;
        try {
            certificate = EndEntityCertificates.operator(
                    issuingCertificate,
                    issuing.getPrivateKey(),
                    operatorKey,
                    operatorName,
                    PkiEndpoints.under(pkiBaseUrl),
                    context.clock().instant(),
                    context.random());
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new CliException(e.getMessage());
        }
        // The issuing CA's certificate goes along: servers trust only the root and need it to build the chain.
        OutputFiles.write(
                certificateFile,
                CertificateEncoding.toPem(certificate) + CertificateEncoding.toPem(issuingCertificate));

        PrintWriter out = spec.commandLine().getOut();
        out.println("Operator certificate issued.");
        out.println();
        Summaries.certificate(out, certificate);
        out.println();
        out.println("  Certificate:  " + certificateFile.toAbsolutePath() + "  (public)");
        out.println();
        out.println("Record the serial in the ceremony log: it is needed to revoke the certificate.");
        out.flush();
        return 0;
    }
}
