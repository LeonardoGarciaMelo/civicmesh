package org.civicmesh.cacli;

import java.io.PrintWriter;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.Callable;
import org.bouncycastle.asn1.x500.X500Name;
import org.civicmesh.pki.CaKeyAliases;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.DistinguishedNames;
import org.civicmesh.pki.IssuingCaCertificates;
import org.civicmesh.pki.Pkcs11Token;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code ca-cli issuing-request}: step 1 of 3 — runs on the trust-ca host.
 *
 * <p>Generates the issuing CA key inside the host's own HSM token, where it stays, and writes a CSR: public, carried to
 * the offline root machine for {@code issuing-sign}.
 */
@Command(
        name = "issuing-request",
        mixinStandardHelpOptions = true,
        description = "Step 1/3 (trust-ca host): generate the issuing CA key and a certificate signing request.")
class IssuingRequestCommand implements Callable<Integer> {

    /** The CSR subject is informational only: the root decides the real name when signing (ADR-0007). */
    static final X500Name PENDING_SUBJECT = DistinguishedNames.issuingCa("CivicMesh Issuing CA (pending signature)");

    @Spec
    private CommandSpec spec;

    @Mixin
    private TokenOptions tokenOptions;

    @Option(
            names = "--out",
            required = true,
            description = "File for the certificate signing request (PEM). Must be outside any git repository.")
    private Path requestFile;

    private final CliContext context;

    IssuingRequestCommand(CliContext context) {
        this.context = context;
    }

    @Override
    public Integer call() throws Exception {
        OutputFiles.prepare(requestFile);
        Pkcs11Token token = tokenOptions.open(context.pins(), "issuing CA");
        if (token.find(CaKeyAliases.ISSUING_CA).isPresent()) {
            throw new CliException("The token already holds an issuing CA key; use a new token for a new issuing CA.");
        }

        KeyPair keyPair = token.generateKeyPair(IssuingCaCertificates.KEY_CURVE);
        String request =
                CertificateRequests.toPem(CertificateRequests.create(keyPair, PENDING_SUBJECT, context.random()));
        X509Certificate placeholder = PendingCertificates.selfSigned(
                keyPair, PENDING_SUBJECT, context.clock().instant(), context.random());
        token.store(CaKeyAliases.ISSUING_CA, keyPair.getPrivate(), List.of(placeholder));
        OutputFiles.write(requestFile, request);

        PrintWriter out = spec.commandLine().getOut();
        out.println("Issuing CA key and certificate signing request created.");
        out.println();
        out.println("  Private key:  in token slot " + token.slot() + ", not extractable");
        out.println("  Request:      " + requestFile.toAbsolutePath() + "  (public)");
        out.println();
        out.println("Next: carry the request to the offline root machine and run 'ca-cli issuing-sign'.");
        out.flush();
        return 0;
    }
}
