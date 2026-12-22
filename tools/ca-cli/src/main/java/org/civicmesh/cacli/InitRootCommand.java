package org.civicmesh.cacli;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.Callable;
import org.civicmesh.pki.CaKeyAliases;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.Pkcs11Token;
import org.civicmesh.pki.RootCaCertificates;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code ca-cli init-root}: creates the root CA.
 *
 * <p>The key pair is generated inside the root's HSM token and never leaves it; the self-signed certificate is stored
 * next to it and also written as a PEM file, to be distributed to every trust store.
 */
@Command(
        name = "init-root",
        mixinStandardHelpOptions = true,
        description = "Create the root CA key and self-signed certificate (offline machine, root token).")
class InitRootCommand implements Callable<Integer> {

    @Spec
    private CommandSpec spec;

    @Mixin
    private TokenOptions tokenOptions;

    @Option(
            names = "--out",
            required = true,
            description = "File for the root certificate (PEM). Must be outside any git repository.")
    private Path certificateFile;

    @Option(
            names = "--common-name",
            defaultValue = "CivicMesh Root CA R1",
            description = "Common name of the root CA (default: ${DEFAULT-VALUE}).")
    private String commonName;

    private final CliContext context;

    InitRootCommand(CliContext context) {
        this.context = context;
    }

    @Override
    public Integer call() throws IOException {
        // Everything that can fail is checked BEFORE a key is generated in the token.
        if (commonName.isBlank()) {
            throw new CliException("--common-name must not be blank.");
        }
        OutputFiles.prepare(certificateFile);
        Pkcs11Token token = tokenOptions.open(context.pins(), "root CA");
        if (token.find(CaKeyAliases.ROOT_CA).isPresent()) {
            throw new CliException("The token already holds a root CA; refusing to create another one in it.");
        }

        KeyPair keyPair = token.generateKeyPair(RootCaCertificates.KEY_CURVE);
        X509Certificate certificate =
                RootCaCertificates.selfSign(keyPair, commonName, context.clock().instant(), context.random());
        token.store(CaKeyAliases.ROOT_CA, keyPair.getPrivate(), List.of(certificate));
        OutputFiles.write(certificateFile, CertificateEncoding.toPem(certificate));

        PrintWriter out = spec.commandLine().getOut();
        out.println("Root CA created.");
        out.println();
        Summaries.certificate(out, certificate);
        out.println();
        out.println("  Private key:  in token slot " + token.slot() + ", not extractable  (keep the token offline)");
        out.println("  Certificate:  " + certificateFile.toAbsolutePath() + "  (public)");
        out.println();
        out.println("Record the SHA-256 fingerprint in the key ceremony log. Anyone installing the root");
        out.println("certificate must compare it with this value.");
        out.flush();
        return 0;
    }
}
