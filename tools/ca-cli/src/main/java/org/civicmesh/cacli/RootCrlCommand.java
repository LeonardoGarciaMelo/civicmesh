package org.civicmesh.cacli;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import org.civicmesh.pki.CaKeyAliases;
import org.civicmesh.pki.Pkcs11Token;
import org.civicmesh.pki.RevocationLists;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code ca-cli root-crl}: signs the root's list of revoked issuing CAs, on the offline root machine (ADR-0016).
 *
 * <p>The offline machine keeps no records, so the previous list is the record: its entries are carried over. Leaving it
 * out must be said explicitly, because forgetting it would silently bring revoked CAs back to life.
 */
@Command(
        name = "root-crl",
        mixinStandardHelpOptions = true,
        description = "Sign the root CA's certificate revocation list, valid for a year (offline root machine).")
class RootCrlCommand implements Callable<Integer> {

    /** The root is only taken out of the safe for the yearly ceremony, so its list must last until the next one. */
    static final Duration LIFETIME = Duration.ofDays(365);

    /** Reasons to revoke a CA (RFC 5280 §5.3.1). */
    enum Reason {
        CA_COMPROMISE(2),
        SUPERSEDED(4),
        CESSATION_OF_OPERATION(5);

        private final int code;

        Reason(int code) {
            this.code = code;
        }
    }

    static class Origin {
        @Option(names = "--previous", required = true, description = "The latest root CRL; its entries are kept.")
        private Path previous;

        @Option(names = "--first", required = true, description = "There is no earlier root CRL.")
        private boolean first;
    }

    static class Revocation {
        @Option(names = "--revoke", required = true, description = "Certificate of an issuing CA to revoke (PEM).")
        private Path certificateFile;

        @Option(names = "--reason", required = true, description = "Why: ${COMPLETION-CANDIDATES}.")
        private Reason reason;
    }

    @Spec
    private CommandSpec spec;

    @Mixin
    private TokenOptions tokenOptions;

    @ArgGroup(multiplicity = "1")
    private Origin origin;

    @ArgGroup(exclusive = false)
    private Revocation revocation;

    @Option(names = "--out", required = true, description = "File for the CRL (PEM). Outside any git repository.")
    private Path crlFile;

    private final CliContext context;

    RootCrlCommand(CliContext context) {
        this.context = context;
    }

    @Override
    public Integer call() throws Exception {
        OutputFiles.prepare(crlFile);
        X509Certificate revoked = revocation == null ? null : PemFiles.readCertificate(revocation.certificateFile);

        Pkcs11Token token = tokenOptions.open(context.pins(), "root CA");
        KeyStore.PrivateKeyEntry root = token.find(CaKeyAliases.ROOT_CA)
                .orElseThrow(() -> new CliException("The token in slot " + token.slot()
                        + " holds no root CA. Is this the root token, and was 'ca-cli init-root' run?"));
        X509Certificate rootCertificate = (X509Certificate) root.getCertificate();

        long number = 1;
        List<RevocationLists.Entry> entries = new ArrayList<>();
        if (origin.previous != null) {
            X509CRL previous = readPrevious(rootCertificate);
            number = RevocationLists.number(previous) + 1;
            entries.addAll(RevocationLists.entries(previous));
        }
        Instant now = context.clock().instant();
        if (revoked != null) {
            requireIssuedBy(rootCertificate, revoked);
            if (entries.stream().anyMatch(entry -> entry.serialNumber().equals(revoked.getSerialNumber()))) {
                throw new CliException(revocation.certificateFile + " is already on the previous list.");
            }
            entries.add(new RevocationLists.Entry(revoked.getSerialNumber(), now, revocation.reason.code));
        }

        X509CRL crl = RevocationLists.sign(
                rootCertificate, root.getPrivateKey(), number, entries, now, LIFETIME, context.random());
        OutputFiles.write(crlFile, RevocationLists.toPem(crl));

        PrintWriter out = spec.commandLine().getOut();
        out.println("Root CRL signed.");
        out.println();
        out.println("  Issuer:       " + crl.getIssuerX500Principal().getName());
        out.println("  Number:       " + number);
        out.println("  Valid until:  " + crl.getNextUpdate().toInstant());
        out.println("  Revoked:      " + entries.size());
        for (RevocationLists.Entry entry : entries) {
            out.println("    " + entry.serialNumber().toString(16).toUpperCase(Locale.ROOT) + "  " + entry.revokedAt());
        }
        out.println();
        out.println("  CRL:          " + crlFile.toAbsolutePath() + "  (public)");
        out.println();
        out.println("Record the number in the ceremony log and keep this file: the next list starts from it.");
        out.println("Next: carry it to the trust-ca host and set TRUST_CA_ROOT_CRL to its path.");
        out.flush();
        return 0;
    }

    private X509CRL readPrevious(X509Certificate rootCertificate) {
        try {
            return RevocationLists.read(Files.readAllBytes(origin.previous), rootCertificate);
        } catch (IOException e) {
            throw new CliException("Could not read " + origin.previous + ".");
        } catch (IllegalArgumentException e) {
            throw new CliException(origin.previous + ": " + e.getMessage());
        }
    }

    private void requireIssuedBy(X509Certificate root, X509Certificate certificate) {
        try {
            certificate.verify(root.getPublicKey());
        } catch (GeneralSecurityException e) {
            throw new CliException(revocation.certificateFile + " was not issued by this root CA.");
        }
        if (certificate.equals(root)) {
            // Nobody would look the root up in its own list: it is replaced in every trust store instead.
            throw new CliException("A root CA cannot revoke itself.");
        }
    }
}
