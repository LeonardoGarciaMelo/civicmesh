package org.civicmesh.trustca.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509CRL;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.civicmesh.pki.RevocationLists;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

@ExtendWith(OutputCaptureExtension.class)
class RootRevocationListTest {

    private static final Instant NOW = Instant.now();

    @TempDir
    Path dir;

    private final TestPki pki = TestPki.createdAt(NOW.minus(Duration.ofDays(1)));
    private final IssuingCa issuingCa = new IssuingCa(pki.issuingKeys.getPrivate(), pki.issuing, pki.root);

    @Test
    void publishesAListSignedByOurRoot(CapturedOutput output) throws Exception {
        X509CRL crl = sign(pki, Duration.ofDays(365));

        RootRevocationList list = load(crl);
        list.warnIfNotUsable();

        assertThat(list.crl()).hasValue(crl);
        assertThat(output).doesNotContain("WARN", "ERROR");
    }

    @Test
    void refusesAListFromAnotherRootOrThatCannotBeRead() {
        assertThatThrownBy(() -> load(sign(TestPki.createdAt(NOW), Duration.ofDays(365))))
                .isInstanceOf(InvalidRootCrlException.class)
                .hasMessageContaining("not signed by");
        assertThatThrownBy(() ->
                        new RootRevocationList(dir.resolve("missing.crl").toString(), issuingCa, Clock.systemUTC()))
                .isInstanceOf(InvalidRootCrlException.class)
                .hasMessageContaining("cannot be read");
    }

    @Test
    void refusesToRunAnIssuingCaThatTheRootRevoked() {
        var ourselves = new RevocationLists.Entry(pki.issuing.getSerialNumber(), NOW, 2);

        assertThatThrownBy(() -> load(sign(pki, Duration.ofDays(365), ourselves)))
                .isInstanceOf(InvalidRootCrlException.class)
                .hasMessageContaining("revoked this service's issuing CA");
    }

    @Test
    void warnsAboutAListThatIsMissingOrEndsSoon(CapturedOutput output) throws Exception {
        new RootRevocationList("", issuingCa, Clock.systemUTC()).warnIfNotUsable();
        assertThat(output).contains("No root CRL is configured");

        load(sign(pki, Duration.ofDays(29))).warnIfNotUsable();
        assertThat(output).contains("The root CRL expires on");

        var later = Clock.offset(Clock.systemUTC(), Duration.ofDays(30));
        Path file = write(sign(pki, Duration.ofDays(29)));
        new RootRevocationList(file.toString(), issuingCa, later).warnIfNotUsable();
        assertThat(output).contains("The root CRL expired on");
    }

    private RootRevocationList load(X509CRL crl) throws Exception {
        return new RootRevocationList(write(crl).toString(), issuingCa, Clock.systemUTC());
    }

    private Path write(X509CRL crl) throws Exception {
        return Files.writeString(dir.resolve("root.crl"), RevocationLists.toPem(crl));
    }

    private static X509CRL sign(TestPki pki, Duration lifetime, RevocationLists.Entry... entries) {
        return RevocationLists.sign(
                pki.root, pki.rootKeys.getPrivate(), 1, List.of(entries), NOW, lifetime, new SecureRandom());
    }
}
