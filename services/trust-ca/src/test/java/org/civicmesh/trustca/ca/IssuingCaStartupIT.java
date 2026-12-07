package org.civicmesh.trustca.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TestIssuingCaKeystore;
import org.civicmesh.trustca.TrustCaApplication;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;

/** Starts the real application: it must come up with a valid issuing CA and refuse to come up without one. */
@ExtendWith(OutputCaptureExtension.class)
class IssuingCaStartupIT {

    private static final String KEYSTORE = "--civicmesh.trust-ca.issuing-ca.keystore=";
    private static final String PASSPHRASE = "--civicmesh.trust-ca.issuing-ca.passphrase=";

    @TempDir
    Path dir;

    @Test
    void startsWithAValidIssuingCaAndLogsOnlyPublicFacts(CapturedOutput output) {
        try (ConfigurableApplicationContext context =
                start(KEYSTORE + TestIssuingCaKeystore.path(), PASSPHRASE + TestPki.PASSPHRASE)) {
            IssuingCa issuingCa = context.getBean(IssuingCa.class);

            assertThat(issuingCa.certificate().getSubjectX500Principal().getName())
                    .contains("CN=Test Issuing CA");
            assertThat(output).contains("Loaded IssuingCa[subject=").doesNotContain(TestPki.PASSPHRASE);
        }
    }

    @Test
    void refusesToStartWhenTheKeystoreIsMissing(CapturedOutput output) {
        Path missing = dir.resolve("issuing-ca.p12");

        assertThatThrownBy(() -> start(KEYSTORE + missing, PASSPHRASE + TestPki.PASSPHRASE))
                .hasRootCauseInstanceOf(InvalidIssuingCaException.class);
        // The failure analyzer replaces the stack trace with a report that says what to do.
        assertThat(output)
                .contains("APPLICATION FAILED TO START")
                .contains(missing + ": does not exist")
                .contains("issuing CA key ceremony");
    }

    @Test
    void refusesToStartWithAWrongPassphraseAndNeverPrintsIt(CapturedOutput output) {
        String wrong = "this is not the passphrase";

        assertThatThrownBy(() -> start(KEYSTORE + TestIssuingCaKeystore.path(), PASSPHRASE + wrong))
                .hasRootCauseInstanceOf(InvalidIssuingCaException.class);
        assertThat(output).contains("wrong passphrase or damaged file").doesNotContain(wrong);
    }

    @Test
    void refusesToStartWhenTheIssuingCaIsNotConfigured(CapturedOutput output) {
        assertThatThrownBy(() -> start()).isInstanceOf(RuntimeException.class);
        assertThat(output).contains("APPLICATION FAILED TO START").contains("civicmesh.trust-ca.issuing-ca");
    }

    /** Starts the real application on a random port, with a real database plus the given arguments. */
    private static ConfigurableApplicationContext start(String... arguments) {
        List<String> all = new ArrayList<>(List.of("--server.port=0"));
        all.addAll(List.of(TestDatabase.arguments()));
        all.addAll(List.of(arguments));
        return new SpringApplicationBuilder(TrustCaApplication.class).run(all.toArray(String[]::new));
    }
}
