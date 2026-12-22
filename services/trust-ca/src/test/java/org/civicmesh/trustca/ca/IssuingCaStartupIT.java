package org.civicmesh.trustca.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.civicmesh.pki.CaKeyAliases;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.Pkcs11Token;
import org.civicmesh.pki.RootCaCertificates;
import org.civicmesh.pki.SoftHsm;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TrustCaApplication;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Starts the real application against real SoftHSM2 tokens: it must come up with a valid issuing CA and refuse to come
 * up without one.
 */
@ExtendWith(OutputCaptureExtension.class)
class IssuingCaStartupIT {

    @Test
    void startsWithAnIssuingCaWhoseKeyStaysInTheToken(CapturedOutput output) {
        long slot = TestPki.createdAt(Instant.now()).createIssuingCaToken();

        try (ConfigurableApplicationContext context = start(slot, SoftHsm.PIN)) {
            IssuingCa issuingCa = context.getBean(IssuingCa.class);

            assertThat(issuingCa.certificate().getSubjectX500Principal().getName())
                    .contains("CN=Test Issuing CA");
            assertThat(issuingCa.privateKey().getEncoded())
                    .as("not extractable")
                    .isNull();
            assertThat(output).contains("Loaded IssuingCa[subject=").doesNotContain(SoftHsm.PIN);
        }
    }

    @Test
    void refusesAWrongPinAndNeverPrintsIt(CapturedOutput output) {
        long slot = TestPki.createdAt(Instant.now()).createIssuingCaToken();

        assertRefusesToStart(slot, "this-is-not-the-pin");

        assertThat(output).contains("Wrong PIN for token slot " + slot).doesNotContain("this-is-not-the-pin");
    }

    @Test
    void refusesAnEmptyTokenAndSaysWhatToDo(CapturedOutput output) {
        assertRefusesToStart(SoftHsm.newToken(), SoftHsm.PIN);

        assertThat(output)
                .contains("APPLICATION FAILED TO START")
                .contains("holds no issuing CA key")
                .contains("issuing CA key ceremony");
    }

    @Test
    void refusesTheRootTokenAndSaysItMustStayOffline(CapturedOutput output) {
        long slot = SoftHsm.newToken();
        Pkcs11Token token = Pkcs11Token.open(SoftHsm.LIBRARY, slot, SoftHsm.PIN.toCharArray());
        KeyPair keys = token.generateKeyPair(EcCurve.P384);
        var root = RootCaCertificates.selfSign(keys, "Root", Instant.now(), new java.security.SecureRandom());
        token.store(CaKeyAliases.ROOT_CA, keys.getPrivate(), List.of(root));

        assertRefusesToStart(slot, SoftHsm.PIN);

        assertThat(output).contains("ROOT CA key").contains("must stay offline");
    }

    @Test
    void refusesToStartWhenTheTokenIsNotConfigured(CapturedOutput output) {
        assertThatThrownBy(() -> start()).isInstanceOf(RuntimeException.class);

        assertThat(output).contains("APPLICATION FAILED TO START").contains("civicmesh.trust-ca.issuing-ca");
    }

    private static void assertRefusesToStart(long slot, String pin) {
        assertThatThrownBy(() -> start(slot, pin)).hasStackTraceContaining(InvalidIssuingCaException.class.getName());
    }

    private static ConfigurableApplicationContext start(long slot, String pin) {
        String prefix = "--civicmesh.trust-ca.issuing-ca.";
        return start(prefix + "pkcs11-library=" + SoftHsm.LIBRARY, prefix + "slot=" + slot, prefix + "pin=" + pin);
    }

    /** Starts the real application on a random port, with a real database plus the given arguments. */
    private static ConfigurableApplicationContext start(String... arguments) {
        List<String> all = new ArrayList<>(List.of("--server.port=0"));
        all.addAll(List.of(TestDatabase.arguments()));
        all.addAll(List.of(arguments));
        return new SpringApplicationBuilder(TrustCaApplication.class).run(all.toArray(String[]::new));
    }
}
