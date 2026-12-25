package org.civicmesh.trustca;

import java.time.Duration;
import java.time.Instant;
import org.civicmesh.pki.SoftHsm;
import org.civicmesh.trustca.ca.TestPki;
import org.springframework.test.context.DynamicPropertyRegistry;

/**
 * One valid issuing CA token, created once per test JVM, for tests that start the whole application.
 *
 * <p>Call {@link #register} from a {@code @DynamicPropertySource} method.
 */
public final class TestIssuingCaToken {

    private static TestPki pki;
    private static Long slot;

    private TestIssuingCaToken() {}

    /** The PKI behind the token. A month old, so tests can also issue certificates that have already expired. */
    public static synchronized TestPki pki() {
        if (pki == null) {
            pki = TestPki.createdAt(Instant.now().minus(Duration.ofDays(30)));
        }
        return pki;
    }

    private static synchronized long slot() {
        if (slot == null) {
            slot = pki().createIssuingCaToken();
        }
        return slot;
    }

    public static void register(DynamicPropertyRegistry registry) {
        registry.add("civicmesh.trust-ca.issuing-ca.pkcs11-library", SoftHsm.LIBRARY::toString);
        registry.add("civicmesh.trust-ca.issuing-ca.slot", TestIssuingCaToken::slot);
        registry.add("civicmesh.trust-ca.issuing-ca.pin", () -> SoftHsm.PIN);
    }
}
