package org.civicmesh.trustca;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import org.civicmesh.trustca.ca.TestPki;
import org.springframework.test.context.DynamicPropertyRegistry;

/**
 * One valid issuing CA keystore, generated once per test JVM, for tests that start the whole application.
 *
 * <p>Usage in a {@code @SpringBootTest}:
 *
 * <pre>{@code
 * @DynamicPropertySource
 * static void issuingCa(DynamicPropertyRegistry registry) {
 *     TestIssuingCaKeystore.register(registry);
 * }
 * }</pre>
 */
public final class TestIssuingCaKeystore {

    private static Path keystore;

    private TestIssuingCaKeystore() {}

    public static synchronized Path path() {
        if (keystore == null) {
            try {
                Path directory = Files.createTempDirectory("trust-ca-test-pki");
                keystore = TestPki.createdAt(Instant.now()).writeValidKeystore(directory);
                keystore.toFile().deleteOnExit();
                directory.toFile().deleteOnExit();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        return keystore;
    }

    public static void register(DynamicPropertyRegistry registry) {
        registry.add("civicmesh.trust-ca.issuing-ca.keystore", () -> path().toString());
        registry.add("civicmesh.trust-ca.issuing-ca.passphrase", () -> TestPki.PASSPHRASE);
    }
}
