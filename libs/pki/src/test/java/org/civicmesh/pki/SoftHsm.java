package org.civicmesh.pki;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Comparator;
import java.util.Deque;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * SoftHSM2 tokens for tests (ADR-0013), provisioned before any test uses PKCS #11.
 *
 * <p>Two SoftHSM2 behaviours shape this class:
 *
 * <ul>
 *   <li>It finds its configuration through the {@code SOFTHSM2_CONF} environment variable, which a running JVM cannot
 *       set for itself. Maven's Failsafe plugin sets it (see the pom.xml of each module that uses this class) to a file under {@code target/},
 *       written here.
 *   <li>It reads its list of tokens <em>once</em>, when the library is initialised in a process. A token created later
 *       by {@code softhsm2-util} is invisible to that process. So all tokens are created up front, in this class's
 *       static initialiser — which runs before any test can touch PKCS #11, because every test obtains its token here.
 *       Real HSM tokens are provisioned before applications use them too.
 * </ul>
 *
 * Tests fail — they do not skip — when SoftHSM2 is not installed (rule 8).
 */
public final class SoftHsm {

    public static final String SO_PIN = "so-pin-for-tests";
    public static final String PIN = "user-pin-for-tests";
    public static final Path LIBRARY =
            Path.of(System.getenv().getOrDefault("SOFTHSM2_LIBRARY", "/usr/lib/softhsm/libsofthsm2.so"));

    /** Enough for every test in one JVM; raise it if a module's tests need more. */
    private static final int POOL_SIZE = 48;

    private static final Pattern SLOT = Pattern.compile("reassigned to slot (\\d+)");
    private static final Deque<Long> AVAILABLE = new ArrayDeque<>();

    static {
        resetConfiguration();
        for (int i = 0; i < POOL_SIZE; i++) {
            AVAILABLE.add(initializeToken("test-" + i));
        }
    }

    private SoftHsm() {}

    /** A fresh, empty token (PIN {@link #PIN}) that no other test uses. Returns its slot number. */
    public static synchronized long newToken() {
        Long slot = AVAILABLE.poll();
        if (slot == null) {
            throw new IllegalStateException("All " + POOL_SIZE + " test tokens are in use; raise SoftHsm.POOL_SIZE.");
        }
        return slot;
    }

    private static long initializeToken(String label) {
        try {
            Process process = new ProcessBuilder(
                            "softhsm2-util",
                            "--init-token",
                            "--free",
                            "--label",
                            label,
                            "--so-pin",
                            SO_PIN,
                            "--pin",
                            PIN)
                    .redirectErrorStream(true)
                    .start();
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (process.waitFor() != 0) {
                throw new IllegalStateException("softhsm2-util failed: " + output);
            }
            Matcher slot = SLOT.matcher(output);
            if (!slot.find()) {
                throw new IllegalStateException("Unexpected softhsm2-util output: " + output);
            }
            return Long.parseLong(slot.group(1));
        } catch (IOException e) {
            throw new IllegalStateException(
                    "SoftHSM2 is required for this test: install it ('sudo pacman -S softhsm' or "
                            + "'sudo apt install softhsm2').",
                    e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    /**
     * Writes the configuration SOFTHSM2_CONF points at and empties its token directory, so tokens from earlier runs do
     * not accumulate. Only ever under target/: the variable is set by Maven for this module.
     */
    private static void resetConfiguration() {
        String variable = System.getenv("SOFTHSM2_CONF");
        if (variable == null) {
            throw new IllegalStateException("SOFTHSM2_CONF is not set: run this test through Maven (mvnw verify).");
        }
        Path config = Path.of(variable).toAbsolutePath();
        if (!config.toString().contains("/target/")) {
            throw new IllegalStateException("Refusing to reset a SoftHSM2 configuration outside target/: " + config);
        }
        Path tokens = config.resolveSibling("tokens");
        try {
            if (Files.exists(tokens)) {
                try (Stream<Path> old = Files.walk(tokens)) {
                    for (Path path : old.sorted(Comparator.reverseOrder()).toList()) {
                        Files.delete(path);
                    }
                }
            }
            Files.createDirectories(tokens);
            Files.writeString(config, """
                    directories.tokendir = %s
                    objectstore.backend = file
                    log.level = ERROR
                    slots.removable = false
                    """.formatted(tokens));
        } catch (IOException e) {
            throw new IllegalStateException("Could not prepare the SoftHSM2 configuration at " + config, e);
        }
    }
}
