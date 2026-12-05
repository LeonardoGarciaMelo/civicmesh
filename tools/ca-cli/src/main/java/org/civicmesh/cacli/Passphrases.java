package org.civicmesh.cacli;

import java.io.Console;
import java.util.Arrays;
import java.util.Map;
import java.util.function.Supplier;
import org.jspecify.annotations.Nullable;

/**
 * Obtains the passphrases that protect keystores.
 *
 * <p>Never from a command-line argument: arguments are visible to every user of the machine (e.g. {@code ps}) and
 * are saved in shell history. A passphrase comes from an interactive prompt or, for automation, from an environment
 * variable whose <em>name</em> is passed on the command line.
 */
final class Passphrases {

    /** Long enough that guessing it offline, against a stolen keystore file, is impractical. */
    static final int MIN_LENGTH = 16;

    private final Map<String, String> environment;
    private final Supplier<@Nullable Console> console;

    Passphrases(Map<String, String> environment, Supplier<@Nullable Console> console) {
        this.environment = environment;
        this.console = console;
    }

    /**
     * A passphrase for a keystore about to be created: typed twice, at least {@value #MIN_LENGTH} characters.
     *
     * @param environmentVariable name of the variable to read, or null to prompt on the terminal
     * @param keystore what the passphrase protects, shown in the prompt (e.g. "root CA keystore")
     */
    char[] newPassphrase(@Nullable String environmentVariable, String keystore) {
        char[] passphrase;
        if (environmentVariable != null) {
            passphrase = fromEnvironment(environmentVariable);
        } else {
            Console terminal = terminal();
            char[] first =
                    terminal.readPassword("New passphrase for the %s (min. %d characters): ", keystore, MIN_LENGTH);
            char[] second = terminal.readPassword("Repeat the passphrase: ");
            try {
                if (first == null || second == null || !Arrays.equals(first, second)) {
                    wipe(first);
                    throw new CliException("The passphrases do not match.");
                }
                passphrase = first;
            } finally {
                wipe(second);
            }
        }
        if (passphrase.length < MIN_LENGTH) {
            wipe(passphrase);
            throw new CliException("The passphrase must have at least " + MIN_LENGTH + " characters.");
        }
        return passphrase;
    }

    /**
     * The passphrase of an existing keystore: typed once, no length rule (it was enforced when the keystore was made).
     *
     * @param environmentVariable name of the variable to read, or null to prompt on the terminal
     * @param keystore what the passphrase protects, shown in the prompt (e.g. "root CA keystore")
     */
    char[] existingPassphrase(@Nullable String environmentVariable, String keystore) {
        if (environmentVariable != null) {
            return fromEnvironment(environmentVariable);
        }
        char[] passphrase = terminal().readPassword("Passphrase for the %s: ", keystore);
        if (passphrase == null || passphrase.length == 0) {
            throw new CliException("No passphrase entered.");
        }
        return passphrase;
    }

    static void wipe(char @Nullable [] secret) {
        if (secret != null) {
            Arrays.fill(secret, '\0');
        }
    }

    private char[] fromEnvironment(String name) {
        String value = environment.get(name);
        if (value == null || value.isEmpty()) {
            throw new CliException("Environment variable " + name + " is not set.");
        }
        return value.toCharArray();
    }

    private Console terminal() {
        Console terminal = console.get();
        if (terminal == null || !terminal.isTerminal()) {
            throw new CliException("No interactive terminal: use --passphrase-env to read the passphrase from an "
                    + "environment variable.");
        }
        return terminal;
    }
}
