package org.civicmesh.cacli;

import java.io.Console;
import java.util.Arrays;
import java.util.Map;
import java.util.function.Supplier;
import org.jspecify.annotations.Nullable;

/**
 * Obtains the passphrase that encrypts a keystore.
 *
 * <p>Never from a command-line argument: arguments are visible to every user of the machine (e.g. {@code ps}) and
 * are saved in shell history. The passphrase comes from an interactive prompt or, for automation, from an
 * environment variable whose <em>name</em> is passed on the command line.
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

    /** @param environmentVariable name of the variable to read, or null to prompt on the terminal */
    char[] newPassphrase(@Nullable String environmentVariable) {
        char[] passphrase = environmentVariable != null ? fromEnvironment(environmentVariable) : fromTerminal();
        if (passphrase.length < MIN_LENGTH) {
            Arrays.fill(passphrase, '\0');
            throw new CliException("The passphrase must have at least " + MIN_LENGTH + " characters.");
        }
        return passphrase;
    }

    private char[] fromEnvironment(String name) {
        String value = environment.get(name);
        if (value == null || value.isEmpty()) {
            throw new CliException("Environment variable " + name + " is not set.");
        }
        return value.toCharArray();
    }

    private char[] fromTerminal() {
        Console terminal = console.get();
        if (terminal == null || !terminal.isTerminal()) {
            throw new CliException("No interactive terminal: use --passphrase-env to read the passphrase from an "
                    + "environment variable.");
        }
        char[] first = terminal.readPassword("New keystore passphrase (min. %d characters): ", MIN_LENGTH);
        char[] second = terminal.readPassword("Repeat the passphrase: ");
        try {
            if (first == null || second == null || !Arrays.equals(first, second)) {
                if (first != null) {
                    Arrays.fill(first, '\0');
                }
                throw new CliException("The passphrases do not match.");
            }
            return first;
        } finally {
            if (second != null) {
                Arrays.fill(second, '\0');
            }
        }
    }
}
