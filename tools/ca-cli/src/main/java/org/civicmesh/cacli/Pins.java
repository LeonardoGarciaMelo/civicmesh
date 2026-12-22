package org.civicmesh.cacli;

import java.io.Console;
import java.util.Arrays;
import java.util.Map;
import java.util.function.Supplier;
import org.jspecify.annotations.Nullable;

/**
 * Obtains the PIN that unlocks an HSM token.
 *
 * <p>Never from a command-line argument: arguments are visible to every user of the machine (e.g. {@code ps}) and are
 * saved in shell history. A PIN comes from an interactive prompt or, for automation, from an environment variable
 * whose <em>name</em> is passed on the command line.
 */
final class Pins {

    private final Map<String, String> environment;
    private final Supplier<@Nullable Console> console;

    Pins(Map<String, String> environment, Supplier<@Nullable Console> console) {
        this.environment = environment;
        this.console = console;
    }

    /**
     * @param environmentVariable name of the variable to read, or null to prompt on the terminal
     * @param token which token the PIN unlocks, shown in the prompt (e.g. "root CA")
     */
    char[] read(@Nullable String environmentVariable, String token) {
        if (environmentVariable != null) {
            String value = environment.get(environmentVariable);
            if (value == null || value.isEmpty()) {
                throw new CliException("Environment variable " + environmentVariable + " is not set.");
            }
            return value.toCharArray();
        }
        Console terminal = console.get();
        if (terminal == null || !terminal.isTerminal()) {
            throw new CliException(
                    "No interactive terminal: use --pin-env to read the PIN from an environment variable.");
        }
        char[] pin = terminal.readPassword("PIN of the %s token: ", token);
        if (pin == null || pin.length == 0) {
            throw new CliException("No PIN entered.");
        }
        return pin;
    }

    static void wipe(char[] secret) {
        Arrays.fill(secret, '\0');
    }
}
