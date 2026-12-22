package org.civicmesh.cacli;

import java.nio.file.Path;
import org.civicmesh.pki.Pkcs11Token;
import org.jspecify.annotations.Nullable;
import picocli.CommandLine.Option;

/** The options, shared by every command, that select an HSM token and its PIN (ADR-0013). */
class TokenOptions {

    @Option(
            names = "--pkcs11-library",
            defaultValue = "/usr/lib/softhsm/libsofthsm2.so",
            description = "The HSM vendor's PKCS #11 library (default: SoftHSM2, ${DEFAULT-VALUE}).")
    private Path library;

    @Option(names = "--slot", required = true, description = "Slot of the token, printed when it was created.")
    private long slot;

    @Option(
            names = "--pin-env",
            paramLabel = "VARIABLE",
            description = "Read the token PIN from this environment variable instead of prompting.")
    private @Nullable String pinEnvironmentVariable;

    /** @param token which token this is, for the PIN prompt (e.g. "root CA") */
    Pkcs11Token open(Pins pins, String token) {
        char[] pin = pins.read(pinEnvironmentVariable, token);
        try {
            return Pkcs11Token.open(library, slot, pin);
        } finally {
            Pins.wipe(pin); // do not leave the PIN in memory longer than needed
        }
    }
}
