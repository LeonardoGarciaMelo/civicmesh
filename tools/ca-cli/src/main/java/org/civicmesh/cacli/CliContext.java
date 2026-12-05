package org.civicmesh.cacli;

import java.security.SecureRandom;
import java.time.Clock;

/**
 * What commands need from the outside world. Injected so tests can fix the clock and fake the environment.
 *
 * @param passphrases where keystore passphrases come from
 * @param clock the time used for certificate validity
 * @param random the source of keys, serial numbers and salts
 */
record CliContext(Passphrases passphrases, Clock clock, SecureRandom random) {

    static CliContext system() {
        return new CliContext(new Passphrases(System.getenv(), System::console), Clock.systemUTC(), new SecureRandom());
    }
}
