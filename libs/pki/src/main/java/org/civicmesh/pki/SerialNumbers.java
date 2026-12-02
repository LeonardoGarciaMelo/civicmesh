package org.civicmesh.pki;

import java.math.BigInteger;
import java.security.SecureRandom;

/**
 * Certificate serial numbers (ADR-0007).
 *
 * <p>RFC 5280 §4.1.2.2: a serial must be a positive integer, unique per CA, at most 20 octets. The CA/Browser Forum
 * additionally requires at least 64 bits from a CSPRNG, so serials cannot be predicted — predictable serials once
 * enabled a practical attack that forged a CA certificate (MD5 collision, 2008).
 *
 * <p>128 random bits need no shared counter, so issuing certificates in parallel involves no read-then-write race.
 * The chance of two serials colliding is negligible; the database still enforces uniqueness.
 */
public final class SerialNumbers {

    static final int BITS = 128;

    private SerialNumbers() {}

    /** A positive serial number of at most 128 bits (17 octets once DER-encoded, within the 20-octet limit). */
    public static BigInteger random(SecureRandom random) {
        BigInteger serial;
        do {
            serial = new BigInteger(BITS, random);
        } while (serial.signum() == 0);
        return serial;
    }
}
