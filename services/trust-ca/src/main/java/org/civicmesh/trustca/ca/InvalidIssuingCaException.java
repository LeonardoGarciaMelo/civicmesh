package org.civicmesh.trustca.ca;

/**
 * The issuing CA keystore is missing, unreadable or does not hold a valid issuing CA. The service must not start.
 *
 * <p>Messages name the file and the problem, never the passphrase.
 */
public class InvalidIssuingCaException extends RuntimeException {

    public InvalidIssuingCaException(String message) {
        super(message);
    }
}
