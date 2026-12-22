package org.civicmesh.trustca.ca;

/**
 * The issuing CA token cannot be opened or does not hold a valid issuing CA. The service must not start.
 *
 * <p>Messages name the token slot and the problem, never the PIN.
 */
public class InvalidIssuingCaException extends RuntimeException {

    public InvalidIssuingCaException(String message) {
        super(message);
    }

    public InvalidIssuingCaException(String message, Throwable cause) {
        super(message, cause);
    }
}
