package org.civicmesh.pki;

/**
 * A PKCS #11 token could not be opened or used: missing library, unknown slot, wrong or locked PIN. The message is
 * meant for the operator and never contains the PIN.
 */
public class TokenException extends RuntimeException {

    public TokenException(String message, Throwable cause) {
        super(message, cause);
    }

    public TokenException(String message) {
        super(message);
    }
}
