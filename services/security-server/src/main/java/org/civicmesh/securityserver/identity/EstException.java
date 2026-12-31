package org.civicmesh.securityserver.identity;

/** trust-ca did not give us a certificate. */
class EstException extends Exception {

    private final int status;

    /** @param status the HTTP status, or 0 if there was no proper answer */
    EstException(int status, String message, Throwable cause) {
        super(message, cause);
        this.status = status;
    }

    /** The key was certified before, under other circumstances: only a new key will do. */
    boolean isKeyAlreadyCertified() {
        return status == 409;
    }
}
