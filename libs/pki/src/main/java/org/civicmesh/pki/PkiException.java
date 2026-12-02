package org.civicmesh.pki;

/** A cryptographic operation failed in a way the caller cannot recover from (e.g. a missing JDK algorithm). */
public class PkiException extends RuntimeException {

    public PkiException(String message, Throwable cause) {
        super(message, cause);
    }
}
