package org.civicmesh.trustca.ca;

/** The configured root CRL cannot be published, or says that our own issuing CA is revoked. */
public class InvalidRootCrlException extends RuntimeException {

    InvalidRootCrlException(String message, Throwable cause) {
        super(message, cause);
    }
}
