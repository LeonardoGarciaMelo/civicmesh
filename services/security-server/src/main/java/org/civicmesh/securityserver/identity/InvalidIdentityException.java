package org.civicmesh.securityserver.identity;

/**
 * This server has no usable certificate and could not obtain one. It must not start.
 *
 * <p>Messages say what is wrong, never the token or the key.
 */
class InvalidIdentityException extends RuntimeException {

    InvalidIdentityException(String message) {
        super(message);
    }

    InvalidIdentityException(String message, Throwable cause) {
        super(message, cause);
    }
}
