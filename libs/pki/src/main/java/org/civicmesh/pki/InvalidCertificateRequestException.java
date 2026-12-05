package org.civicmesh.pki;

import org.jspecify.annotations.Nullable;

/**
 * A certificate signing request was rejected. Unlike {@link PkiException}, this is caused by the requester's input,
 * so its message is meant to be shown to them.
 */
public class InvalidCertificateRequestException extends RuntimeException {

    public InvalidCertificateRequestException(String message) {
        super(message);
    }

    public InvalidCertificateRequestException(String message, @Nullable Throwable cause) {
        super(message, cause);
    }
}
