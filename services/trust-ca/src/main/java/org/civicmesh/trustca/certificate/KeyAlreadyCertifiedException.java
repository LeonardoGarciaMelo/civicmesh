package org.civicmesh.trustca.certificate;

/** The key in a request already has a certificate. Every certificate needs a new key (ADR-0008). */
public class KeyAlreadyCertifiedException extends RuntimeException {

    KeyAlreadyCertifiedException() {
        super("This key was already certified. Generate a new key pair and try again.");
    }
}
