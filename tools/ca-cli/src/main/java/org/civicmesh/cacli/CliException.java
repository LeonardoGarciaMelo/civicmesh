package org.civicmesh.cacli;

/** An expected failure caused by the operator's input or environment; reported as a message, not a stack trace. */
class CliException extends RuntimeException {

    CliException(String message) {
        super(message);
    }
}
