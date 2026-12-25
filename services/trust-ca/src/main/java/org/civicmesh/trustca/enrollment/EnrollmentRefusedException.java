package org.civicmesh.trustca.enrollment;

/**
 * The agency code and token do not entitle the caller to a certificate.
 *
 * <p>One message for every reason — unknown agency, unknown, expired or used token, suspended agency — so that a caller
 * guessing cannot learn which part was right.
 */
public class EnrollmentRefusedException extends RuntimeException {

    EnrollmentRefusedException() {
        super("Enrollment refused: unknown agency, or a token that is invalid, expired or already used.");
    }
}
