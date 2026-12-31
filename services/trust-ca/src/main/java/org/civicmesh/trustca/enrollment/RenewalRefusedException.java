package org.civicmesh.trustca.enrollment;

/** The presented certificate does not entitle its holder to a new one. */
public class RenewalRefusedException extends RuntimeException {

    RenewalRefusedException() {
        super("Renewal refused: the certificate has expired, was revoked or is unknown, or its agency is suspended."
                + " Ask an operator for a new enrollment token.");
    }
}
