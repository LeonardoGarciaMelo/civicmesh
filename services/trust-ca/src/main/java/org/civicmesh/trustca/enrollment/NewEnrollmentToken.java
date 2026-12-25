package org.civicmesh.trustca.enrollment;

import java.time.Instant;

/**
 * A freshly generated token, in clear. This is the only moment it exists outside the agency: it is shown once to the
 * operator, and trust-ca keeps only its hash.
 */
public record NewEnrollmentToken(String value, Instant expiresAt) {

    /** Records print every field by default; a token must never end up in a log. */
    @Override
    public String toString() {
        return "NewEnrollmentToken[value=***, expiresAt=" + expiresAt + "]";
    }
}
