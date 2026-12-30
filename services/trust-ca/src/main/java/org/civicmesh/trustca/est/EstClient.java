package org.civicmesh.trustca.est;

/** An agency identified by HTTP Basic: its code as the user name, its one-time token as the password (ADR-0011). */
public record EstClient(String agencyCode, String token) {

    /** Records print every field by default; a token must never end up in a log. */
    @Override
    public String toString() {
        return "EstClient[agencyCode=" + agencyCode + ", token=***]";
    }
}
