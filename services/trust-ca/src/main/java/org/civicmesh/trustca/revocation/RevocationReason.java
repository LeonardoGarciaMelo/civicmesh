package org.civicmesh.trustca.revocation;

/** Why a certificate was revoked, with the codes of RFC 5280 §5.3.1. See ADR-0016 for the ones left out. */
public enum RevocationReason {
    /** The private key may be in someone else's hands. */
    KEY_COMPROMISE(1),
    /** The holder's name or role changed. */
    AFFILIATION_CHANGED(3),
    /** Replaced by a newer certificate. */
    SUPERSEDED(4),
    /** The holder no longer operates. */
    CESSATION_OF_OPERATION(5),
    /** The holder is no longer entitled to it. */
    PRIVILEGE_WITHDRAWN(9);

    private final int code;

    RevocationReason(int code) {
        this.code = code;
    }

    public int code() {
        return code;
    }
}
