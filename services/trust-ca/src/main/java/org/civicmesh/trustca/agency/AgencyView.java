package org.civicmesh.trustca.agency;

import java.time.Instant;

/** An agency as the management API shows it. */
public record AgencyView(String code, String displayName, AgencyStatus status, Instant createdAt) {

    public static AgencyView of(Agency agency) {
        return new AgencyView(agency.code(), agency.displayName(), agency.status(), agency.createdAt());
    }
}
