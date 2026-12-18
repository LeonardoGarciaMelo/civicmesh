package org.civicmesh.trustca.agency;

/** Whether an agency may currently obtain certificates. Stored by name (see the agency_status_known constraint). */
public enum AgencyStatus {
    ACTIVE,
    SUSPENDED
}
