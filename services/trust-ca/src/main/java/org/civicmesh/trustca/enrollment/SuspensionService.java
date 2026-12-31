package org.civicmesh.trustca.enrollment;

import java.math.BigInteger;
import java.util.List;
import org.civicmesh.problem.CommonProblemType;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.trustca.TrustCaProblemType;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.agency.AgencyStatus;
import org.civicmesh.trustca.agency.AgencyView;
import org.civicmesh.trustca.revocation.RevocationReason;
import org.civicmesh.trustca.revocation.RevocationService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Cuts an agency off, and lets it back in (ADR-0016). */
@Service
public class SuspensionService {

    /** @param revoked serial numbers of the certificates the suspension revoked */
    public record Suspension(AgencyView agency, List<BigInteger> revoked) {}

    private final AgencyRepository agencies;
    private final EnrollmentTokenRepository tokens;
    private final RevocationService revocation;

    SuspensionService(AgencyRepository agencies, EnrollmentTokenRepository tokens, RevocationService revocation) {
        this.agencies = agencies;
        this.tokens = tokens;
        this.revocation = revocation;
    }

    /** Ends all of an agency's access at once: its status, its certificates and its unused tokens. */
    @Transactional
    public Suspension suspend(String agencyCode, RevocationReason reason, String operator) {
        Agency agency = locked(agencyCode);
        if (agency.status() == AgencyStatus.SUSPENDED) {
            throw new ProblemException(TrustCaProblemType.AGENCY_SUSPENDED, "This agency is already suspended.");
        }
        agency.suspend();
        List<BigInteger> revoked = revocation.revokeAllOf(agency, reason, operator);
        tokens.deleteUnused(agency.id());
        return new Suspension(AgencyView.of(agency), revoked);
    }

    /** Lets an agency enroll again. Its certificates stay revoked: it needs a new token. */
    @Transactional
    public AgencyView reactivate(String agencyCode) {
        Agency agency = locked(agencyCode);
        if (agency.status() == AgencyStatus.ACTIVE) {
            throw new ProblemException(TrustCaProblemType.AGENCY_NOT_SUSPENDED, "This agency is not suspended.");
        }
        agency.reactivate();
        return AgencyView.of(agency);
    }

    /** Exclusively: waits for certificates being issued to the agency, and holds back new ones. */
    private Agency locked(String agencyCode) {
        return agencies.findByCodeForUpdate(agencyCode)
                .orElseThrow(() -> new ProblemException(CommonProblemType.NOT_FOUND, "No agency has this code."));
    }
}
