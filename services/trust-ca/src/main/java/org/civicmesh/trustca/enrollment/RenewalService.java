package org.civicmesh.trustca.enrollment;

import java.math.BigInteger;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Clock;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.agency.AgencyStatus;
import org.civicmesh.trustca.certificate.AgencyCertificateIssuer;
import org.civicmesh.trustca.certificate.IssuedCertificate;
import org.civicmesh.trustca.certificate.IssuedCertificateRepository;
import org.civicmesh.trustca.revocation.RevocationService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** How an agency gets its next certificate: the current one, plus a CSR for a new key (ADR-0008, ADR-0011). */
@Service
public class RenewalService {

    private final AgencyRepository agencies;
    private final IssuedCertificateRepository certificates;
    private final AgencyCertificateIssuer issuer;
    private final RevocationService revocation;
    private final Clock clock;

    RenewalService(
            AgencyRepository agencies,
            IssuedCertificateRepository certificates,
            AgencyCertificateIssuer issuer,
            RevocationService revocation,
            Clock clock) {
        this.agencies = agencies;
        this.certificates = certificates;
        this.issuer = issuer;
        this.revocation = revocation;
        this.clock = clock;
    }

    /**
     * Issues a new certificate to the holder of {@code current}.
     *
     * <p>Safe to retry (rule 4): the same certificate asking for the same new key gets the certificate already issued.
     *
     * @param current the certificate the caller proved to hold during the TLS handshake
     * @throws RenewalRefusedException if that certificate is not a valid one of an active agency
     * @throws org.civicmesh.pki.InvalidCertificateRequestException if the CSR does not prove possession of a P-256 key
     * @throws org.civicmesh.trustca.certificate.KeyAlreadyCertifiedException if the key is not new
     */
    @Transactional
    public X509Certificate renew(X509Certificate current, PKCS10CertificationRequest request) {
        BigInteger serialNumber = current.getSerialNumber();
        // The registry, not the certificate's text, says whose it is. Locked, so that concurrent retries take turns.
        IssuedCertificate recorded = certificates
                .findBySerialNumberForUpdate(serialNumber)
                .filter(found -> found.certificate().equals(current))
                .orElseThrow(RenewalRefusedException::new);
        // TLS checks the dates only when a connection opens, and a connection may stay open past the expiry.
        if (clock.instant().isAfter(recorded.notAfter())) {
            throw new RenewalRefusedException();
        }
        Agency agency = agencies.findByIdForShare(recorded.agencyId())
                .filter(found -> found.status() == AgencyStatus.ACTIVE)
                .orElseThrow(RenewalRefusedException::new);
        // Checked after locking the agency: a revocation in progress has either finished by now or will wait for us.
        if (revocation.isRevoked(serialNumber)) {
            throw new RenewalRefusedException();
        }
        PublicKey newKey = CertificateRequests.verifiedPublicKey(request, EndEntityCertificates.KEY_CURVE);

        return certificates
                .findByPublicKeySha256(IssuedCertificate.publicKeySha256(newKey))
                .filter(issued -> serialNumber.equals(issued.renewedFrom()))
                .filter(issued -> !revocation.isRevoked(issued.serialNumber()))
                .map(IssuedCertificate::certificate)
                .orElseGet(() -> issuer.renew(agency, newKey, serialNumber));
    }
}
