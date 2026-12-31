package org.civicmesh.trustca.enrollment;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.problem.CommonProblemType;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.trustca.TrustCaProblemType;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.agency.AgencyStatus;
import org.civicmesh.trustca.certificate.AgencyCertificateIssuer;
import org.civicmesh.trustca.certificate.IssuedCertificate;
import org.civicmesh.trustca.certificate.IssuedCertificateRepository;
import org.civicmesh.trustca.revocation.RevocationService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** How an agency gets its first certificate: a one-time token plus a CSR (ADR-0008). */
@Service
public class EnrollmentService {

    static final Duration TOKEN_LIFETIME = Duration.ofHours(4);
    private static final int TOKEN_BYTES = 32; // 256 bits: cannot be guessed

    private final AgencyRepository agencies;
    private final EnrollmentTokenRepository tokens;
    private final IssuedCertificateRepository certificates;
    private final AgencyCertificateIssuer issuer;
    private final RevocationService revocation;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    EnrollmentService(
            AgencyRepository agencies,
            EnrollmentTokenRepository tokens,
            IssuedCertificateRepository certificates,
            AgencyCertificateIssuer issuer,
            RevocationService revocation,
            Clock clock) {
        this.agencies = agencies;
        this.tokens = tokens;
        this.certificates = certificates;
        this.issuer = issuer;
        this.revocation = revocation;
        this.clock = clock;
    }

    /**
     * Generates a one-time token for an agency. The returned value cannot be recovered later.
     *
     * @throws ProblemException if the agency does not exist or is suspended; the caller is an operator, who may know
     */
    @Transactional
    public NewEnrollmentToken createToken(String agencyCode) {
        Agency agency = agencies.findByCodeForShare(agencyCode)
                .orElseThrow(() -> new ProblemException(CommonProblemType.NOT_FOUND, "No agency has this code."));
        if (agency.status() != AgencyStatus.ACTIVE) {
            throw new ProblemException(
                    TrustCaProblemType.AGENCY_SUSPENDED, "A suspended agency cannot obtain certificates.");
        }
        byte[] secret = new byte[TOKEN_BYTES];
        random.nextBytes(secret);
        String value = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);

        EnrollmentToken token =
                tokens.save(EnrollmentToken.issue(agency.id(), sha256(value), clock.instant(), TOKEN_LIFETIME));
        return new NewEnrollmentToken(value, token.expiresAt());
    }

    /**
     * Exchanges a token for a certificate. Everything happens in one transaction: if any step fails, the token is not
     * used up.
     *
     * <p>Safe to retry (rule 4): the same token with the same key returns the certificate already issued, so an agency
     * whose connection dropped before the answer arrived is not locked out.
     *
     * @throws EnrollmentRefusedException if the agency or the token is not acceptable
     * @throws org.civicmesh.pki.InvalidCertificateRequestException if the CSR does not prove possession of a P-256 key
     * @throws org.civicmesh.trustca.certificate.KeyAlreadyCertifiedException if the key was certified before
     */
    @Transactional
    public X509Certificate enroll(String agencyCode, String tokenValue, PKCS10CertificationRequest request) {
        Agency agency = activeAgency(agencyCode);
        EnrollmentToken token = tokens.findByTokenHash(sha256(tokenValue))
                .filter(found -> found.agencyId().equals(agency.id()))
                .orElseThrow(EnrollmentRefusedException::new);
        PublicKey publicKey = CertificateRequests.verifiedPublicKey(request, EndEntityCertificates.KEY_CURVE);

        Instant now = clock.instant();
        if (tokens.consume(token.id(), now) == 1) {
            return issuer.issue(agency, publicKey, token.id());
        }
        // Used or expired. Only a retry of the very same request, while the token is still valid, gets an answer.
        return certificates
                .findByEnrollmentTokenId(token.id())
                .filter(issued -> now.isBefore(token.expiresAt()))
                .filter(issued -> Arrays.equals(issued.publicKeySha256(), IssuedCertificate.publicKeySha256(publicKey)))
                .filter(issued -> !revocation.isRevoked(issued.serialNumber()))
                .map(IssuedCertificate::certificate)
                .orElseThrow(EnrollmentRefusedException::new);
    }

    /**
     * Whether the code and token identify an agency that may talk to the enrollment endpoint. Does not use the token up;
     * {@link #enroll} makes the final, atomic decision.
     */
    @Transactional
    public boolean recognises(String agencyCode, String tokenValue) {
        return agencies.findByCodeForShare(agencyCode)
                .filter(agency -> agency.status() == AgencyStatus.ACTIVE)
                .flatMap(agency -> tokens.findByTokenHash(sha256(tokenValue))
                        .filter(token -> token.agencyId().equals(agency.id())))
                .filter(token -> clock.instant().isBefore(token.expiresAt()))
                .isPresent();
    }

    private Agency activeAgency(String code) {
        return agencies.findByCodeForShare(code)
                .filter(agency -> agency.status() == AgencyStatus.ACTIVE)
                .orElseThrow(EnrollmentRefusedException::new);
    }

    /** A fast hash is enough: the token is 256 random bits, not a human password (ADR-0008). */
    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available.", e);
        }
    }
}
