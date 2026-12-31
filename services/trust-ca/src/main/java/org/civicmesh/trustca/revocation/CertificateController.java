package org.civicmesh.trustca.revocation;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import java.math.BigInteger;
import java.security.Principal;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import org.civicmesh.problem.CommonProblemType;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.trustca.agency.Agency;
import org.civicmesh.trustca.agency.AgencyRepository;
import org.civicmesh.trustca.certificate.IssuedCertificate;
import org.civicmesh.trustca.certificate.IssuedCertificateRepository;
import org.civicmesh.trustca.idempotency.IdempotentRequests;
import org.jspecify.annotations.Nullable;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/** Shows and revokes certificates, for operators. Serial numbers are in hexadecimal, as OpenSSL prints them. */
@RestController
class CertificateController {

    record RevokeCertificate(
            @NotNull RevocationReason reason, @Nullable Boolean unrecorded) {}

    private record Revocation(String serialNumber, RevokeCertificate request) {}

    record RevokedCertificates(List<String> serialNumbers) {}

    record CertificateView(
            String serialNumber,
            Instant notBefore,
            Instant notAfter,
            @Nullable String renewedFrom,
            @Nullable RevocationReason revocationReason,
            @Nullable Instant revokedAt) {}

    private final RevocationService revocation;
    private final IssuedCertificateRepository certificates;
    private final AgencyRepository agencies;
    private final IdempotentRequests idempotent;
    private final Clock clock;

    CertificateController(
            RevocationService revocation,
            IssuedCertificateRepository certificates,
            AgencyRepository agencies,
            IdempotentRequests idempotent,
            Clock clock) {
        this.revocation = revocation;
        this.certificates = certificates;
        this.agencies = agencies;
        this.idempotent = idempotent;
        this.clock = clock;
    }

    /** An agency's certificates that have not expired, newest first. */
    @GetMapping("/v1/agencies/{code}/certificates")
    List<CertificateView> unexpired(@PathVariable String code) {
        Agency agency = agencies.findByCode(code)
                .orElseThrow(() -> new ProblemException(CommonProblemType.NOT_FOUND, "No agency has this code."));
        return certificates.findUnexpired(agency.id(), clock.instant()).stream()
                .map(this::view)
                .toList();
    }

    @PostMapping("/v1/certificates/{serialNumber}/revocation")
    RevokedCertificates revoke(
            @PathVariable String serialNumber,
            @Valid @RequestBody RevokeCertificate request,
            @RequestHeader(name = "Idempotency-Key", required = false) @Nullable String idempotencyKey,
            Principal operator) {
        BigInteger serial = parse(serialNumber);
        return idempotent.replaying(
                operator.getName(),
                idempotencyKey,
                new Revocation(hex(serial), request),
                RevokedCertificates.class,
                () -> new RevokedCertificates(revocation
                        .revoke(serial, request.reason(), Boolean.TRUE.equals(request.unrecorded()), operator.getName())
                        .stream()
                        .map(CertificateController::hex)
                        .toList()));
    }

    private CertificateView view(IssuedCertificate certificate) {
        var revoked = revocation.find(certificate.serialNumber());
        return new CertificateView(
                hex(certificate.serialNumber()),
                certificate.notBefore(),
                certificate.notAfter(),
                certificate.renewedFrom() == null ? null : hex(certificate.renewedFrom()),
                revoked.map(CertificateRevocation::reason).orElse(null),
                revoked.map(CertificateRevocation::revokedAt).orElse(null));
    }

    private static BigInteger parse(String serialNumber) {
        // Our serial numbers are 128 bits: 32 hexadecimal digits.
        if (!serialNumber.matches("[0-9A-Fa-f]{1,32}") || serialNumber.matches("0+")) {
            throw new ProblemException(
                    CommonProblemType.MALFORMED_REQUEST, "A serial number is 1 to 32 hexadecimal digits.");
        }
        return new BigInteger(serialNumber, 16);
    }

    static String hex(BigInteger serialNumber) {
        return serialNumber.toString(16).toUpperCase(Locale.ROOT);
    }
}
