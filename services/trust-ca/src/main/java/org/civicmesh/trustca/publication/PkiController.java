package org.civicmesh.trustca.publication;

import java.security.cert.CertificateEncodingException;
import java.time.Duration;
import org.civicmesh.problem.CommonProblemType;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.trustca.ca.IssuingCa;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * What anyone needs to check a certificate, at the addresses written inside every certificate ({@code PkiEndpoints}).
 * Served over plain HTTP only; see {@link PkiPort}.
 */
@RestController
class PkiController {

    private static final CacheControl BRIEFLY =
            CacheControl.maxAge(Duration.ofMinutes(1)).cachePublic();

    private final RevocationListPublisher revocationList;
    private final IssuingCa issuingCa;

    PkiController(RevocationListPublisher revocationList, IssuingCa issuingCa) {
        this.revocationList = revocationList;
        this.issuingCa = issuingCa;
    }

    /** RFC 5280 §4.2.1.13: the CRL, in DER. */
    @GetMapping("/crl/issuing-ca.crl")
    ResponseEntity<byte[]> revocationList() {
        var latest = revocationList
                .latest()
                .orElseThrow(() -> new ProblemException(CommonProblemType.NOT_FOUND, "No CRL was published yet."));
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/pkix-crl"))
                .cacheControl(BRIEFLY)
                .lastModified(latest.signedAt()) // a client that has this list already gets 304
                .body(latest.der());
    }

    /** RFC 5280 §4.2.2.1: the issuing CA's certificate, in DER, for clients that were not sent it. */
    @GetMapping("/ca/issuing-ca.crt")
    ResponseEntity<byte[]> issuingCaCertificate() throws CertificateEncodingException {
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/pkix-cert"))
                .cacheControl(BRIEFLY)
                .body(issuingCa.certificate().getEncoded());
    }
}
