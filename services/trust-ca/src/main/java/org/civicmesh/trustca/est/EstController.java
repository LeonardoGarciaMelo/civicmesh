package org.civicmesh.trustca.est;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.est.AttrOrOID;
import org.bouncycastle.asn1.est.CsrAttrs;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.InvalidCertificateRequestException;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.certificate.KeyAlreadyCertifiedException;
import org.civicmesh.trustca.enrollment.EnrollmentRefusedException;
import org.civicmesh.trustca.enrollment.EnrollmentService;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Enrollment over Secure Transport, RFC 7030 (ADR-0011). Paths, formats and plain-text errors are the standard's, not
 * CivicMesh's own conventions, so that any EST client works.
 */
@RestController
@RequestMapping("/.well-known/est")
class EstController {

    private static final MediaType PKCS10 = MediaType.parseMediaType("application/pkcs10");
    private static final String PKCS7 = "application/pkcs7-mime";
    private static final int MAX_REQUEST_BYTES = 16 * 1024; // a P-256 CSR takes well under 1 KiB

    /** An elliptic curve key on P-256 (the only kind {@link EnrollmentService} accepts), signing with SHA-256. */
    private static final CsrAttrs REQUEST_ATTRIBUTES = new CsrAttrs(new AttrOrOID[] {
        new AttrOrOID(new Attribute(X9ObjectIdentifiers.id_ecPublicKey, new DERSet(SECObjectIdentifiers.secp256r1))),
        new AttrOrOID(X9ObjectIdentifiers.ecdsa_with_SHA256)
    });

    private final EnrollmentService enrollment;
    private final IssuingCa issuingCa;

    EstController(EnrollmentService enrollment, IssuingCa issuingCa) {
        this.enrollment = enrollment;
        this.issuingCa = issuingCa;
    }

    /** RFC 7030 §4.1: the CA certificates. Public, as §4.1.2 recommends. */
    @GetMapping("/cacerts")
    ResponseEntity<String> caCertificates() {
        return certificates(PKCS7, issuingCa.chain());
    }

    /**
     * RFC 7030 §4.5: what a certificate request must look like, so that clients can choose the right kind of key instead
     * of being refused. Public, as §4.5 recommends.
     */
    @GetMapping("/csrattrs")
    ResponseEntity<String> requestAttributes() throws IOException {
        return base64("application/csrattrs", REQUEST_ATTRIBUTES.getEncoded("DER"));
    }

    /** RFC 7030 §4.2: a CSR in, the certificate out. */
    @PostMapping("/simpleenroll")
    ResponseEntity<String> enroll(
            @AuthenticationPrincipal EstClient client,
            @RequestHeader(name = HttpHeaders.CONTENT_TYPE, required = false) @Nullable MediaType contentType,
            InputStream body)
            throws IOException {
        if (!PKCS10.equalsTypeAndSubtype(contentType)) {
            return error(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "The request must be application/pkcs10.");
        }
        byte[] encoded = body.readNBytes(MAX_REQUEST_BYTES + 1);
        if (encoded.length > MAX_REQUEST_BYTES) {
            return error(HttpStatus.CONTENT_TOO_LARGE, "The request is too large.");
        }
        X509Certificate certificate = enrollment.enroll(client.agencyCode(), client.token(), parse(encoded));
        return certificates(PKCS7 + "; smime-type=certs-only", List.of(certificate));
    }

    /** RFC 7030 §4.2.1: base64 of the DER encoding, possibly split into lines. */
    private static PKCS10CertificationRequest parse(byte[] encoded) {
        try {
            return new PKCS10CertificationRequest(Base64.getMimeDecoder().decode(encoded));
        } catch (IOException | IllegalArgumentException e) {
            throw new InvalidCertificateRequestException("The request is not a base64-encoded PKCS #10 CSR.", e);
        }
    }

    private static ResponseEntity<String> certificates(String contentType, List<X509Certificate> certificates) {
        return base64(contentType, CertificateEncoding.toCertsOnlyCms(certificates));
    }

    private static ResponseEntity<String> base64(String contentType, byte[] der) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_TYPE, contentType)
                .header("Content-Transfer-Encoding", "base64")
                .body(Base64.getMimeEncoder().encodeToString(der));
    }

    @ExceptionHandler
    ResponseEntity<String> badRequest(InvalidCertificateRequestException e) {
        return error(HttpStatus.BAD_REQUEST, e.getMessage());
    }

    @ExceptionHandler
    ResponseEntity<String> conflict(KeyAlreadyCertifiedException e) {
        return error(HttpStatus.CONFLICT, e.getMessage());
    }

    @ExceptionHandler
    ResponseEntity<String> refused(EnrollmentRefusedException e) {
        return error(HttpStatus.FORBIDDEN, e.getMessage());
    }

    private static ResponseEntity<String> error(HttpStatus status, String message) {
        return ResponseEntity.status(status)
                .contentType(new MediaType(MediaType.TEXT_PLAIN, StandardCharsets.UTF_8))
                .body(message + "\n");
    }
}
