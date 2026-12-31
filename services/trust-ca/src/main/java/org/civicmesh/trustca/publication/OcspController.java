package org.civicmesh.trustca.publication;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriUtils;

/** OCSP over HTTP, RFC 6960 appendix A. Served over plain HTTP only; see {@link PkiPort}. */
@RestController
class OcspController {

    static final String PATH = "/ocsp";

    private static final String REQUEST = "application/ocsp-request";
    private static final MediaType RESPONSE = MediaType.parseMediaType("application/ocsp-response");
    private static final int MAX_REQUEST_BYTES = 4 * 1024; // a usual request takes about 100 bytes

    private final OcspService ocsp;

    OcspController(OcspService ocsp) {
        this.ocsp = ocsp;
    }

    @PostMapping(path = PATH, consumes = REQUEST)
    ResponseEntity<byte[]> post(InputStream body) throws IOException {
        byte[] request = body.readNBytes(MAX_REQUEST_BYTES + 1);
        return respond(request.length > MAX_REQUEST_BYTES ? new byte[0] : request);
    }

    /** Short requests come in the address, in base64. Java clients do this. */
    @GetMapping(PATH + "/**")
    ResponseEntity<byte[]> get(HttpServletRequest http) {
        // Taken from the raw address: base64 contains slashes, which must not be mistaken for path separators.
        String encoded = http.getRequestURI().substring(PATH.length() + 1);
        byte[] request;
        try {
            request = Base64.getDecoder().decode(UriUtils.decode(encoded, StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            request = new byte[0];
        }
        return respond(request);
    }

    /** An empty request stands for one we could not read: the answer is OCSP's own "malformed request". */
    private ResponseEntity<byte[]> respond(byte[] request) {
        return ResponseEntity.ok().contentType(RESPONSE).body(ocsp.answer(request));
    }
}
