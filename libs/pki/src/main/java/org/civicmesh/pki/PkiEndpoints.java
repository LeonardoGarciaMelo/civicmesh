package org.civicmesh.pki;

import java.net.URI;

/**
 * The public locations written into every end-entity certificate, so relying parties know where to check it.
 *
 * <p>All are {@code http://}: CRLs, OCSP responses and certificates are signed, so their integrity does not depend
 * on the transport — and requiring HTTPS would make checking one certificate depend on validating another first
 * (RFC 5280 §4.2.1.13, ADR-0009).
 *
 * @param crl the issuing CA's CRL (RFC 5280 §4.2.1.13)
 * @param ocsp the OCSP responder (RFC 6960)
 * @param caIssuers the issuing CA's certificate, for peers that lack it (RFC 5280 §4.2.2.1)
 */
public record PkiEndpoints(URI crl, URI ocsp, URI caIssuers) {

    public PkiEndpoints {
        requireHttp(crl, "crl");
        requireHttp(ocsp, "ocsp");
        requireHttp(caIssuers, "caIssuers");
    }

    /** The standard CivicMesh locations under one public base URL, e.g. {@code http://pki.civicmesh.test}. */
    public static PkiEndpoints under(URI baseUrl) {
        return new PkiEndpoints(
                URI.create(baseUrl + "/crl/issuing-ca.crl"),
                URI.create(baseUrl + "/ocsp"),
                URI.create(baseUrl + "/ca/issuing-ca.crt"));
    }

    private static void requireHttp(URI uri, String name) {
        if (uri == null || !uri.isAbsolute() || !"http".equals(uri.getScheme()) || uri.getHost() == null) {
            throw new IllegalArgumentException("The " + name + " endpoint must be an absolute http:// URL: " + uri);
        }
    }
}
