package org.civicmesh.securityserver.identity;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLParameters;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.CertificateSubject;
import org.civicmesh.pki.DistinguishedNames;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

/**
 * Obtains certificates over EST, RFC 7030 (ADR-0011). Knows only the standard, so any EST server can take trust-ca's
 * place (ADR-0012).
 */
@Component
class EstClient {

    private static final String EST = "/.well-known/est/";
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration ANSWER_TIMEOUT = Duration.ofSeconds(20);
    private static final int MAX_LOGGED_ANSWER = 200;

    private final AgencyTrust trust;
    private final String server;
    private final SecureRandom random = new SecureRandom();

    EstClient(AgencyTrust trust, IdentityProperties properties) {
        if (!properties.trustCaUrl().startsWith("https://")) {
            throw new IllegalArgumentException("trust-ca's address must start with https://");
        }
        this.trust = trust;
        this.server = properties.trustCaUrl().replaceAll("/+$", "");
    }

    /** RFC 7030 §4.2.1: the first certificate, in exchange for a one-time token. */
    AgencyCredentials enroll(String agency, String token, KeyPair keys) throws EstException {
        String basic = Base64.getEncoder().encodeToString((agency + ":" + token).getBytes(StandardCharsets.UTF_8));
        return request("simpleenroll", agency, keys, null, "Basic " + basic);
    }

    /** RFC 7030 §4.2.2: the next certificate, on the strength of the current one. */
    AgencyCredentials renew(AgencyCredentials current, KeyPair keys) throws EstException {
        KeyManager[] own = current.toSslBundle(trust.root()).getManagers().getKeyManagers();
        return request("simplereenroll", current.agencyCode(), keys, own, null);
    }

    private AgencyCredentials request(
            String operation, String agency, KeyPair keys, KeyManager @Nullable [] own, @Nullable String authorization)
            throws EstException {
        SSLParameters tls = new SSLParameters();
        tls.setProtocols(new String[] {"TLSv1.3"});
        try (HttpClient http = HttpClient.newBuilder()
                .sslContext(trust.clientContext(own))
                .sslParameters(tls)
                .connectTimeout(CONNECT_TIMEOUT)
                .build()) {
            byte[] csr = CertificateRequests.create(keys, DistinguishedNames.agency(agency), random)
                    .getEncoded();
            HttpRequest.Builder request = to(operation)
                    .header("Content-Type", "application/pkcs10")
                    .POST(BodyPublishers.ofString(Base64.getMimeEncoder().encodeToString(csr)));
            if (authorization != null) {
                request.header("Authorization", authorization);
            }
            List<X509Certificate> issued = send(http, request);
            if (issued.size() != 1) {
                throw new EstException(0, "Expected one certificate but received " + issued.size() + ".", null);
            }
            X509Certificate certificate = issued.getFirst();
            requireOurs(certificate, agency, keys);
            List<X509Certificate> chain = trust.chainOf(certificate, send(http, to("cacerts")));
            return new AgencyCredentials(keys.getPrivate(), chain);
        } catch (IOException e) {
            throw new EstException(0, "No connection to " + server + ": " + e.getMessage(), e);
        } catch (GeneralSecurityException e) {
            throw new EstException(0, "The certificate received does not lead to the CivicMesh root.", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new EstException(0, "Interrupted.", e);
        }
    }

    private HttpRequest.Builder to(String operation) {
        return HttpRequest.newBuilder(URI.create(server + EST + operation)).timeout(ANSWER_TIMEOUT);
    }

    private static List<X509Certificate> send(HttpClient http, HttpRequest.Builder request)
            throws IOException, InterruptedException, EstException {
        HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        String body = response.body();
        if (response.statusCode() != 200) {
            String reason = body.lines().findFirst().orElse("");
            throw new EstException(
                    response.statusCode(),
                    "trust-ca answered " + response.statusCode() + ": "
                            + reason.substring(0, Math.min(reason.length(), MAX_LOGGED_ANSWER)),
                    null);
        }
        try {
            return CertificateEncoding.fromCertsOnlyCms(Base64.getMimeDecoder().decode(body));
        } catch (IllegalArgumentException e) {
            throw new EstException(0, "trust-ca's answer is not a set of certificates.", e);
        }
    }

    private static void requireOurs(X509Certificate certificate, String agency, KeyPair keys) throws EstException {
        boolean ours = certificate.getPublicKey().equals(keys.getPublic())
                && CertificateSubject.agencyCode(certificate)
                        .filter(agency::equals)
                        .isPresent();
        if (!ours) {
            throw new EstException(
                    0,
                    "Received a certificate that is not for this key and agency: "
                            + certificate.getSubjectX500Principal() + ".",
                    null);
        }
    }
}
