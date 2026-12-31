package org.civicmesh.securityserver.exchange;

import java.net.http.HttpClient;
import java.time.Duration;
import javax.net.ssl.SSLParameters;
import org.civicmesh.securityserver.identity.AgencyTrust;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/** Calls other agencies' security servers, presenting this agency's certificate and verifying theirs. */
@Component
public class PeerClient {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(10);

    private final RestClient http;

    PeerClient(AgencyTrust trust) {
        SSLParameters tls = new SSLParameters();
        tls.setProtocols(new String[] {"TLSv1.3"});
        // This client always checks that the certificate carries the host name it called; see Peer.
        var requests = new JdkClientHttpRequestFactory(HttpClient.newBuilder()
                .sslContext(trust.clientContext())
                .sslParameters(tls)
                .connectTimeout(CONNECT_TIMEOUT)
                .build());
        requests.setReadTimeout(READ_TIMEOUT);
        this.http = RestClient.builder().requestFactory(requests).build();
    }

    /** @throws org.springframework.web.client.RestClientException if there is no trusted connection or no proper answer */
    public Identity identityOf(Peer peer) {
        return http.get()
                .uri(peer.url().resolve(IdentityController.PATH))
                .retrieve()
                .requiredBody(Identity.class);
    }
}
