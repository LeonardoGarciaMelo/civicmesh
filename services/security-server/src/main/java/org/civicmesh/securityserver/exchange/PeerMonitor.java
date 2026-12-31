package org.civicmesh.securityserver.exchange;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.civicmesh.securityserver.identity.AgencyIdentity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClientException;

/**
 * Regularly checks that every configured peer can be reached and that both sides know who the other is, so that a broken
 * connection shows up in the log before somebody needs it. Logs changes only.
 */
@Component
public class PeerMonitor {

    private static final Logger LOG = LoggerFactory.getLogger(PeerMonitor.class);

    private final List<Peer> peers;
    private final PeerClient client;
    private final AgencyIdentity self;
    private final Map<String, Boolean> connected = new ConcurrentHashMap<>();

    PeerMonitor(PeerProperties properties, PeerClient client, AgencyIdentity self) {
        this.peers = properties.peers().stream().map(Peer::at).toList();
        this.client = client;
        this.self = self;
    }

    @Scheduled(initialDelayString = "PT5S", fixedDelayString = "PT1M")
    void check() {
        peers.forEach(this::check);
    }

    private void check(Peer peer) {
        String problem = problemWith(peer);
        Boolean before = connected.put(peer.agency(), problem == null);
        if (before != null && before == (problem == null)) {
            return;
        }
        if (problem == null) {
            LOG.info("Connected to agency {}: each side verified the other", peer.agency());
        } else {
            LOG.warn("No trusted connection to agency {}: {}", peer.agency(), problem);
        }
    }

    /** @return null if all is well */
    private String problemWith(Peer peer) {
        try {
            Identity answer = client.identityOf(peer);
            Identity expected = new Identity(peer.agency(), self.code());
            return answer.equals(expected) ? null : "expected " + expected + " but it answered " + answer;
        } catch (RestClientException e) {
            return NestedExceptionUtils.getMostSpecificCause(e).toString();
        }
    }

    /** @return whether the last check of this agency succeeded */
    boolean isConnected(String agency) {
        return connected.getOrDefault(agency, false);
    }
}
