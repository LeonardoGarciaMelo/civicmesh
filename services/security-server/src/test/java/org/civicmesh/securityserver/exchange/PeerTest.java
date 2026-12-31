package org.civicmesh.securityserver.exchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.net.URI;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PeerTest {

    @Test
    void theHostNameSaysWhichAgencyItIs() {
        Peer peer = Peer.at(URI.create("https://traffic-department.agencies.civicmesh.test:9443"));

        assertThat(peer.agency()).isEqualTo("traffic-department");
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "http://traffic-department.agencies.civicmesh.test:9443",
                "https://localhost:9443",
                "https://.agencies.civicmesh.test",
                "https://a.b.agencies.civicmesh.test",
                "https://user@traffic-department.agencies.civicmesh.test",
                "https://traffic-department.agencies.civicmesh.test/v1",
                "traffic-department"
            })
    void anythingElseIsAConfigurationMistake(String url) {
        assertThatIllegalArgumentException().isThrownBy(() -> Peer.at(URI.create(url)));
    }
}
