package org.civicmesh.trustca.publication;

import org.apache.catalina.connector.Connector;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.stereotype.Component;

/**
 * A second port, without TLS, for the CRLs, OCSP and the CA certificate (ADR-0009, ADR-0016). All are signed, so HTTPS would add
 * nothing, and would make checking one certificate depend on checking another first.
 *
 * <p>{@code SecurityConfiguration} refuses everything else on this port.
 */
@Component
class PkiPort implements WebServerFactoryCustomizer<TomcatServletWebServerFactory> {

    private final int port;

    PkiPort(@Value("${civicmesh.trust-ca.pki-port}") int port) {
        this.port = port;
    }

    @Override
    public void customize(TomcatServletWebServerFactory factory) {
        Connector connector = new Connector();
        connector.setPort(port);
        // OCSP requests in base64 may contain an encoded slash, which Tomcat refuses by default.
        connector.setEncodedSolidusHandling("passthrough");
        factory.addAdditionalConnectors(connector);
    }
}
