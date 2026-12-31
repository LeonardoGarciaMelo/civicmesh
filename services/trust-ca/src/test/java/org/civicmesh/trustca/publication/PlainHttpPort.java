package org.civicmesh.trustca.publication;

import java.net.URI;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;

/** Finds the random port a test application serves plain HTTP on; Spring's {@code @LocalServerPort} is the HTTPS one. */
final class PlainHttpPort {

    private PlainHttpPort() {}

    static URI uri(ServletWebServerApplicationContext context, String path) {
        var server = ((TomcatWebServer) context.getWebServer()).getTomcat().getService();
        for (var connector : server.findConnectors()) {
            if (!connector.getSecure()) {
                return URI.create("http://localhost:" + connector.getLocalPort() + path);
            }
        }
        throw new AssertionError("no plain HTTP port");
    }
}
