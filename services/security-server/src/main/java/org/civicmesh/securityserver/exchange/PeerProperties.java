package org.civicmesh.securityserver.exchange;

import java.net.URI;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** @param peers addresses of the other agencies' security servers */
@ConfigurationProperties("civicmesh.security-server")
record PeerProperties(@DefaultValue List<URI> peers) {}
