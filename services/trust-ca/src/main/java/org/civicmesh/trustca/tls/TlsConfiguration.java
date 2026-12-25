package org.civicmesh.trustca.tls;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

/** Runs the renewal check of {@link ServerCertificate}. */
@Configuration(proxyBeanMethods = false)
@EnableScheduling
class TlsConfiguration {}
