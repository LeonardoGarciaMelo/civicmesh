package org.civicmesh.securityserver;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.scheduling.annotation.EnableScheduling;

/** One agency's door to the other agencies (ADR-0017). Every agency runs its own, with its own certificate. */
@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class SecurityServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(SecurityServerApplication.class, args);
    }
}
