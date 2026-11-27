package org.civicmesh.trustca;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/** Trust service: the CivicMesh certificate authority (root + issuing CA, onboarding, revocation). */
@SpringBootApplication
public class TrustCaApplication {

    public static void main(String[] args) {
        SpringApplication.run(TrustCaApplication.class, args);
    }
}
