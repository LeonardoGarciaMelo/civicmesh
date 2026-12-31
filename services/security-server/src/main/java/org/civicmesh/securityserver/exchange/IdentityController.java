package org.civicmesh.securityserver.exchange;

import java.security.Principal;
import org.civicmesh.securityserver.identity.LocalAgency;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Lets two agencies confirm that each knows who the other is. */
@RestController
class IdentityController {

    static final String PATH = "/v1/identity";

    private final LocalAgency self;

    IdentityController(LocalAgency self) {
        this.self = self;
    }

    @GetMapping(PATH)
    Identity identity(Principal caller) {
        return new Identity(self.code(), caller.getName());
    }
}
