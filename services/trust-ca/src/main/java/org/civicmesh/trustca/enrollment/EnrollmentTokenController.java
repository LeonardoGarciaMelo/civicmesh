package org.civicmesh.trustca.enrollment;

import java.security.Principal;
import java.time.Instant;
import org.civicmesh.trustca.idempotency.IdempotentRequests;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Creates the one-time tokens operators hand to agencies (ADR-0008). */
@RestController
class EnrollmentTokenController {

    private record CreateToken(String agency) {}

    record CreatedToken(String token, Instant expiresAt) {

        @Override
        public String toString() {
            return "CreatedToken[token=***, expiresAt=" + expiresAt + "]";
        }
    }

    private final EnrollmentService enrollment;
    private final IdempotentRequests idempotent;

    EnrollmentTokenController(EnrollmentService enrollment, IdempotentRequests idempotent) {
        this.enrollment = enrollment;
        this.idempotent = idempotent;
    }

    @PostMapping("/v1/agencies/{code}/enrollment-tokens")
    @ResponseStatus(HttpStatus.CREATED)
    CreatedToken create(
            @PathVariable String code,
            @RequestHeader(name = "Idempotency-Key", required = false) @Nullable String idempotencyKey,
            Principal operator) {
        NewEnrollmentToken token = idempotent.showingOnce(
                operator.getName(), idempotencyKey, new CreateToken(code), () -> enrollment.createToken(code));
        return new CreatedToken(token.value(), token.expiresAt());
    }
}
