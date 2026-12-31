package org.civicmesh.trustca.enrollment;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import java.security.Principal;
import java.util.List;
import java.util.Locale;
import org.civicmesh.trustca.agency.AgencyView;
import org.civicmesh.trustca.idempotency.IdempotentRequests;
import org.civicmesh.trustca.revocation.RevocationReason;
import org.jspecify.annotations.Nullable;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Suspends and reactivates agencies, for operators. */
@RestController
@RequestMapping("/v1/agencies/{code}/suspension")
class SuspensionController {

    record SuspendAgency(@NotNull RevocationReason reason) {}

    private record Suspend(String agency, RevocationReason reason) {}

    private record Reactivate(String agency) {}

    record SuspendedAgency(AgencyView agency, List<String> revokedCertificates) {}

    private final SuspensionService suspension;
    private final IdempotentRequests idempotent;

    SuspensionController(SuspensionService suspension, IdempotentRequests idempotent) {
        this.suspension = suspension;
        this.idempotent = idempotent;
    }

    @PostMapping
    SuspendedAgency suspend(
            @PathVariable String code,
            @Valid @RequestBody SuspendAgency request,
            @RequestHeader(name = "Idempotency-Key", required = false) @Nullable String idempotencyKey,
            Principal operator) {
        return idempotent.replaying(
                operator.getName(), idempotencyKey, new Suspend(code, request.reason()), SuspendedAgency.class, () -> {
                    var done = suspension.suspend(code, request.reason(), operator.getName());
                    return new SuspendedAgency(
                            done.agency(),
                            done.revoked().stream()
                                    .map(serial -> serial.toString(16).toUpperCase(Locale.ROOT))
                                    .toList());
                });
    }

    @DeleteMapping
    AgencyView reactivate(
            @PathVariable String code,
            @RequestHeader(name = "Idempotency-Key", required = false) @Nullable String idempotencyKey,
            Principal operator) {
        return idempotent.replaying(
                operator.getName(),
                idempotencyKey,
                new Reactivate(code),
                AgencyView.class,
                () -> suspension.reactivate(code));
    }
}
