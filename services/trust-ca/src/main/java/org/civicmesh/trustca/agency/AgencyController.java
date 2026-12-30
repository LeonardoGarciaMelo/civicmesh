package org.civicmesh.trustca.agency;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.net.URI;
import java.security.Principal;
import java.time.Clock;
import java.time.Instant;
import org.civicmesh.problem.CommonProblemType;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.trustca.TrustCaProblemType;
import org.civicmesh.trustca.idempotency.IdempotentRequests;
import org.jspecify.annotations.Nullable;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** The agency registry, for operators. */
@RestController
@RequestMapping("/v1/agencies")
class AgencyController {

    record RegisterAgency(
            @NotNull
            @Size(max = Agency.CODE_MAX_LENGTH)
            @Pattern(
                    regexp = Agency.CODE_REGEX,
                    message = "must be lowercase letters, digits and inner hyphens, starting with a letter")
            String code,

            @NotBlank @Size(max = Agency.DISPLAY_NAME_MAX_LENGTH)
            String displayName) {}

    record AgencyView(String code, String displayName, AgencyStatus status, Instant createdAt) {

        static AgencyView of(Agency agency) {
            return new AgencyView(agency.code(), agency.displayName(), agency.status(), agency.createdAt());
        }
    }

    private final AgencyRepository agencies;
    private final IdempotentRequests idempotent;
    private final Clock clock;

    AgencyController(AgencyRepository agencies, IdempotentRequests idempotent, Clock clock) {
        this.agencies = agencies;
        this.idempotent = idempotent;
        this.clock = clock;
    }

    @PostMapping
    ResponseEntity<AgencyView> register(
            @Valid @RequestBody RegisterAgency request,
            @RequestHeader(name = "Idempotency-Key", required = false) @Nullable String idempotencyKey,
            Principal operator) {
        AgencyView agency = idempotent.replaying(
                operator.getName(), idempotencyKey, request, AgencyView.class, () -> register(request));
        return ResponseEntity.created(URI.create("/v1/agencies/" + agency.code()))
                .body(agency);
    }

    private AgencyView register(RegisterAgency request) {
        try {
            return AgencyView.of(
                    agencies.saveAndFlush(Agency.register(request.code(), request.displayName(), clock.instant())));
        } catch (DataIntegrityViolationException e) {
            // The only constraint a validated request can still violate is the unique code.
            throw new ProblemException(
                    TrustCaProblemType.AGENCY_ALREADY_EXISTS, "Agency '" + request.code() + "' already exists.", e);
        }
    }

    @GetMapping("/{code}")
    AgencyView get(@PathVariable String code) {
        return agencies.findByCode(code)
                .map(AgencyView::of)
                .orElseThrow(() -> new ProblemException(CommonProblemType.NOT_FOUND, "No agency has this code."));
    }
}
