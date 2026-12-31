package org.civicmesh.trustca;

import java.util.Locale;
import org.civicmesh.problem.ProblemType;
import org.springframework.http.HttpStatus;

/** Errors specific to trust-ca's management API. */
public enum TrustCaProblemType implements ProblemType {
    AGENCY_ALREADY_EXISTS("Agency already exists", HttpStatus.CONFLICT),
    AGENCY_NOT_SUSPENDED("Agency not suspended", HttpStatus.CONFLICT),
    AGENCY_SUSPENDED("Agency suspended", HttpStatus.CONFLICT),
    CERTIFICATE_ALREADY_REVOKED("Certificate already revoked", HttpStatus.CONFLICT),
    IDEMPOTENCY_KEY_INVALID("Invalid idempotency key", HttpStatus.BAD_REQUEST),
    IDEMPOTENCY_KEY_REUSED("Idempotency key reused for another request", HttpStatus.UNPROCESSABLE_CONTENT),
    SECRET_ALREADY_SHOWN("Secret already shown", HttpStatus.CONFLICT);

    private final String title;
    private final HttpStatus status;

    TrustCaProblemType(String title, HttpStatus status) {
        this.title = title;
        this.status = status;
    }

    @Override
    public String slug() {
        return name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    @Override
    public String title() {
        return title;
    }

    @Override
    public HttpStatus status() {
        return status;
    }
}
