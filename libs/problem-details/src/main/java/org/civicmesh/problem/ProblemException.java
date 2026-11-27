package org.civicmesh.problem;

import org.jspecify.annotations.Nullable;
import org.springframework.web.ErrorResponseException;

/**
 * Exception that carries a CivicMesh {@link ProblemType}.
 *
 * <p>It extends Spring's {@link ErrorResponseException}, so Spring MVC already knows how to render it as
 * {@code application/problem+json} — no custom handler needed.
 */
public class ProblemException extends ErrorResponseException {

    private final transient ProblemType problemType;

    /** @param detail returned to the client; must never contain personal data. */
    public ProblemException(ProblemType problemType, @Nullable String detail) {
        this(problemType, detail, null);
    }

    /** @param detail returned to the client; must never contain personal data. */
    public ProblemException(ProblemType problemType, @Nullable String detail, @Nullable Throwable cause) {
        super(problemType.status(), problemType.toProblemDetail(detail), cause);
        this.problemType = problemType;
    }

    public ProblemType getProblemType() {
        return problemType;
    }
}
