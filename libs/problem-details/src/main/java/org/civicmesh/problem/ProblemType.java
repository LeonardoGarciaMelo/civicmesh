package org.civicmesh.problem;

import java.net.URI;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;

/**
 * A kind of error in the CivicMesh catalog.
 *
 * <p>RFC 9457 identifies a problem by its {@code type} URI: clients branch on that URI, never on the
 * human-readable {@code title} or {@code detail}. Every CivicMesh type URI lives under {@link #BASE_URI}.
 *
 * <p>Shared types are in {@link CommonProblemType}. A service adds its own domain types by declaring an
 * enum that implements this interface.
 */
public interface ProblemType {

    /** {@code .example} is reserved by RFC 2606, so these URIs can never point at a real host. */
    URI BASE_URI = URI.create("https://problems.civicmesh.example/");

    /** Last path segment of the type URI, in kebab-case. Stable: changing it breaks clients. */
    String slug();

    /** Short summary that does not change between occurrences of the problem. */
    String title();

    HttpStatus status();

    default URI type() {
        return BASE_URI.resolve(slug());
    }

    /**
     * Builds a {@link ProblemDetail} for one occurrence of this problem.
     *
     * @param detail explanation of this occurrence. It is returned to the client and may be logged, so it
     *     must never contain personal data.
     */
    default ProblemDetail toProblemDetail(@Nullable String detail) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status(), detail);
        problem.setType(type());
        problem.setTitle(title());
        return problem;
    }
}
