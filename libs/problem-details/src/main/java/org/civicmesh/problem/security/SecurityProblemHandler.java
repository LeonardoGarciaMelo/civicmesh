package org.civicmesh.problem.security;

import org.civicmesh.problem.CommonProblemType;
import org.civicmesh.problem.ProblemType;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Renders Spring Security exceptions as RFC 9457 problems.
 *
 * <p>It runs with the highest precedence: otherwise the catch-all {@code Exception} handler in
 * {@link org.civicmesh.problem.web.CivicMeshProblemHandler} would turn an access denial into a 500.
 *
 * <p>The responses are deliberately generic: telling a caller <em>why</em> it was refused helps attackers.
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SecurityProblemHandler {

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ProblemDetail> handleAuthentication(AuthenticationException ex) {
        return problem(CommonProblemType.UNAUTHENTICATED, "Authentication is required to access this resource.");
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ProblemDetail> handleAccessDenied(AccessDeniedException ex) {
        return problem(CommonProblemType.ACCESS_DENIED, "You are not allowed to perform this request.");
    }

    private static ResponseEntity<ProblemDetail> problem(ProblemType type, String detail) {
        return ResponseEntity.status(type.status())
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(type.toProblemDetail(detail));
    }
}
