package org.civicmesh.problem.web;

import java.net.URI;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import org.civicmesh.problem.CommonProblemType;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Shared exception handling for CivicMesh services.
 *
 * <p>Spring's {@link ResponseEntityExceptionHandler} already turns framework exceptions into RFC 9457
 * {@link ProblemDetail}s, but with {@code type = about:blank}. This handler only:
 *
 * <ul>
 *   <li>replaces {@code about:blank} with a CivicMesh type URI;
 *   <li>adds a per-field {@code errors} list to validation failures (messages only, never the rejected
 *       values, which may be personal data);
 *   <li>turns any unexpected exception into an opaque 500 that leaks no internal message.
 * </ul>
 */
@RestControllerAdvice
@Order(Ordered.LOWEST_PRECEDENCE)
public class CivicMeshProblemHandler extends ResponseEntityExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(CivicMeshProblemHandler.class);
    private static final URI ABOUT_BLANK = URI.create("about:blank");

    /** One invalid field. {@code field} is null for object-level (cross-field) constraints. */
    public record FieldViolation(
            @Nullable String field, @Nullable String message) {}

    @Override
    protected @Nullable ResponseEntity<Object> handleMethodArgumentNotValid(
            MethodArgumentNotValidException ex, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        ProblemDetail body =
                CommonProblemType.VALIDATION_FAILED.toProblemDetail("The request contains invalid fields.");
        body.setProperty("errors", violations(ex));
        return handleExceptionInternal(ex, body, headers, status, request);
    }

    @Override
    protected @Nullable ResponseEntity<Object> handleExceptionInternal(
            Exception ex, @Nullable Object body, HttpHeaders headers, HttpStatusCode statusCode, WebRequest request) {
        // Let Spring build the response first: for many exceptions (405, 415, ...) the body arrives here as null
        // and Spring only creates the ProblemDetail inside super.handleExceptionInternal.
        ResponseEntity<Object> response = super.handleExceptionInternal(ex, body, headers, statusCode, request);
        if (response != null && response.getBody() instanceof ProblemDetail problem && isUntyped(problem)) {
            typeFor(ex, statusCode).ifPresent(type -> {
                problem.setType(type.type());
                problem.setTitle(type.title());
            });
        }
        return response;
    }

    /** Last resort: anything no other handler recognized. */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDetail> handleUnexpected(Exception ex) {
        // The exception message is NOT copied into the response: it may expose internals or personal data.
        LOG.error("Unhandled exception", ex);
        ProblemDetail body = CommonProblemType.INTERNAL_ERROR.toProblemDetail("An unexpected error occurred.");
        return ResponseEntity.status(body.getStatus())
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(body);
    }

    /**
     * RFC 9457 §4.2.1: a missing type means {@code about:blank}. Spring Framework 7 leaves the type {@code null}
     * by default (earlier versions set {@code about:blank} explicitly), so both forms are checked.
     */
    private static boolean isUntyped(ProblemDetail problem) {
        return problem.getType() == null || ABOUT_BLANK.equals(problem.getType());
    }

    private static Optional<CommonProblemType> typeFor(Exception ex, HttpStatusCode status) {
        if (ex instanceof MethodArgumentNotValidException || ex instanceof HandlerMethodValidationException) {
            return Optional.of(CommonProblemType.VALIDATION_FAILED);
        }
        return switch (status.value()) {
            case 400 -> Optional.of(CommonProblemType.MALFORMED_REQUEST);
            case 404 -> Optional.of(CommonProblemType.NOT_FOUND);
            case 405 -> Optional.of(CommonProblemType.METHOD_NOT_ALLOWED);
            case 406 -> Optional.of(CommonProblemType.NOT_ACCEPTABLE);
            case 415 -> Optional.of(CommonProblemType.UNSUPPORTED_MEDIA_TYPE);
            case 500 -> Optional.of(CommonProblemType.INTERNAL_ERROR);
            // Any other status keeps about:blank, which RFC 9457 defines as "just the HTTP status".
            default -> Optional.empty();
        };
    }

    private static List<FieldViolation> violations(MethodArgumentNotValidException ex) {
        return ex.getBindingResult().getAllErrors().stream()
                .map(error -> new FieldViolation(
                        error instanceof FieldError fieldError ? fieldError.getField() : null,
                        error.getDefaultMessage()))
                .sorted(Comparator.comparing(FieldViolation::field, Comparator.nullsFirst(Comparator.naturalOrder())))
                .toList();
    }
}
