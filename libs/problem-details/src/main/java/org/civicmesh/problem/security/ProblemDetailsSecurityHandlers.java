package org.civicmesh.problem.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.servlet.HandlerExceptionResolver;

/**
 * Bridges Spring Security's filter chain to Spring MVC's exception handling.
 *
 * <p>Security rejects requests in a servlet <em>filter</em>, before any controller runs, so
 * {@code @RestControllerAdvice} never sees those exceptions. This class hands them to MVC's
 * {@link HandlerExceptionResolver}, so 401/403 responses are rendered by {@link SecurityProblemHandler} with
 * the same message converters as every other error.
 *
 * <p>Use it in a service's {@code SecurityFilterChain}:
 *
 * <pre>{@code
 * http.exceptionHandling(e -> e.authenticationEntryPoint(handlers).accessDeniedHandler(handlers));
 * }</pre>
 */
public final class ProblemDetailsSecurityHandlers implements AuthenticationEntryPoint, AccessDeniedHandler {

    private final HandlerExceptionResolver resolver;

    public ProblemDetailsSecurityHandlers(HandlerExceptionResolver resolver) {
        this.resolver = resolver;
    }

    @Override
    public void commence(
            HttpServletRequest request, HttpServletResponse response, AuthenticationException authException) {
        resolve(request, response, authException, HttpServletResponse.SC_UNAUTHORIZED);
    }

    @Override
    public void handle(
            HttpServletRequest request, HttpServletResponse response, AccessDeniedException accessDeniedException) {
        resolve(request, response, accessDeniedException, HttpServletResponse.SC_FORBIDDEN);
    }

    private void resolve(
            HttpServletRequest request, HttpServletResponse response, Exception exception, int fallbackStatus) {
        boolean handled = resolver.resolveException(request, response, null, exception) != null;
        // Fail closed: if nothing rendered the error, the response must still be a refusal, never a 200.
        if (!handled && !response.isCommitted()) {
            response.setStatus(fallbackStatus);
        }
    }
}
