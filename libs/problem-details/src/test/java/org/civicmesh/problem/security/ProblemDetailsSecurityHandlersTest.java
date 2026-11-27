package org.civicmesh.problem.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.ModelAndView;

class ProblemDetailsSecurityHandlersTest {

    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/v1/anything");
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @Test
    void entryPointDelegatesTheAuthenticationExceptionToTheResolver() {
        List<Exception> seen = new ArrayList<>();
        HandlerExceptionResolver resolver = (req, res, handler, ex) -> {
            seen.add(ex);
            res.setStatus(401);
            return new ModelAndView();
        };
        var exception = new InsufficientAuthenticationException("no credentials");

        new ProblemDetailsSecurityHandlers(resolver).commence(request, response, exception);

        assertThat(seen).containsExactly(exception);
        assertThat(response.getStatus()).isEqualTo(401);
    }

    @Test
    void accessDeniedHandlerDelegatesTheAccessDeniedExceptionToTheResolver() {
        List<Exception> seen = new ArrayList<>();
        HandlerExceptionResolver resolver = (req, res, handler, ex) -> {
            seen.add(ex);
            res.setStatus(403);
            return new ModelAndView();
        };
        var exception = new AccessDeniedException("nope");

        new ProblemDetailsSecurityHandlers(resolver).handle(request, response, exception);

        assertThat(seen).containsExactly(exception);
        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    void entryPointFailsClosedWith401WhenNothingResolvesTheException() {
        HandlerExceptionResolver unresolving = (req, res, handler, ex) -> null;

        new ProblemDetailsSecurityHandlers(unresolving)
                .commence(request, response, new InsufficientAuthenticationException("no credentials"));

        assertThat(response.getStatus()).isEqualTo(401);
    }

    @Test
    void accessDeniedHandlerFailsClosedWith403WhenNothingResolvesTheException() {
        HandlerExceptionResolver unresolving = (req, res, handler, ex) -> null;

        new ProblemDetailsSecurityHandlers(unresolving).handle(request, response, new AccessDeniedException("nope"));

        assertThat(response.getStatus()).isEqualTo(403);
    }
}
