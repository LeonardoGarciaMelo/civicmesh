package org.civicmesh.problem.web;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.civicmesh.problem.CommonProblemType;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.problem.security.SecurityProblemHandler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

class CivicMeshProblemHandlerTest {

    private static final String BASE = "https://problems.civicmesh.example/";

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.standaloneSetup(new SampleController())
                // Registered "out of order" on purpose: precedence must come from @Order, not registration.
                .setControllerAdvice(new CivicMeshProblemHandler(), new SecurityProblemHandler())
                .build();
    }

    @Test
    void problemExceptionIsRenderedAsProblemJsonWithItsType() throws Exception {
        mvc.perform(get("/agencies/42"))
                .andExpect(status().isNotFound())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.type").value(BASE + "not-found"))
                .andExpect(jsonPath("$.title").value("Resource not found"))
                .andExpect(jsonPath("$.status").value(404))
                .andExpect(jsonPath("$.detail").value("Agency 42 does not exist."));
    }

    @Test
    void beanValidationFailureListsEachInvalidFieldWithoutEchoingRejectedValues() throws Exception {
        mvc.perform(post("/agencies").contentType(MediaType.APPLICATION_JSON).content("""
                                {"name": " ", "contactEmail": "secret-person-at-nowhere"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.type").value(BASE + "validation-failed"))
                .andExpect(jsonPath("$.errors.length()").value(2))
                .andExpect(jsonPath("$.errors[0].field").value("contactEmail"))
                .andExpect(jsonPath("$.errors[1].field").value("name"))
                .andExpect(content().string(not(containsString("secret-person-at-nowhere"))));
    }

    @Test
    void unreadableBodyIsAMalformedRequest() throws Exception {
        mvc.perform(post("/agencies").contentType(MediaType.APPLICATION_JSON).content("{not json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.type").value(BASE + "malformed-request"))
                .andExpect(jsonPath("$.title").value("Malformed request"));
    }

    @Test
    void unsupportedHttpMethodIsMethodNotAllowed() throws Exception {
        mvc.perform(delete("/agencies/42"))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.type").value(BASE + "method-not-allowed"));
    }

    @Test
    void unsupportedContentTypeIsUnsupportedMediaType() throws Exception {
        mvc.perform(post("/agencies").contentType(MediaType.TEXT_PLAIN).content("hello"))
                .andExpect(status().isUnsupportedMediaType())
                .andExpect(jsonPath("$.type").value(BASE + "unsupported-media-type"));
    }

    @Test
    void unexpectedExceptionBecomesAnOpaqueInternalError() throws Exception {
        mvc.perform(get("/boom"))
                .andExpect(status().isInternalServerError())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.type").value(BASE + "internal-error"))
                .andExpect(jsonPath("$.detail").value("An unexpected error occurred."))
                .andExpect(content().string(not(containsString("1234-5678"))));
    }

    @Test
    void accessDeniedWinsOverTheCatchAllHandler() throws Exception {
        mvc.perform(get("/forbidden"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.type").value(BASE + "access-denied"));
    }

    @Test
    void authenticationFailureIsUnauthenticated() throws Exception {
        mvc.perform(get("/anonymous"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.type").value(BASE + "unauthenticated"));
    }

    record AgencyRequest(@NotBlank String name, @Email String contactEmail) {}

    @RestController
    static class SampleController {

        @GetMapping("/agencies/42")
        String agency() {
            throw new ProblemException(CommonProblemType.NOT_FOUND, "Agency 42 does not exist.");
        }

        @PostMapping("/agencies")
        void create(@Valid @RequestBody AgencyRequest request) {}

        @GetMapping("/boom")
        void boom() {
            throw new IllegalStateException("citizen 1234-5678 lives at a secret address");
        }

        @GetMapping("/forbidden")
        void forbidden() {
            throw new AccessDeniedException("nope");
        }

        @GetMapping("/anonymous")
        void anonymous() {
            throw new InsufficientAuthenticationException("no credentials");
        }
    }
}
