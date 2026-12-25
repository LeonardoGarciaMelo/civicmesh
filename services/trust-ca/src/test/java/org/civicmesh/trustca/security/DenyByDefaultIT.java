package org.civicmesh.trustca.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.civicmesh.trustca.TestDatabase;
import org.civicmesh.trustca.TestHttps;
import org.civicmesh.trustca.TestIssuingCaToken;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Proves rule 2 (deny by default) against the real application over real HTTPS, as a caller without a client certificate.
 *
 * <p>The most important test is {@link #everyRegisteredEndpointRefusesAnonymousCallers()}: it discovers every
 * MVC endpoint at runtime, so an endpoint added in the future is covered without anyone editing this test.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(DenyByDefaultIT.ProbeController.class)
class DenyByDefaultIT {

    private static final String PROBLEMS = "https://problems.civicmesh.example/";
    private static final Set<String> REFUSAL_TYPES = Set.of(PROBLEMS + "unauthenticated", PROBLEMS + "access-denied");

    private final HttpClient http = TestHttps.anonymous(TestIssuingCaToken.pki().root);
    private final JsonMapper json = JsonMapper.builder().build();

    @LocalServerPort
    private int port;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlerMapping;

    /** A real PostgreSQL, and an issuing CA generated at runtime (rule 6): the service needs both to start. */
    @DynamicPropertySource
    static void environment(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
        TestIssuingCaToken.register(registry);
    }

    @Test
    void healthIsPublicAndRevealsNoDetails() throws Exception {
        HttpResponse<String> response = send("GET", "/actuator/health");

        assertThat(response.statusCode()).isEqualTo(200);
        JsonNode body = json.readTree(response.body());
        assertThat(body.get("status").asString()).isEqualTo("UP");
        assertThat(body.has("components")).isFalse();
        assertThat(body.has("details")).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/actuator/health/liveness", "/actuator/health/readiness"})
    void healthProbesArePublic(String path) throws Exception {
        assertThat(send("GET", path).statusCode()).isEqualTo(200);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "/actuator",
                "/actuator/env",
                "/actuator/beans",
                "/actuator/configprops",
                "/actuator/heapdump",
                "/actuator/info",
                "/actuator/loggers",
                "/actuator/mappings",
                "/actuator/metrics",
                "/actuator/health/diskSpace"
            })
    void sensitiveActuatorEndpointsRequireAuthentication(String path) throws Exception {
        assertUnauthenticated(send("GET", path));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/", "/v1/does-not-exist", "/error", "/v1/probe"})
    void anonymousGetIsUnauthenticatedEvenForUnknownPaths(String path) throws Exception {
        assertUnauthenticated(send("GET", path));
    }

    @ParameterizedTest
    @ValueSource(strings = {"POST", "PUT", "PATCH", "DELETE"})
    void publicHealthEndpointOnlyAllowsGet(String method) throws Exception {
        assertRefused(send(method, "/actuator/health"));
    }

    @Test
    void anonymousStateChangingRequestIsRefused() throws Exception {
        // CSRF protection rejects it (403) before authorization even runs (401). Either way: refused.
        HttpResponse<String> response = send("POST", "/v1/probe");

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(problemType(response)).isEqualTo(PROBLEMS + "access-denied");
    }

    @Test
    void everyRegisteredEndpointRefusesAnonymousCallers() throws Exception {
        List<String> checked = new ArrayList<>();

        for (RequestMappingInfo mapping : handlerMapping.getHandlerMethods().keySet()) {
            Set<String> methods = mapping.getMethodsCondition().getMethods().stream()
                    .map(Enum::name)
                    .collect(java.util.stream.Collectors.toSet());
            if (methods.isEmpty()) {
                methods = Set.of("GET", "POST"); // mapped to every method: sample a safe and an unsafe one
            }
            for (String pattern : mapping.getPatternValues()) {
                String path = concretePath(pattern);
                for (String method : methods) {
                    assertRefused(send(method, path));
                    checked.add(method + " " + path);
                }
            }
        }

        // Guard against a vacuous pass: the probe endpoints must have been discovered and checked.
        assertThat(checked).contains("GET /v1/probe", "POST /v1/probe");
    }

    /** Turns {@code /v1/agencies/{id}/**} into a callable path such as {@code /v1/agencies/1/x}. */
    private static String concretePath(String pattern) {
        return pattern.replaceAll("\\{[^}]+}", "1").replace("**", "x").replace("*", "x");
    }

    private void assertUnauthenticated(HttpResponse<String> response) throws Exception {
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/problem+json");
        assertThat(problemType(response)).isEqualTo(PROBLEMS + "unauthenticated");
    }

    private void assertRefused(HttpResponse<String> response) throws Exception {
        assertThat(response.statusCode())
                .as("%s %s", response.request().method(), response.uri())
                .isIn(401, 403);
        assertThat(problemType(response)).isIn(REFUSAL_TYPES);
    }

    private String problemType(HttpResponse<String> response) throws Exception {
        return json.readTree(response.body()).get("type").asString();
    }

    private HttpResponse<String> send(String method, String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://localhost:" + port + path))
                .method(method, HttpRequest.BodyPublishers.noBody())
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /**
     * A stand-in for the real endpoints of later phases. Being nested in a test class keeps it out of component
     * scanning; it is registered only through {@code @Import} above.
     */
    @RestController
    static class ProbeController {

        @GetMapping("/v1/probe")
        String read() {
            return "this must never be reachable anonymously";
        }

        @PostMapping("/v1/probe")
        String write() {
            return "this must never be reachable anonymously";
        }
    }
}
