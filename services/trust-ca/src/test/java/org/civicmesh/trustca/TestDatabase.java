package org.civicmesh.trustca;

import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * A real PostgreSQL for tests (ADR-0010), started once per test JVM and shared by every test that needs it.
 *
 * <p>The image is the same one the local stack runs ({@code infra/compose/compose.yaml});
 * {@code TestDatabaseImageTest} fails if the two drift apart. Testcontainers removes the container when the JVM exits.
 */
public final class TestDatabase {

    public static final DockerImageName IMAGE = DockerImageName.parse("postgres:18.7-alpine");

    private static PostgreSQLContainer container;

    private TestDatabase() {}

    public static synchronized PostgreSQLContainer container() {
        if (container == null) {
            container = new PostgreSQLContainer(IMAGE)
                    .withDatabaseName("trustca")
                    .withUsername("trustca")
                    .withPassword("test-only-password");
            container.start();
        }
        return container;
    }

    /** For {@code @DynamicPropertySource} in a {@code @SpringBootTest}. */
    public static void register(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> container().getJdbcUrl());
        registry.add("spring.datasource.username", () -> container().getUsername());
        registry.add("spring.datasource.password", () -> container().getPassword());
    }

    /** For tests that start the application themselves, as command-line arguments. */
    public static String[] arguments() {
        return new String[] {
            "--spring.datasource.url=" + container().getJdbcUrl(),
            "--spring.datasource.username=" + container().getUsername(),
            "--spring.datasource.password=" + container().getPassword()
        };
    }
}
