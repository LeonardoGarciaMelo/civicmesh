package org.civicmesh.trustca;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/** Tests must run on the same PostgreSQL version as the local stack, or they stop proving anything about it. */
class TestDatabaseImageTest {

    private static final Path COMPOSE_FILE = Path.of("../../infra/compose/compose.yaml");
    private static final Pattern POSTGRES_IMAGE = Pattern.compile("image:\\s*(postgres:\\S+)");

    @Test
    void testContainerUsesTheSameImageAsTheLocalStack() throws Exception {
        var matcher = POSTGRES_IMAGE.matcher(Files.readString(COMPOSE_FILE));

        assertThat(matcher.find()).as("a postgres image in %s", COMPOSE_FILE).isTrue();
        assertThat(TestDatabase.IMAGE.asCanonicalNameString()).isEqualTo(matcher.group(1));
    }
}
