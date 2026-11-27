package org.civicmesh.problem;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.http.ProblemDetail;

class CommonProblemTypeTest {

    @ParameterizedTest
    @EnumSource(CommonProblemType.class)
    void typeUriIsAnAbsoluteHttpsUriUnderTheCatalogBase(CommonProblemType type) {
        URI uri = type.type();

        assertThat(uri.isAbsolute()).isTrue();
        assertThat(uri.getScheme()).isEqualTo("https");
        assertThat(uri.toString()).isEqualTo("https://problems.civicmesh.example/" + type.slug());
    }

    @ParameterizedTest
    @EnumSource(CommonProblemType.class)
    void slugIsKebabCase(CommonProblemType type) {
        assertThat(type.slug()).matches("[a-z]+(-[a-z]+)*");
    }

    @ParameterizedTest
    @EnumSource(CommonProblemType.class)
    void statusIsAnErrorStatus(CommonProblemType type) {
        assertThat(type.status().isError()).isTrue();
    }

    @Test
    void slugsAreUnique() {
        assertThat(Arrays.stream(CommonProblemType.values()).map(CommonProblemType::slug))
                .doesNotHaveDuplicates();
    }

    @Test
    void slugIsDerivedFromTheConstantName() {
        assertThat(CommonProblemType.UNSUPPORTED_MEDIA_TYPE.slug()).isEqualTo("unsupported-media-type");
    }

    @Test
    void toProblemDetailFillsEveryRfc9457Member() {
        ProblemDetail problem = CommonProblemType.NOT_FOUND.toProblemDetail("Agency 42 does not exist.");

        assertThat(problem.getType()).hasToString("https://problems.civicmesh.example/not-found");
        assertThat(problem.getTitle()).isEqualTo("Resource not found");
        assertThat(problem.getStatus()).isEqualTo(404);
        assertThat(problem.getDetail()).isEqualTo("Agency 42 does not exist.");
    }
}
