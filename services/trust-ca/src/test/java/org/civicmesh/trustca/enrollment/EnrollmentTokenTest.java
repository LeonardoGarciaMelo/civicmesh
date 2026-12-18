package org.civicmesh.trustca.enrollment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class EnrollmentTokenTest {

    private static final Instant NOW = Instant.parse("2026-12-18T10:00:00Z");
    private static final Duration FOUR_HOURS = Duration.ofHours(4);
    private static final UUID AGENCY = UUID.randomUUID();

    @Test
    void expiresAfterItsLifetime() {
        EnrollmentToken token = EnrollmentToken.issue(AGENCY, new byte[32], NOW, FOUR_HOURS);

        assertThat(token.expiresAt()).isEqualTo(NOW.plus(FOUR_HOURS));
        assertThat(token.isUsable(NOW)).isTrue();
        assertThat(token.isUsable(NOW.plus(FOUR_HOURS).minusSeconds(1))).isTrue();
        assertThat(token.isUsable(NOW.plus(FOUR_HOURS)))
                .as("expiry is exclusive")
                .isFalse();
    }

    @Test
    void refusesAnythingButASha256Digest() {
        assertThatThrownBy(() -> EnrollmentToken.issue(AGENCY, new byte[16], NOW, FOUR_HOURS))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> EnrollmentToken.issue(AGENCY, null, NOW, FOUR_HOURS))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void refusesANonPositiveLifetime() {
        assertThatThrownBy(() -> EnrollmentToken.issue(AGENCY, new byte[32], NOW, Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void storedHashCannotBeChangedFromOutside() {
        byte[] hash = new byte[32];
        EnrollmentToken token = EnrollmentToken.issue(AGENCY, hash, NOW, FOUR_HOURS);

        hash[0] = 1; // the caller's array
        token.tokenHash()[1] = 1; // the returned copy

        assertThat(token.tokenHash()).containsOnly(0);
    }
}
