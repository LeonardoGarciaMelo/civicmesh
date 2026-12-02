package org.civicmesh.pki;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.time.temporal.TemporalAmount;

/**
 * The validity period of a certificate.
 *
 * @param notBefore first instant the certificate is valid
 * @param notAfter last instant the certificate is valid
 */
public record Validity(Instant notBefore, Instant notAfter) {

    /** {@code notBefore} is moved into the past so a peer whose clock runs slightly behind still accepts it. */
    public static final Duration CLOCK_SKEW_ALLOWANCE = Duration.ofMinutes(5);

    public Validity {
        if (!notAfter.isAfter(notBefore)) {
            throw new IllegalArgumentException("notAfter must be after notBefore");
        }
    }

    /**
     * A validity period starting now (backdated by {@link #CLOCK_SKEW_ALLOWANCE}) and lasting {@code lifetime}.
     *
     * <p>Times are truncated to whole seconds, the precision of X.509 time fields. The lifetime is added in UTC, so a
     * {@link java.time.Period} of years is calendar-correct (leap years included).
     */
    public static Validity startingAt(Instant now, TemporalAmount lifetime) {
        Instant start = now.truncatedTo(ChronoUnit.SECONDS);
        Instant notAfter = start.atOffset(ZoneOffset.UTC).plus(lifetime).toInstant();
        return new Validity(start.minus(CLOCK_SKEW_ALLOWANCE), notAfter);
    }
}
