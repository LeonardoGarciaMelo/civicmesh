package org.civicmesh.trustca.idempotency;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.civicmesh.problem.ProblemException;
import org.civicmesh.trustca.TrustCaProblemType;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

/**
 * Makes a request safe to repeat (rule 4, ADR-0015). A client that never got the answer sends the request again with the
 * same {@code Idempotency-Key}; the work is done once.
 *
 * <p>The record is inserted first, in the same transaction as the work. A concurrent duplicate blocks on the primary key
 * until that transaction ends: if it committed, the duplicate finds the answer; if it failed, nothing was stored and the
 * duplicate does the work.
 */
@Component
public class IdempotentRequests {

    private static final Duration RETENTION = Duration.ofHours(24);
    private static final Pattern KEY_FORMAT = Pattern.compile("[\\x21-\\x7E]{1,255}"); // visible ASCII

    private final JdbcClient jdbc;
    private final JsonMapper json;
    private final Clock clock;

    IdempotentRequests(JdbcClient jdbc, JsonMapper json, Clock clock) {
        this.jdbc = jdbc;
        this.json = json;
        this.clock = clock;
    }

    /**
     * Runs {@code work}, or returns the answer it gave the first time.
     *
     * @param caller who is asking; keys are private to a caller
     * @param key the Idempotency-Key header, or null if absent: the work then always runs
     * @param request what is asked for, compared between repetitions
     */
    @Transactional
    public <T> T replaying(
            String caller, @Nullable String key, Object request, Class<T> responseType, Supplier<T> work) {
        if (key == null) {
            return work.get();
        }
        String stored = begin(caller, key, request);
        if (stored != null) {
            return json.readValue(stored, responseType);
        }
        T response = work.get();
        jdbc.sql("UPDATE idempotency_record SET response = :response WHERE caller = :caller AND idempotency_key = :key")
                .param("response", json.writeValueAsString(response))
                .param("caller", caller)
                .param("key", key)
                .update();
        return response;
    }

    /** As {@link #replaying}, when the answer is a secret: it is never stored, so a repetition is refused instead. */
    @Transactional
    public <T> T showingOnce(String caller, @Nullable String key, Object request, Supplier<T> work) {
        if (key != null) {
            begin(caller, key, request);
        }
        return work.get();
    }

    /** Returns null if this is the first request with the key, else the stored answer. */
    private @Nullable String begin(String caller, String key, Object request) {
        if (!KEY_FORMAT.matcher(key).matches()) {
            throw new ProblemException(
                    TrustCaProblemType.IDEMPOTENCY_KEY_INVALID,
                    "Idempotency-Key must be 1 to 255 visible ASCII characters.");
        }
        byte[] hash = sha256(request.getClass().getName() + json.writeValueAsString(request));
        int inserted = jdbc.sql("""
                        INSERT INTO idempotency_record (caller, idempotency_key, request_hash, created_at)
                        VALUES (:caller, :key, :hash, :now)
                        ON CONFLICT DO NOTHING
                        """)
                .param("caller", caller)
                .param("key", key)
                .param("hash", hash)
                .param("now", Timestamp.from(clock.instant()))
                .update();
        if (inserted == 1) {
            return null;
        }
        StoredRecord previous = jdbc.sql("""
                        SELECT request_hash, response FROM idempotency_record
                        WHERE caller = :caller AND idempotency_key = :key
                        """)
                .param("caller", caller)
                .param("key", key)
                .query((row, number) -> new StoredRecord(row.getBytes("request_hash"), row.getString("response")))
                .single();
        if (!MessageDigest.isEqual(previous.requestHash(), hash)) {
            throw new ProblemException(
                    TrustCaProblemType.IDEMPOTENCY_KEY_REUSED,
                    "This Idempotency-Key was already used for a different request.");
        }
        if (previous.response() == null) {
            throw new ProblemException(
                    TrustCaProblemType.SECRET_ALREADY_SHOWN,
                    "This request was already carried out and its secret cannot be shown again."
                            + " Create a new one with another Idempotency-Key.");
        }
        return previous.response();
    }

    @Scheduled(initialDelayString = "PT1H", fixedDelayString = "PT1H")
    @Transactional
    void deleteExpired() {
        jdbc.sql("DELETE FROM idempotency_record WHERE created_at < :limit")
                .param("limit", Timestamp.from(clock.instant().minus(RETENTION)))
                .update();
    }

    private record StoredRecord(
            byte[] requestHash, @Nullable String response) {}

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available.", e);
        }
    }
}
