package org.civicmesh.trustca.agency;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import jakarta.persistence.EntityManager;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.civicmesh.trustca.TestDatabase;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Rule 5: read-then-write on shared state must not lose updates. Two operators editing the same agency is the
 * classic case; {@code @Version} turns the second, stale write into an error instead of a silent overwrite.
 *
 * <p>The test class is NOT transactional: every step runs and commits in its own transaction, as separate HTTP
 * requests would.
 */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class AgencyOptimisticLockingIT {

    private static final Instant NOW = Instant.parse("2026-12-18T10:00:00Z");

    @Autowired
    private AgencyRepository agencies;

    @Autowired
    private EntityManager entityManager;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        TestDatabase.register(registry);
    }

    @AfterEach
    void cleanUp() {
        agencies.deleteAll(); // committed data: nothing rolls it back for us
    }

    @Test
    void aStaleCopyCannotOverwriteANewerChange() {
        UUID id = inTransaction(() -> agencies.save(Agency.register("traffic-department", "Traffic Department", NOW))
                .id());

        // Both operators open the same agency (version 0).
        Agency operatorA = inTransaction(() -> agencies.findById(id).orElseThrow());
        Agency operatorB = inTransaction(() -> agencies.findById(id).orElseThrow());

        // A suspends it and saves first: version 0 → 1.
        operatorA.suspend();
        inTransaction(() -> agencies.save(operatorA));

        // B, still holding version 0, renames it: refused instead of silently reverting A's suspension.
        operatorB.rename("Traffic Dept.");
        assertThatThrownBy(() -> inTransaction(() -> agencies.save(operatorB)))
                .isInstanceOf(OptimisticLockingFailureException.class);

        Agency stored = inTransaction(() -> agencies.findById(id).orElseThrow());
        assertThat(stored.status()).as("A's change survived").isEqualTo(AgencyStatus.SUSPENDED);
        assertThat(stored.displayName()).as("B's stale change was not applied").isEqualTo("Traffic Department");
        assertThat(stored.version()).isEqualTo(1);
    }

    @Test
    void ofTwoTrulyConcurrentUpdatesExactlyOneWins() throws Exception {
        UUID id = inTransaction(() -> agencies.save(Agency.register("civil-registry", "Civil Registry", NOW))
                .id());
        // Both threads must have READ the agency before either WRITES it: that is the dangerous interleaving.
        CyclicBarrier bothHaveRead = new CyclicBarrier(2);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            List<Future<Boolean>> results = pool.invokeAll(List.of(
                    update(id, bothHaveRead, Agency::suspend),
                    update(id, bothHaveRead, agency -> agency.rename("Civil Registry Office"))));

            long successes = 0;
            for (Future<Boolean> result : results) {
                if (result.get(30, TimeUnit.SECONDS)) {
                    successes++;
                }
            }
            assertThat(successes).as("exactly one update may succeed").isEqualTo(1);
        } finally {
            pool.shutdownNow();
        }

        Agency stored = inTransaction(() -> agencies.findById(id).orElseThrow());
        assertThat(stored.version()).as("one committed change, not two").isEqualTo(1);
        boolean suspended = stored.status() == AgencyStatus.SUSPENDED;
        boolean renamed = stored.displayName().equals("Civil Registry Office");
        assertThat(suspended ^ renamed)
                .as("the winner's change only — never a mix of both")
                .isTrue();
    }

    @Test
    void anAgencyCannotBeChangedWhileACertificateIsBeingIssuedToIt() throws Exception {
        UUID id = inTransaction(() -> agencies.save(Agency.register("revenue-service", "Revenue Service", NOW))
                .id());
        // The row lock an UPDATE needs, failing at once instead of waiting.
        Callable<Boolean> tryToChange = () -> {
            try {
                return inTransaction(() -> !entityManager
                        .createNativeQuery("SELECT 1 FROM agency WHERE id = ?1 FOR NO KEY UPDATE NOWAIT")
                        .setParameter(1, id)
                        .getResultList()
                        .isEmpty());
            } catch (RuntimeException locked) {
                return false;
            }
        };

        try (ExecutorService other = Executors.newSingleThreadExecutor()) {
            boolean changedDuringIssuance = inTransaction(() -> {
                agencies.findByCodeForShare("revenue-service").orElseThrow(); // what EnrollmentService does first
                try {
                    return other.submit(tryToChange).get(30, TimeUnit.SECONDS);
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });

            assertThat(changedDuringIssuance).isFalse();
            assertThat(other.submit(tryToChange).get(30, TimeUnit.SECONDS))
                    .as("free again once the transaction ends")
                    .isTrue();
        }
    }

    /** Reads the agency, waits until the other thread has read it too, then applies {@code change} and commits. */
    private Callable<Boolean> update(UUID id, CyclicBarrier bothHaveRead, Consumer<Agency> change) {
        return () -> {
            try {
                inTransaction(() -> {
                    Agency agency = agencies.findById(id).orElseThrow();
                    await(bothHaveRead);
                    change.accept(agency);
                    return agencies.saveAndFlush(agency);
                });
                return true;
            } catch (OptimisticLockingFailureException lostTheRace) {
                return false;
            }
        };
    }

    private <T> T inTransaction(Supplier<T> work) {
        return new TransactionTemplate(transactionManager).execute(status -> work.get());
    }

    private static void await(CyclicBarrier barrier) {
        try {
            barrier.await(30, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new IllegalStateException("The other thread never arrived", e);
        }
    }
}
