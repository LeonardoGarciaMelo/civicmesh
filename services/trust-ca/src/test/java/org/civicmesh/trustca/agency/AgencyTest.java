package org.civicmesh.trustca.agency;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AgencyTest {

    private static final Instant NOW = Instant.parse("2026-12-18T10:00:00Z");

    @Test
    void registeredAgencyStartsActiveAndUnsaved() {
        Agency agency = Agency.register("traffic-department", "  Traffic Department  ", NOW);

        assertThat(agency.code()).isEqualTo("traffic-department");
        assertThat(agency.displayName()).isEqualTo("Traffic Department");
        assertThat(agency.status()).isEqualTo(AgencyStatus.ACTIVE);
        assertThat(agency.createdAt()).isEqualTo(NOW);
        assertThat(agency.id()).as("assigned by Hibernate when saved").isNull();
        assertThat(agency.version()).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"civil-registry", "a", "revenue2", "x-1"})
    void acceptsDnsLabelCodes(String code) {
        assertThat(Agency.register(code, "Name", NOW).code()).isEqualTo(code);
    }

    /** The same cases the database refuses (SchemaIT): Java and SQL agree on the rule. */
    @ParameterizedTest
    @ValueSource(
            strings = {"Traffic", "-traffic", "traffic-", "traffic_department", "9traffic", "traffic department", ""})
    void refusesCodesThatAreNotDnsLabels(String code) {
        assertThatThrownBy(() -> Agency.register(code, "Name", NOW))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("DNS label");
    }

    @Test
    void refusesCodesLongerThan63Characters() {
        assertThat(Agency.register("a".repeat(63), "Name", NOW).code()).hasSize(63);
        assertThatThrownBy(() -> Agency.register("a".repeat(64), "Name", NOW))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void refusesBlankOrOverlongDisplayNames() {
        assertThatThrownBy(() -> Agency.register("revenue-service", "   ", NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Agency.register("revenue-service", "x".repeat(201), NOW))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void canBeSuspendedAndReactivated() {
        Agency agency = Agency.register("business-registry", "Business Registry", NOW);

        agency.suspend();
        assertThat(agency.status()).isEqualTo(AgencyStatus.SUSPENDED);

        agency.reactivate();
        assertThat(agency.status()).isEqualTo(AgencyStatus.ACTIVE);
    }

    @Test
    void refusesMeaninglessStatusChanges() {
        Agency agency = Agency.register("business-registry", "Business Registry", NOW);

        assertThatThrownBy(agency::reactivate).isInstanceOf(IllegalStateException.class);
        agency.suspend();
        assertThatThrownBy(agency::suspend).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void renameKeepsTheRules() {
        Agency agency = Agency.register("civil-registry", "Civil Registry", NOW);

        agency.rename("Civil Registry Office");
        assertThat(agency.displayName()).isEqualTo("Civil Registry Office");
        assertThatThrownBy(() -> agency.rename("")).isInstanceOf(IllegalArgumentException.class);
    }
}
