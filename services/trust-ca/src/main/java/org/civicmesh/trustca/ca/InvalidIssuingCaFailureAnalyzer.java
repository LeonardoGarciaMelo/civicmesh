package org.civicmesh.trustca.ca;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Turns an {@link InvalidIssuingCaException} at startup into Spring Boot's "APPLICATION FAILED TO START" report, with
 * the problem and what to do about it, instead of a long stack trace.
 *
 * <p>Registered in {@code META-INF/spring.factories}.
 */
class InvalidIssuingCaFailureAnalyzer extends AbstractFailureAnalyzer<InvalidIssuingCaException> {

    static final String ACTION = """
            Check TRUST_CA_HSM_SLOT, TRUST_CA_HSM_PIN and, for SoftHSM2, SOFTHSM2_CONF in your environment (see .env.example).
            If the issuing CA does not exist yet, or has expired, run the issuing CA key ceremony described in \
            tools/ca-cli/README.md (issuing-request, issuing-sign, issuing-install).""";

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, InvalidIssuingCaException cause) {
        return new FailureAnalysis(cause.getMessage(), ACTION, cause);
    }
}
