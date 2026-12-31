package org.civicmesh.securityserver.identity;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Turns an {@link InvalidIdentityException} at startup into Spring Boot's "APPLICATION FAILED TO START" report, with the
 * problem and what to do about it, instead of a long stack trace.
 *
 * <p>Registered in {@code META-INF/spring.factories}.
 */
class InvalidIdentityFailureAnalyzer extends AbstractFailureAnalyzer<InvalidIdentityException> {

    static final String ACTION = """
            To enroll, SECURITY_SERVER_AGENCY and SECURITY_SERVER_ENROLLMENT_TOKEN must be set. A trust-ca operator creates \
            the token; it works once, within 4 hours. Later starts only need the identity file.
            These settings are environment variables: they only exist in the terminal where they were set.
            The steps are in services/security-server/README.md.""";

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, InvalidIdentityException cause) {
        return new FailureAnalysis(cause.getMessage(), ACTION, cause);
    }
}
