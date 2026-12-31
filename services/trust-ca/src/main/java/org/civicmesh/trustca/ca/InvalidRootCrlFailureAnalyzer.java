package org.civicmesh.trustca.ca;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/** As {@link InvalidIssuingCaFailureAnalyzer}, for the root CRL. */
class InvalidRootCrlFailureAnalyzer extends AbstractFailureAnalyzer<InvalidRootCrlException> {

    static final String ACTION = """
            Check TRUST_CA_ROOT_CRL in your environment (see .env.example). The file is created by 'ca-cli root-crl' at a \
            key ceremony (tools/ca-cli/README.md). If the issuing CA was revoked, create and certify a new one.""";

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, InvalidRootCrlException cause) {
        return new FailureAnalysis(cause.getMessage(), ACTION, cause);
    }
}
