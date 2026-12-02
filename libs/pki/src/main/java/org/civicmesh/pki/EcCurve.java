package org.civicmesh.pki;

import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.util.Arrays;

/**
 * The elliptic curves allowed by the CivicMesh certificate profile (ADR-0007).
 *
 * <p>Each curve is paired with the signature algorithm used when a key on that curve <em>signs</em> something:
 * the hash strength matches the curve strength (NIST SP 800-57).
 */
public enum EcCurve {
    /** NIST P-256 (secp256r1), ~128-bit security. End-entity keys: agencies, operators. */
    P256("secp256r1", "SHA256withECDSA"),
    /** NIST P-384 (secp384r1), ~192-bit security. CA keys: root and issuing CA. */
    P384("secp384r1", "SHA384withECDSA");

    private final String standardName;
    private final String signatureAlgorithm;
    private final ECParameterSpec parameters;

    EcCurve(String standardName, String signatureAlgorithm) {
        this.standardName = standardName;
        this.signatureAlgorithm = signatureAlgorithm;
        this.parameters = parametersOf(standardName);
    }

    /** Name understood by the JDK's {@code KeyPairGenerator} (e.g. {@code secp384r1}). */
    public String standardName() {
        return standardName;
    }

    /** JCA name of the signature algorithm a key on this curve signs with. */
    public String signatureAlgorithm() {
        return signatureAlgorithm;
    }

    /**
     * Identifies the curve of a public key.
     *
     * <p>Compares the full curve parameters, not just the key size: other 256-bit curves (e.g. brainpoolP256r1)
     * exist and are not allowed.
     *
     * @throws IllegalArgumentException if the key is not EC or its curve is not allowed
     */
    public static EcCurve of(PublicKey key) {
        if (!(key instanceof ECPublicKey ecKey)) {
            throw new IllegalArgumentException("Expected an EC public key, got " + key.getAlgorithm());
        }
        ECParameterSpec actual = ecKey.getParams();
        return Arrays.stream(values())
                .filter(curve -> sameCurve(curve.parameters, actual))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("EC curve not allowed by the CivicMesh profile"));
    }

    private static boolean sameCurve(ECParameterSpec expected, ECParameterSpec actual) {
        return expected.getCurve().equals(actual.getCurve())
                && expected.getGenerator().equals(actual.getGenerator())
                && expected.getOrder().equals(actual.getOrder())
                && expected.getCofactor() == actual.getCofactor();
    }

    private static ECParameterSpec parametersOf(String standardName) {
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec(standardName));
            return parameters.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new PkiException("The JDK does not support curve " + standardName, e);
        }
    }
}
