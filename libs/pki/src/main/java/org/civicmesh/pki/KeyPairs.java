package org.civicmesh.pki;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;

/** Generates key pairs on the curves of the CivicMesh profile, using the JDK's own provider (SunEC). */
public final class KeyPairs {

    private KeyPairs() {}

    public static KeyPair generate(EcCurve curve, SecureRandom random) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(curve.standardName()), random);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new PkiException("Could not generate an EC key pair on " + curve.standardName(), e);
        }
    }
}
