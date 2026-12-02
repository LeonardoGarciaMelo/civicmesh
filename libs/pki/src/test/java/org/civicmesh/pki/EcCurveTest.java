package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class EcCurveTest {

    private final SecureRandom random = new SecureRandom();

    @ParameterizedTest
    @EnumSource(EcCurve.class)
    void identifiesTheCurveOfAGeneratedKey(EcCurve curve) {
        assertThat(EcCurve.of(KeyPairs.generate(curve, random).getPublic())).isEqualTo(curve);
    }

    @Test
    void rejectsACurveTheJdkSupportsButTheProfileDoesNot() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp521r1"));
        PublicKey p521 = generator.generateKeyPair().getPublic();

        assertThatThrownBy(() -> EcCurve.of(p521))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not allowed");
    }

    @Test
    void comparesTheWholeCurveNotJustTheKeySize() {
        // Same 256-bit field, curve, generator and order as P-256 — only the cofactor differs. A check based on the
        // key size alone would wrongly accept it.
        ECPublicKey p256 = (ECPublicKey) KeyPairs.generate(EcCurve.P256, random).getPublic();
        ECParameterSpec real = p256.getParams();
        ECParameterSpec almostP256 =
                new ECParameterSpec(real.getCurve(), real.getGenerator(), real.getOrder(), real.getCofactor() + 1);
        ECPublicKey forged = new ECPublicKey() {
            @Override
            public ECPoint getW() {
                return p256.getW();
            }

            @Override
            public ECParameterSpec getParams() {
                return almostP256;
            }

            @Override
            public String getAlgorithm() {
                return "EC";
            }

            @Override
            public String getFormat() {
                return p256.getFormat();
            }

            @Override
            public byte[] getEncoded() {
                return p256.getEncoded();
            }
        };

        assertThat(almostP256.getCurve().getField().getFieldSize()).isEqualTo(256);
        assertThatThrownBy(() -> EcCurve.of(forged)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsANonEcKey() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        var key = rsa.generateKeyPair().getPublic();

        assertThatThrownBy(() -> EcCurve.of(key))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("RSA");
    }

    @Test
    void signatureStrengthMatchesTheCurve() {
        assertThat(EcCurve.P256.signatureAlgorithm()).isEqualTo("SHA256withECDSA");
        assertThat(EcCurve.P384.signatureAlgorithm()).isEqualTo("SHA384withECDSA");
    }
}
