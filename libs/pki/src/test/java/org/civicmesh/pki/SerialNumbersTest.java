package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Random;
import java.util.Set;
import org.bouncycastle.asn1.ASN1Integer;
import org.junit.jupiter.api.Test;

class SerialNumbersTest {

    private final SecureRandom random = new SecureRandom();

    @Test
    void serialsArePositiveAndFitTheRfc5280Limit() throws Exception {
        for (int i = 0; i < 1_000; i++) {
            BigInteger serial = SerialNumbers.random(random);

            assertThat(serial.signum()).isPositive();
            assertThat(serial.bitLength()).isLessThanOrEqualTo(SerialNumbers.BITS);
            // DER INTEGER content: at most 20 octets (RFC 5280 §4.1.2.2). The extra octet is the sign byte.
            byte[] der = new ASN1Integer(serial).getEncoded();
            int contentOctets = der.length - 2; // minus tag and length
            assertThat(contentOctets).isLessThanOrEqualTo(20);
        }
    }

    @Test
    void serialsDoNotRepeat() {
        Set<BigInteger> seen = new HashSet<>();
        for (int i = 0; i < 10_000; i++) {
            assertThat(seen.add(SerialNumbers.random(random))).isTrue();
        }
    }

    @Test
    void zeroIsNeverReturnedEvenIfTheRandomSourceProducesIt() {
        // A random source whose first 128-bit draw is all zeros, then normal values.
        SecureRandom zeroFirst = new SecureRandom() {
            private boolean first = true;
            private final Random delegate = new Random(42);

            @Override
            public void nextBytes(byte[] bytes) {
                if (first) {
                    first = false;
                    java.util.Arrays.fill(bytes, (byte) 0);
                } else {
                    delegate.nextBytes(bytes);
                }
            }
        };

        assertThat(SerialNumbers.random(zeroFirst).signum()).isPositive();
    }
}
