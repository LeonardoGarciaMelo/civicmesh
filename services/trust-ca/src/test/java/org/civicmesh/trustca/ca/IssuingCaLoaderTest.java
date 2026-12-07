package org.civicmesh.trustca.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.KeyPairs;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IssuingCaLoaderTest {

    private static final Instant CREATED = Instant.parse("2026-12-06T09:00:00Z");
    private static final Instant NOW = CREATED.plus(Duration.ofDays(10));
    private static final char[] PASSPHRASE = TestPki.PASSPHRASE.toCharArray();

    private static TestPki pki;

    @TempDir
    Path dir;

    @BeforeAll
    static void createPki() {
        pki = TestPki.createdAt(CREATED);
    }

    @Test
    void loadsAValidKeystore() {
        IssuingCa issuingCa = IssuingCaLoader.load(pki.writeValidKeystore(dir), PASSPHRASE, NOW);

        assertThat(issuingCa.certificate()).isEqualTo(pki.issuing);
        assertThat(issuingCa.rootCertificate()).isEqualTo(pki.root);
        assertThat(issuingCa.privateKey()).isEqualTo(pki.issuingKeys.getPrivate());
        assertThat(issuingCa.chain()).containsExactly(pki.issuing, pki.root);
    }

    @Test
    void toStringShowsPublicFactsOnly() {
        IssuingCa issuingCa = IssuingCaLoader.load(pki.writeValidKeystore(dir), PASSPHRASE, NOW);

        assertThat(issuingCa.toString())
                .contains("CN=Test Issuing CA")
                .doesNotContain(pki.issuingKeys.getPrivate().toString());
    }

    @Test
    void refusesAMissingFile() {
        assertThatThrownBy(() -> IssuingCaLoader.load(dir.resolve("absent.p12"), PASSPHRASE, NOW))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("does not exist");
    }

    @Test
    void refusesAWrongPassphraseWithoutRevealingIt() {
        Path keystore = pki.writeValidKeystore(dir);
        String wrong = "a wrong passphrase, also long";

        assertThatThrownBy(() -> IssuingCaLoader.load(keystore, wrong.toCharArray(), NOW))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("wrong passphrase or damaged file")
                .message()
                .doesNotContain(wrong)
                .doesNotContain(TestPki.PASSPHRASE);
    }

    @Test
    void refusesADamagedFile() throws Exception {
        Path keystore = Files.write(dir.resolve("damaged.p12"), new byte[] {0x30, 0x03, 0x02, 0x01});

        assertThatThrownBy(() -> IssuingCaLoader.load(keystore, PASSPHRASE, NOW))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("cannot be opened");
    }

    @Test
    void refusesAKeystoreStillHoldingThePlaceholderFromIssuingRequest() {
        // Only one certificate: 'issuing-install' was never run.
        Path keystore = TestPki.writeKeystore(dir.resolve("pending.p12"), pki.issuingKeys.getPrivate(), pki.issuing);

        assertThatThrownBy(() -> IssuingCaLoader.load(keystore, PASSPHRASE, NOW))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("issuing-install");
    }

    @Test
    void refusesTheRootKeystoreAndSaysTheRootMustStayOffline() {
        // A dangerous operator mistake: pointing the online service at root-ca.p12 (key + [root]).
        Path keystore = TestPki.writeKeystore(dir.resolve("root-ca.p12"), pki.rootKeys.getPrivate(), pki.root);

        assertThatThrownBy(() -> IssuingCaLoader.load(keystore, PASSPHRASE, NOW))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("ROOT CA key")
                .hasMessageContaining("must stay offline");
    }

    @Test
    void refusesACertificateSignedByTheRootThatIsNotAnIssuingCa() {
        KeyPair keys = KeyPairs.generate(EcCurve.P384, new SecureRandom());
        Path keystore = TestPki.writeKeystore(
                dir.resolve("end-entity.p12"), keys.getPrivate(), pki.endEntitySignedByRoot(keys), pki.root);

        assertThatThrownBy(() -> IssuingCaLoader.load(keystore, PASSPHRASE, NOW))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("not an issuing CA");
    }

    @Test
    void refusesAChainWhoseRootDidNotSignTheIssuingCa() {
        // When the file is reopened, the JDK rebuilds the chain from who signed whom and drops the unrelated root,
        // so the keystore is refused for holding an incomplete chain.
        TestPki other = TestPki.createdAt(CREATED);
        Path keystore =
                TestPki.writeKeystore(dir.resolve("mixed.p12"), pki.issuingKeys.getPrivate(), pki.issuing, other.root);

        assertThatThrownBy(() -> IssuingCaLoader.load(keystore, PASSPHRASE, NOW))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("must hold the chain [issuing CA, root CA]");
    }

    @Test
    void refusesAPrivateKeyThatDoesNotMatchTheCertificate() {
        KeyPair stranger = KeyPairs.generate(EcCurve.P384, new SecureRandom());
        Path keystore =
                TestPki.writeKeystore(dir.resolve("mismatch.p12"), stranger.getPrivate(), pki.issuing, pki.root);

        assertThatThrownBy(() -> IssuingCaLoader.load(keystore, PASSPHRASE, NOW))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("does not match");
    }

    @Test
    void refusesAnExpiredIssuingCa() {
        Path keystore = pki.writeValidKeystore(dir);
        Instant afterExpiry = pki.issuing.getNotAfter().toInstant().plusSeconds(1);

        assertThatThrownBy(() -> IssuingCaLoader.load(keystore, PASSPHRASE, afterExpiry))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("does not validate");
    }

    @Test
    void refusesAnExpiredRoot() {
        Path keystore = pki.writeValidKeystore(dir);
        Instant afterRootExpiry = pki.root.getNotAfter().toInstant().plusSeconds(1);

        assertThatThrownBy(() -> IssuingCaLoader.load(keystore, PASSPHRASE, afterRootExpiry))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining("root CA certificate is not valid");
    }

    @Test
    void propertiesNeverPrintThePassphrase() {
        var properties = new IssuingCaProperties(dir.resolve("issuing-ca.p12"), "super secret passphrase");

        assertThat(properties.toString()).doesNotContain("super secret").contains("***");
    }
}
