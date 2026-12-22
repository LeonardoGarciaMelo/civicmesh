package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** CA keys in real SoftHSM2 tokens, through the JDK's SunPKCS11 provider (ADR-0013). */
class Pkcs11TokenIT {

    private static final Instant NOW = Instant.parse("2026-12-20T10:00:00Z");
    private static final SecureRandom RANDOM = new SecureRandom();

    @Test
    void aKeyGeneratedInTheTokenCannotBeExported() {
        Pkcs11Token token = Pkcs11Token.open(SoftHsm.LIBRARY, SoftHsm.newToken(), SoftHsm.PIN.toCharArray());

        KeyPair keys = token.generateKeyPair(EcCurve.P384);

        assertThat(keys.getPrivate().getEncoded())
                .as("the token refuses to reveal the key")
                .isNull();
        assertThat(keys.getPrivate().getFormat()).isNull();
        assertThat(EcCurve.of(keys.getPublic()))
                .as("the public half is readable")
                .isEqualTo(EcCurve.P384);
    }

    @Test
    void theCertificateProfilesSignInsideTheTokenUnchanged() throws Exception {
        // The offline root and the online issuing CA, each in its own token — as two separate HSMs would be.
        Pkcs11Token rootToken = Pkcs11Token.open(SoftHsm.LIBRARY, SoftHsm.newToken(), SoftHsm.PIN.toCharArray());
        Pkcs11Token issuingToken = Pkcs11Token.open(SoftHsm.LIBRARY, SoftHsm.newToken(), SoftHsm.PIN.toCharArray());
        KeyPair rootKeys = rootToken.generateKeyPair(EcCurve.P384);
        KeyPair issuingKeys = issuingToken.generateKeyPair(EcCurve.P384);

        X509Certificate root = RootCaCertificates.selfSign(rootKeys, "HSM Root CA", NOW, RANDOM);
        X509Certificate issuing = IssuingCaCertificates.sign(
                root,
                rootKeys.getPrivate(),
                issuingKeys.getPublic(),
                "HSM Issuing CA",
                URI.create("http://pki.civicmesh.test/crl/root-ca.crl"),
                NOW,
                RANDOM);

        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(issuing));
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false);
        parameters.setDate(Date.from(NOW));
        CertPathValidator.getInstance("PKIX").validate(path, parameters);
    }

    @Test
    void aStoredKeyAndChainSurviveReopeningTheToken() throws Exception {
        long slot = SoftHsm.newToken();
        Pkcs11Token token = Pkcs11Token.open(SoftHsm.LIBRARY, slot, SoftHsm.PIN.toCharArray());
        KeyPair keys = token.generateKeyPair(EcCurve.P384);
        X509Certificate certificate = RootCaCertificates.selfSign(keys, "Stored CA", NOW, RANDOM);
        token.store("root-ca", keys.getPrivate(), List.of(certificate));

        Pkcs11Token reopened = Pkcs11Token.open(SoftHsm.LIBRARY, slot, SoftHsm.PIN.toCharArray());
        KeyStore.PrivateKeyEntry entry = reopened.find("root-ca").orElseThrow();

        assertThat(reopened.aliases()).containsExactly("root-ca");
        assertThat(entry.getCertificate()).isEqualTo(certificate);
        assertThat(entry.getPrivateKey().getEncoded())
                .as("still not extractable")
                .isNull();
        Signature signer = Signature.getInstance("SHA384withECDSA");
        signer.initSign(entry.getPrivateKey());
        signer.update(new byte[] {1, 2, 3});
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance("SHA384withECDSA");
        verifier.initVerify(certificate.getPublicKey());
        verifier.update(new byte[] {1, 2, 3});
        assertThat(verifier.verify(signature)).isTrue();
    }

    @Test
    void replacingTheCertificateChainKeepsThePrivateKey() throws Exception {
        // issuing-install does this. If the token entry were deleted and rewritten, the CA key would be lost forever.
        long slot = SoftHsm.newToken();
        Pkcs11Token token = Pkcs11Token.open(SoftHsm.LIBRARY, slot, SoftHsm.PIN.toCharArray());
        KeyPair keys = token.generateKeyPair(EcCurve.P384);
        token.store("ca", keys.getPrivate(), List.of(RootCaCertificates.selfSign(keys, "Placeholder", NOW, RANDOM)));
        X509Certificate replacement = RootCaCertificates.selfSign(keys, "Final", NOW, RANDOM);

        token.store("ca", token.find("ca").orElseThrow().getPrivateKey(), List.of(replacement));

        KeyStore.PrivateKeyEntry entry = Pkcs11Token.open(SoftHsm.LIBRARY, slot, SoftHsm.PIN.toCharArray())
                .find("ca")
                .orElseThrow();
        assertThat(entry.getCertificate()).isEqualTo(replacement);
        // selfSign verifies its own signature, so this fails unless the key still works.
        RootCaCertificates.selfSign(
                new KeyPair(keys.getPublic(), entry.getPrivateKey()), "Signed after replacement", NOW, RANDOM);
    }

    @Test
    void anUnknownAliasIsAbsent() {
        Pkcs11Token token = Pkcs11Token.open(SoftHsm.LIBRARY, SoftHsm.newToken(), SoftHsm.PIN.toCharArray());

        assertThat(token.find("nothing-here")).isEmpty();
        assertThat(token.aliases()).isEmpty();
    }

    @Test
    void aWrongPinIsRefusedEvenAfterAnEarlierSuccessfulLogin() {
        // PKCS #11 login is per application: without the logout in open(), this second open would silently succeed.
        long slot = SoftHsm.newToken();
        Pkcs11Token.open(SoftHsm.LIBRARY, slot, SoftHsm.PIN.toCharArray());

        assertThatThrownBy(() -> Pkcs11Token.open(SoftHsm.LIBRARY, slot, "not-the-pin".toCharArray()))
                .isInstanceOf(TokenException.class)
                .hasMessage("Wrong PIN for token slot " + slot + ".");
    }

    @Test
    void anUnknownSlotIsReported() {
        SoftHsm.newToken(); // make sure SoftHSM2 is configured
        long unknown = 424_242L;

        assertThatThrownBy(() -> Pkcs11Token.open(SoftHsm.LIBRARY, unknown, SoftHsm.PIN.toCharArray()))
                .isInstanceOf(TokenException.class)
                .hasMessageContaining("424242");
    }

    @Test
    void aMissingLibraryIsReported() {
        assertThatThrownBy(() -> Pkcs11Token.open(Path.of("/nonexistent/libpkcs11.so"), 1, new char[] {'x'}))
                .isInstanceOf(TokenException.class)
                .hasMessageContaining("library not found");
    }
}
