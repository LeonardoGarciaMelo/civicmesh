package org.civicmesh.trustca.ca;

import java.math.BigInteger;
import java.net.URI;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.civicmesh.pki.CaKeyAliases;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.IssuingCaCertificates;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.Pkcs11Token;
import org.civicmesh.pki.RootCaCertificates;
import org.civicmesh.pki.SerialNumbers;
import org.civicmesh.pki.SoftHsm;

/**
 * A complete test PKI — root and issuing CA — generated at runtime. Rule 6 forbids key material in the repository,
 * tests included.
 */
public final class TestPki {

    private static final URI ROOT_CRL = URI.create("http://pki.civicmesh.test/crl/root-ca.crl");
    private static final SecureRandom RANDOM = new SecureRandom();

    public final KeyPair rootKeys;
    public final X509Certificate root;
    public final KeyPair issuingKeys;
    public final X509Certificate issuing;

    private final Instant createdAt;

    private TestPki(Instant createdAt) {
        this.createdAt = createdAt;
        rootKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
        root = RootCaCertificates.selfSign(rootKeys, "Test Root CA", createdAt, RANDOM);
        issuingKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
        issuing = signIssuingCa(issuingKeys.getPublic());
    }

    public static TestPki createdAt(Instant instant) {
        return new TestPki(instant);
    }

    /**
     * A certificate genuinely signed by the root, but for an end entity (not a CA) — the profile code in libs/pki cannot
     * produce this, so it is built directly with BouncyCastle.
     */
    public X509Certificate endEntitySignedByRoot(KeyPair subjectKeys) {
        return endEntitySignedByRoot(
                subjectKeys, SerialNumbers.random(RANDOM), root.getNotBefore().toInstant());
    }

    /** As above, with a chosen serial number and start of validity (valid for one day). */
    public X509Certificate endEntitySignedByRoot(KeyPair subjectKeys, BigInteger serial, Instant notBefore) {
        try {
            var builder = new JcaX509v3CertificateBuilder(
                            root,
                            serial,
                            Date.from(notBefore),
                            Date.from(notBefore.plus(Duration.ofDays(1))),
                            new X500Principal("CN=Not An Issuing CA"),
                            subjectKeys.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                    .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature))
                    .addExtension(
                            Extension.authorityKeyIdentifier,
                            false,
                            new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(root));
            var signer = new JcaContentSignerBuilder("SHA384withECDSA").build(rootKeys.getPrivate());
            return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * What the key ceremony produces: a token whose issuing CA key was generated inside it, with the chain
     * [issuing, root]. Returns the slot; the PIN is {@link SoftHsm#PIN}.
     */
    public long createIssuingCaToken() {
        long slot = SoftHsm.newToken();
        Pkcs11Token token = Pkcs11Token.open(SoftHsm.LIBRARY, slot, SoftHsm.PIN.toCharArray());
        KeyPair keys = token.generateKeyPair(EcCurve.P384);
        token.store(CaKeyAliases.ISSUING_CA, keys.getPrivate(), List.of(signIssuingCa(keys.getPublic()), root));
        return slot;
    }

    private X509Certificate signIssuingCa(PublicKey key) {
        return IssuingCaCertificates.sign(
                root, rootKeys.getPrivate(), key, "Test Issuing CA", ROOT_CRL, createdAt, RANDOM);
    }
}
