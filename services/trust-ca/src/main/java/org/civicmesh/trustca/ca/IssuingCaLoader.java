package org.civicmesh.trustca.ca;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.IssuingCaCertificates;

/**
 * Opens the issuing CA keystore and checks everything a CA needs before it may sign anything.
 *
 * <p>Fail fast: a CA that starts with a broken key or chain would only fail later, when an agency tries to enroll — or,
 * worse, would issue certificates nobody can validate. Each check below names what is wrong and never the passphrase.
 */
public final class IssuingCaLoader {

    private static final byte[] PROBE = "civicmesh issuing CA self-test".getBytes(StandardCharsets.US_ASCII);

    private IssuingCaLoader() {}

    /**
     * @param keystore the PKCS #12 file installed by {@code ca-cli issuing-install}
     * @param now the instant at which the chain must be valid
     * @throws InvalidIssuingCaException if any check fails
     */
    public static IssuingCa load(Path keystore, char[] passphrase, Instant now) {
        KeyStore.PrivateKeyEntry entry = openSingleKey(keystore, passphrase);

        Certificate[] chain = entry.getCertificateChain();
        if (chain.length == 1 && isRootCa((X509Certificate) chain[0])) {
            // The most dangerous mistake: pointing the online service at the offline root.
            throw invalid(
                    keystore,
                    "holds a ROOT CA key. The root key must stay offline; point the service at the issuing CA"
                            + " keystore (issuing-ca.p12).");
        }
        if (chain.length != 2) {
            // Note: when reopening a PKCS #12 file the JDK rebuilds the chain from who signed whom, so a root that did
            // not sign the issuing CA is dropped and also ends up here.
            throw invalid(
                    keystore,
                    "must hold the chain [issuing CA, root CA], but holds " + chain.length
                            + " certificate(s). Was 'ca-cli issuing-install' run with the right root?");
        }
        X509Certificate issuing = (X509Certificate) chain[0];
        X509Certificate root = (X509Certificate) chain[1];

        requireRoot(keystore, root, now);
        requireIssuingCa(keystore, issuing);
        requireValidChain(keystore, issuing, root, now);
        requireMatchingKey(keystore, entry.getPrivateKey(), issuing);

        return new IssuingCa(entry.getPrivateKey(), issuing, root);
    }

    private static boolean isRootCa(X509Certificate certificate) {
        return certificate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal())
                && certificate.getBasicConstraints() >= 1;
    }

    private static KeyStore.PrivateKeyEntry openSingleKey(Path keystore, char[] passphrase) {
        if (!Files.isRegularFile(keystore)) {
            throw invalid(keystore, "does not exist or is not a file.");
        }
        KeyStore keyStore;
        try (InputStream in = Files.newInputStream(keystore)) {
            keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(in, passphrase);
        } catch (IOException | GeneralSecurityException e) {
            throw invalid(keystore, "cannot be opened: wrong passphrase or damaged file.");
        }
        try {
            List<String> aliases = Collections.list(keyStore.aliases());
            if (aliases.size() != 1 || !keyStore.isKeyEntry(aliases.getFirst())) {
                throw invalid(keystore, "must hold exactly one private key.");
            }
            return (KeyStore.PrivateKeyEntry)
                    keyStore.getEntry(aliases.getFirst(), new KeyStore.PasswordProtection(passphrase));
        } catch (GeneralSecurityException e) {
            throw invalid(keystore, "holds a private key that cannot be read with this passphrase.");
        }
    }

    /**
     * The anchor must be a valid, self-signed CA. PKIX validation does not check the anchor's own dates, so they are
     * checked here.
     */
    private static void requireRoot(Path keystore, X509Certificate root, Instant now) {
        try {
            if (!isRootCa(root)) {
                throw invalid(keystore, "second certificate is not a root CA (self-signed, able to issue CAs).");
            }
            root.verify(root.getPublicKey());
            root.checkValidity(Date.from(now));
        } catch (CertificateExpiredException | CertificateNotYetValidException e) {
            throw invalid(
                    keystore,
                    "root CA certificate is not valid at " + now + " (valid until "
                            + root.getNotAfter().toInstant() + ").");
        } catch (GeneralSecurityException e) {
            throw invalid(keystore, "root CA certificate has an invalid self-signature.");
        }
    }

    private static void requireIssuingCa(Path keystore, X509Certificate issuing) {
        boolean[] keyUsage = issuing.getKeyUsage();
        boolean canSignCertificates = keyUsage != null && keyUsage[5];
        if (issuing.getBasicConstraints() != IssuingCaCertificates.PATH_LENGTH || !canSignCertificates) {
            throw invalid(keystore, "first certificate is not an issuing CA (CA with pathLen 0 and keyCertSign).");
        }
        try {
            if (EcCurve.of(issuing.getPublicKey()) != IssuingCaCertificates.KEY_CURVE) {
                throw invalid(
                        keystore, "issuing CA key must be on " + IssuingCaCertificates.KEY_CURVE.standardName() + ".");
            }
        } catch (IllegalArgumentException e) {
            throw invalid(keystore, "issuing CA key is not allowed: " + e.getMessage());
        }
    }

    /** The same validation relying parties will perform (RFC 5280 §6): signature, names, dates, constraints. */
    private static void requireValidChain(Path keystore, X509Certificate issuing, X509Certificate root, Instant now) {
        try {
            var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(issuing));
            var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
            parameters.setRevocationEnabled(false); // the root CRL is published from step 1.7 on
            parameters.setDate(Date.from(now));
            CertPathValidator.getInstance("PKIX").validate(path, parameters);
        } catch (CertPathValidatorException e) {
            throw invalid(
                    keystore,
                    "issuing CA certificate does not validate against its root at " + now + ": " + e.getMessage());
        } catch (GeneralSecurityException e) {
            throw invalid(keystore, "issuing CA chain cannot be validated: " + e.getMessage());
        }
    }

    /**
     * Signs a probe with the private key and verifies it with the certificate's public key: proves the key is the one
     * the certificate vouches for. The bare public key is used because the certificate's Key Usage (keyCertSign,
     * cRLSign) rightly forbids general-purpose signatures.
     */
    private static void requireMatchingKey(Path keystore, PrivateKey privateKey, X509Certificate issuing) {
        try {
            String algorithm = IssuingCaCertificates.KEY_CURVE.signatureAlgorithm();
            Signature signer = Signature.getInstance(algorithm);
            signer.initSign(privateKey);
            signer.update(PROBE);
            byte[] signature = signer.sign();

            Signature verifier = Signature.getInstance(algorithm);
            verifier.initVerify(issuing.getPublicKey());
            verifier.update(PROBE);
            if (!verifier.verify(signature)) {
                throw invalid(keystore, "private key does not match the issuing CA certificate.");
            }
        } catch (GeneralSecurityException e) {
            throw invalid(keystore, "private key does not match the issuing CA certificate.");
        }
    }

    private static InvalidIssuingCaException invalid(Path keystore, String problem) {
        return new InvalidIssuingCaException("Issuing CA keystore " + keystore + ": " + problem);
    }
}
