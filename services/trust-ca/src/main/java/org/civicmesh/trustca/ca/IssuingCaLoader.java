package org.civicmesh.trustca.ca;

import java.nio.charset.StandardCharsets;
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
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.civicmesh.pki.CaKeyAliases;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.IssuingCaCertificates;
import org.civicmesh.pki.Pkcs11Token;
import org.civicmesh.pki.TokenException;

/**
 * Loads the issuing CA from its HSM token and checks everything a CA needs before it may sign anything.
 *
 * <p>Fail fast: a CA that starts with a broken key or chain would only fail later, when an agency tries to enroll — or,
 * worse, would issue certificates nobody can validate. Each check below names what is wrong and never the PIN.
 */
public final class IssuingCaLoader {

    private static final byte[] PROBE = "civicmesh issuing CA self-test".getBytes(StandardCharsets.US_ASCII);

    private IssuingCaLoader() {}

    /**
     * Opens the token prepared by {@code ca-cli issuing-install} and validates the issuing CA in it.
     *
     * @param library the HSM vendor's PKCS #11 library
     * @param now the instant at which the chain must be valid
     * @throws InvalidIssuingCaException if the token cannot be opened or any check fails
     */
    public static IssuingCa load(Path library, long slot, char[] pin, Instant now) {
        try {
            Pkcs11Token token = Pkcs11Token.open(library, slot, pin);
            if (token.find(CaKeyAliases.ROOT_CA).isPresent()) {
                // The most dangerous mistake: pointing the online service at the offline root.
                throw invalid("token slot " + slot + " holds a ROOT CA key. The root token must stay offline; point the"
                        + " service at the issuing CA token.");
            }
            KeyStore.PrivateKeyEntry entry = token.find(CaKeyAliases.ISSUING_CA)
                    .orElseThrow(() -> invalid("token slot " + slot
                            + " holds no issuing CA key. Was 'ca-cli issuing-request' run on this token?"));
            return validate(entry.getPrivateKey(), entry.getCertificateChain(), now);
        } catch (TokenException e) {
            throw new InvalidIssuingCaException("Issuing CA: " + e.getMessage(), e);
        }
    }

    /** Checks a CA key and its chain, wherever they came from. */
    static IssuingCa validate(PrivateKey key, Certificate[] chain, Instant now) {
        if (chain.length != 2) {
            // Note: a Java keystore rebuilds the chain from who issued whom, so an unrelated root ends up here too.
            throw invalid("the key must come with the chain [issuing CA, root CA], but has " + chain.length
                    + " certificate(s). Was 'ca-cli issuing-install' run with the right root?");
        }
        X509Certificate issuing = (X509Certificate) chain[0];
        X509Certificate root = (X509Certificate) chain[1];

        requireRoot(root, now);
        requireIssuingCa(issuing);
        requireValidChain(issuing, root, now);
        requireMatchingKey(key, issuing);

        return new IssuingCa(key, issuing, root);
    }

    private static boolean isRootCa(X509Certificate certificate) {
        return certificate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal())
                && certificate.getBasicConstraints() >= 1;
    }

    /**
     * The anchor must be a valid, self-signed CA. PKIX validation does not check the anchor's own dates, so they are
     * checked here.
     */
    private static void requireRoot(X509Certificate root, Instant now) {
        try {
            if (!isRootCa(root)) {
                throw invalid("second certificate is not a root CA (self-signed, able to issue CAs).");
            }
            root.verify(root.getPublicKey());
            root.checkValidity(Date.from(now));
        } catch (CertificateExpiredException | CertificateNotYetValidException e) {
            throw invalid("root CA certificate is not valid at " + now + " (valid until "
                    + root.getNotAfter().toInstant() + ").");
        } catch (GeneralSecurityException e) {
            throw invalid("root CA certificate has an invalid self-signature.");
        }
    }

    private static void requireIssuingCa(X509Certificate issuing) {
        boolean[] keyUsage = issuing.getKeyUsage();
        boolean canSignCertificates = keyUsage != null && keyUsage[5];
        if (issuing.getBasicConstraints() != IssuingCaCertificates.PATH_LENGTH || !canSignCertificates) {
            throw invalid("first certificate is not an issuing CA (CA with pathLen 0 and keyCertSign).");
        }
        try {
            if (EcCurve.of(issuing.getPublicKey()) != IssuingCaCertificates.KEY_CURVE) {
                throw invalid("issuing CA key must be on " + IssuingCaCertificates.KEY_CURVE.standardName() + ".");
            }
        } catch (IllegalArgumentException e) {
            throw invalid("issuing CA key is not allowed: " + e.getMessage());
        }
    }

    /** The same validation relying parties will perform (RFC 5280 §6): signature, names, dates, constraints. */
    private static void requireValidChain(X509Certificate issuing, X509Certificate root, Instant now) {
        try {
            var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(issuing));
            var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
            parameters.setRevocationEnabled(false); // the root CRL is published from step 1.7 on
            parameters.setDate(Date.from(now));
            CertPathValidator.getInstance("PKIX").validate(path, parameters);
        } catch (CertPathValidatorException e) {
            throw invalid(
                    "issuing CA certificate does not validate against its root at " + now + ": " + e.getMessage());
        } catch (GeneralSecurityException e) {
            throw invalid("issuing CA chain cannot be validated: " + e.getMessage());
        }
    }

    /**
     * Signs a probe with the private key and verifies it with the certificate's public key: proves the key is the one
     * the certificate vouches for. The bare public key is used because the certificate's Key Usage (keyCertSign,
     * cRLSign) rightly forbids general-purpose signatures.
     */
    private static void requireMatchingKey(PrivateKey privateKey, X509Certificate issuing) {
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
                throw invalid("private key does not match the issuing CA certificate.");
            }
        } catch (GeneralSecurityException e) {
            throw invalid("private key does not match the issuing CA certificate.");
        }
    }

    private static InvalidIssuingCaException invalid(String problem) {
        return new InvalidIssuingCaException("Issuing CA: " + problem);
    }
}
