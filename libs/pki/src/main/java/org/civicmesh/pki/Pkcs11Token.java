package org.civicmesh.pki;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AuthProvider;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

/**
 * A PKCS #11 token — an HSM, or SoftHSM2 in development — holding CA keys (ADR-0013).
 *
 * <p>Opening a token registers its JDK {@code SunPKCS11} provider with {@link Security}. Code that signs with one of
 * its keys, such as the certificate profiles of this library, then needs no change: the JDK's provider selection
 * hands a token key to the token's provider, so the signature is computed inside the token. Registering the provider is
 * the standard way to use an HSM from Java; in production it is often done in the JVM's {@code java.security} file.
 *
 * <p>The provider configuration encodes two rules:
 *
 * <ul>
 *   <li>Generated private keys are <b>token objects, sensitive and non-extractable</b>: the token refuses to export
 *       them, so they never exist outside it.
 *   <li>The combined "hash + ECDSA" mechanisms are disabled. SoftHSM2 fails on them when data arrives in several parts;
 *       the JDK then hashes outside and the token signs the hash with plain ECDSA. The private key stays inside — this
 *       is also the usual mode with network HSMs, which avoids sending whole documents to the device.
 * </ul>
 */
public final class Pkcs11Token {

    private final long slot;
    private final Provider provider;
    private final KeyStore keyStore;

    private Pkcs11Token(long slot, Provider provider, KeyStore keyStore) {
        this.slot = slot;
        this.provider = provider;
        this.keyStore = keyStore;
    }

    /**
     * Opens the token in {@code slot} and logs in with {@code pin}.
     *
     * <p>PKCS #11 login is per <em>application</em>, not per Java object: once logged in, a second login would be
     * skipped. This method logs out first, so the PIN is checked by the token every time a token is opened.
     *
     * @param library the vendor's PKCS #11 library (SoftHSM2: {@code /usr/lib/softhsm/libsofthsm2.so})
     * @throws TokenException if the library or slot cannot be used, or the PIN is wrong or locked
     */
    public static Pkcs11Token open(Path library, long slot, char[] pin) {
        if (!Files.isRegularFile(library)) {
            throw new TokenException("PKCS #11 library not found: " + library + ".");
        }
        Provider provider = registeredProvider(library, slot);
        try {
            ((AuthProvider) provider).logout();
            KeyStore keyStore = KeyStore.getInstance("PKCS11", provider);
            keyStore.load(null, pin);
            return new Pkcs11Token(slot, provider, keyStore);
        } catch (IOException | GeneralSecurityException | ProviderException e) {
            throw new TokenException(describe(e, slot), e);
        }
    }

    /** Generates a key pair inside the token. The private key is a non-extractable token object. */
    public KeyPair generateKeyPair(EcCurve curve) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", provider);
            generator.initialize(new ECGenParameterSpec(curve.standardName()));
            return generator.generateKeyPair();
        } catch (GeneralSecurityException | ProviderException e) {
            throw new TokenException("Could not generate a key in token slot " + slot + ": " + e.getMessage(), e);
        }
    }

    /**
     * Stores (or replaces) the certificate chain of a key under {@code alias}. A token, like a keystore, keeps a private
     * key together with its certificate; the key itself is already in the token and is not copied.
     */
    public void store(String alias, PrivateKey key, List<X509Certificate> chain) {
        try {
            keyStore.setKeyEntry(alias, key, null, chain.toArray(Certificate[]::new));
        } catch (GeneralSecurityException | ProviderException e) {
            throw new TokenException(
                    "Could not store '" + alias + "' in token slot " + slot + ": " + e.getMessage(), e);
        }
    }

    /** The private key stored under {@code alias} and its certificate chain, if present. */
    public Optional<KeyStore.PrivateKeyEntry> find(String alias) {
        try {
            if (!keyStore.isKeyEntry(alias)) {
                return Optional.empty();
            }
            return Optional.of((KeyStore.PrivateKeyEntry) keyStore.getEntry(alias, null));
        } catch (GeneralSecurityException | ProviderException e) {
            throw new TokenException(
                    "Could not read '" + alias + "' from token slot " + slot + ": " + e.getMessage(), e);
        }
    }

    public List<String> aliases() {
        try {
            return Collections.list(keyStore.aliases());
        } catch (GeneralSecurityException | ProviderException e) {
            throw new TokenException("Could not list token slot " + slot + ": " + e.getMessage(), e);
        }
    }

    public long slot() {
        return slot;
    }

    /** The token's JDK provider; registered with {@link Security}, so it is rarely needed explicitly. */
    public Provider provider() {
        return provider;
    }

    /** The SunPKCS11 configuration for one slot. Package-private for tests. */
    static String configuration(Path library, long slot) {
        return """
                name = %s
                library = %s
                slot = %d
                disabledMechanisms = {
                  CKM_ECDSA_SHA224
                  CKM_ECDSA_SHA256
                  CKM_ECDSA_SHA384
                  CKM_ECDSA_SHA512
                }
                attributes(generate, CKO_PRIVATE_KEY, *) = {
                  CKA_TOKEN = true
                  CKA_PRIVATE = true
                  CKA_SENSITIVE = true
                  CKA_EXTRACTABLE = false
                }
                attributes(generate, CKO_PUBLIC_KEY, *) = {
                  CKA_TOKEN = true
                }
                """.formatted(providerName(slot), library.toAbsolutePath(), slot);
    }

    /** One provider per slot, shared within the process: a second provider for the same slot would be pointless. */
    private static synchronized Provider registeredProvider(Path library, long slot) {
        Provider existing = Security.getProvider("SunPKCS11-" + providerName(slot));
        if (existing != null) {
            return existing;
        }
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            throw new TokenException("This JDK has no SunPKCS11 provider (module jdk.crypto.cryptoki).");
        }
        try {
            Provider provider = base.configure("--" + configuration(library, slot));
            Security.addProvider(provider);
            return provider;
        } catch (ProviderException | IllegalArgumentException e) {
            throw new TokenException(describe(e, slot), e);
        }
    }

    private static String providerName(long slot) {
        return "CivicMesh-slot-" + slot;
    }

    /** Turns PKCS #11 return codes into messages an operator can act on. */
    private static String describe(Throwable failure, long slot) {
        String codes = String.valueOf(failure);
        for (Throwable cause = failure.getCause(); cause != null; cause = cause.getCause()) {
            codes += " " + cause;
        }
        if (codes.contains("CKR_PIN_INCORRECT")) {
            return "Wrong PIN for token slot " + slot + ".";
        }
        if (codes.contains("CKR_PIN_LOCKED")) {
            return "The PIN of token slot " + slot + " is locked; the security officer must reset it.";
        }
        if (codes.contains("CKR_SLOT_ID_INVALID") || codes.contains("slot") && codes.contains("not")) {
            return "No token in slot " + slot + ". Check the slot number printed when the token was created.";
        }
        return "Could not open token slot " + slot + ": " + failure.getMessage();
    }
}
