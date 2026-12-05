package org.civicmesh.cacli;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.List;
import javax.crypto.spec.PBEParameterSpec;

/** Reads and writes the PKCS #12 keystores that hold CA keys. */
final class Keystores {

    private Keystores() {}

    /**
     * A PKCS #12 keystore holding one private key and its certificate chain (the key's own certificate first).
     *
     * <p>The key is encrypted with AES-256 under a key derived from the passphrase by PBKDF2-HMAC-SHA256 with
     * {@value CaCli#PBKDF2_ITERATIONS} iterations (OWASP's current recommendation), instead of the JDK default of
     * 10,000: every passphrase an attacker tries against a stolen file costs 60 times more. The file-level MAC uses the
     * same count, and the public certificates are stored unencrypted — see {@link CaCli#hardenPkcs12Defaults()}.
     */
    static byte[] write(
            String alias, PrivateKey key, List<? extends Certificate> chain, char[] passphrase, SecureRandom random)
            throws IOException, GeneralSecurityException {
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        var protection = new KeyStore.PasswordProtection(
                passphrase, "PBEWithHmacSHA256AndAES_256", new PBEParameterSpec(salt, CaCli.PBKDF2_ITERATIONS));

        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setEntry(alias, new KeyStore.PrivateKeyEntry(key, chain.toArray(Certificate[]::new)), protection);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        keyStore.store(out, passphrase);
        return out.toByteArray();
    }

    /**
     * Opens a keystore and returns its single private key entry.
     *
     * @throws CliException if the file is missing, the passphrase is wrong, or the file is damaged
     */
    static KeyStore.PrivateKeyEntry readSingleKey(Path file, char[] passphrase) {
        if (!Files.isRegularFile(file)) {
            throw new CliException("Keystore " + file + " does not exist.");
        }
        try (InputStream in = Files.newInputStream(file)) {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(in, passphrase);
            List<String> aliases = Collections.list(keyStore.aliases());
            if (aliases.size() != 1 || !keyStore.isKeyEntry(aliases.getFirst())) {
                throw new CliException("Keystore " + file + " must contain exactly one private key.");
            }
            return (KeyStore.PrivateKeyEntry)
                    keyStore.getEntry(aliases.getFirst(), new KeyStore.PasswordProtection(passphrase));
        } catch (IOException | GeneralSecurityException e) {
            // Deliberately vague: telling "wrong passphrase" apart from "damaged file" is not needed and helps no one.
            throw new CliException("Could not open keystore " + file + ": wrong passphrase or damaged file.");
        }
    }
}
