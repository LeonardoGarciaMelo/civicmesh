package org.civicmesh.securityserver.identity;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.util.io.pem.PemWriter;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.KeyPairs;

/**
 * Keeps the agency's private key and certificate on disk, readable by their owner only (ADR-0017).
 *
 * <p>Both are in one file, replaced in a single step, so that a crash can never leave a key without its certificate. The
 * key of a request still under way is kept in a second file: trust-ca gives the same key the same certificate again, so
 * an answer that got lost can be asked for once more.
 */
final class IdentityFile {

    private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");

    private static final String PRIVATE_KEY = "PRIVATE KEY";
    private static final String PUBLIC_KEY = "PUBLIC KEY";
    private static final String CERTIFICATE = "CERTIFICATE";

    private final Path file;
    private final Path pending;

    IdentityFile(Path file) {
        this.file = file.toAbsolutePath();
        this.pending = this.file.resolveSibling(file.getFileName() + ".pending-key");
    }

    /** @return empty if the agency has not enrolled yet */
    Optional<AgencyCredentials> read() {
        if (!Files.exists(file)) {
            return Optional.empty();
        }
        PrivateKey key = null;
        List<X509Certificate> chain = new ArrayList<>();
        try {
            for (PemObject object : readPem(file)) {
                switch (object.getType()) {
                    case PRIVATE_KEY -> key = privateKey(object);
                    case CERTIFICATE ->
                        chain.add((X509Certificate) CertificateFactory.getInstance("X.509")
                                .generateCertificate(new ByteArrayInputStream(object.getContent())));
                    default ->
                        throw new InvalidIdentityException("Unexpected " + object.getType() + " in " + file + ".");
                }
            }
        } catch (GeneralSecurityException e) {
            throw new InvalidIdentityException(file + " is damaged.", e);
        }
        if (key == null || chain.isEmpty()) {
            throw new InvalidIdentityException(file + " must contain a private key and its certificates.");
        }
        return Optional.of(new AgencyCredentials(key, chain));
    }

    void write(AgencyCredentials credentials) {
        List<PemObject> objects = new ArrayList<>();
        objects.add(new PemObject(PRIVATE_KEY, credentials.privateKey().getEncoded()));
        try {
            for (X509Certificate certificate : credentials.chain()) {
                objects.add(new PemObject(CERTIFICATE, certificate.getEncoded()));
            }
        } catch (CertificateEncodingException e) {
            throw new IllegalStateException(e);
        }
        writePem(file, objects);
        discardPendingKey();
    }

    /** The key to ask the next certificate for: that of an unfinished request if there is one, otherwise a new one. */
    KeyPair pendingKey(SecureRandom random) {
        if (Files.exists(pending)) {
            try {
                PrivateKey privateKey = null;
                PublicKey publicKey = null;
                for (PemObject object : readPem(pending)) {
                    if (object.getType().equals(PRIVATE_KEY)) {
                        privateKey = privateKey(object);
                    } else if (object.getType().equals(PUBLIC_KEY)) {
                        publicKey = KeyFactory.getInstance("EC")
                                .generatePublic(new X509EncodedKeySpec(object.getContent()));
                    }
                }
                if (privateKey != null && publicKey != null) {
                    return new KeyPair(publicKey, privateKey);
                }
            } catch (GeneralSecurityException e) {
                throw new InvalidIdentityException(pending + " is damaged. Delete it to start over with a new key.", e);
            }
        }
        KeyPair keys = KeyPairs.generate(EndEntityCertificates.KEY_CURVE, random);
        writePem(
                pending,
                List.of(
                        new PemObject(PRIVATE_KEY, keys.getPrivate().getEncoded()),
                        new PemObject(PUBLIC_KEY, keys.getPublic().getEncoded())));
        return keys;
    }

    void discardPendingKey() {
        try {
            Files.deleteIfExists(pending);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static PrivateKey privateKey(PemObject object) throws GeneralSecurityException {
        return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(object.getContent()));
    }

    private static List<PemObject> readPem(Path source) {
        try {
            if (!OWNER_ONLY.containsAll(Files.getPosixFilePermissions(source))) {
                // As ssh does: a private key others can read is no longer private.
                throw new InvalidIdentityException(
                        "Other users have access to " + source + ". Run: chmod 600 " + source);
            }
            List<PemObject> objects = new ArrayList<>();
            try (PemReader reader = new PemReader(new StringReader(Files.readString(source)))) {
                for (PemObject next = reader.readPemObject(); next != null; next = reader.readPemObject()) {
                    objects.add(next);
                }
            }
            return objects;
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read " + source, e);
        }
    }

    private static void writePem(Path target, List<PemObject> objects) {
        try {
            StringWriter text = new StringWriter();
            try (PemWriter pem = new PemWriter(text)) {
                for (PemObject object : objects) {
                    pem.writeObject(object);
                }
            }
            Files.createDirectories(target.getParent());
            // Created with these permissions, not restricted afterwards.
            Path complete = Files.createTempFile(
                    target.getParent(), ".identity", null, PosixFilePermissions.asFileAttribute(OWNER_ONLY));
            try {
                Files.writeString(complete, text.toString(), StandardOpenOption.SYNC);
                Files.move(complete, target, StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(complete);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Could not write " + target, e);
        }
    }
}
