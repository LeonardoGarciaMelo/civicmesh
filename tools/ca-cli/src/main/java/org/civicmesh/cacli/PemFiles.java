package org.civicmesh.cacli;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.InvalidCertificateRequestException;

/** Reads PEM files given on the command line, turning every failure into a readable {@link CliException}. */
final class PemFiles {

    private PemFiles() {}

    static X509Certificate readCertificate(Path file) {
        try {
            return CertificateEncoding.fromPem(read(file));
        } catch (IllegalArgumentException e) {
            throw new CliException(file + " is not a PEM certificate: " + e.getMessage());
        }
    }

    static PKCS10CertificationRequest readCertificateRequest(Path file) {
        try {
            return CertificateRequests.fromPem(read(file));
        } catch (InvalidCertificateRequestException e) {
            throw new CliException(file + ": " + e.getMessage());
        }
    }

    private static String read(Path file) {
        try {
            return Files.readString(file, StandardCharsets.US_ASCII);
        } catch (IOException e) {
            throw new CliException("Could not read " + file + ".");
        }
    }
}
