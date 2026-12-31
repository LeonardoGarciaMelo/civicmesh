package org.civicmesh.securityserver.identity;

import java.nio.file.Path;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.StringUtils;

/**
 * @param file where this agency's private key and certificate are kept; created at the first enrollment
 * @param rootCertificate the CivicMesh root CA certificate
 * @param trustCaUrl where to enroll and renew
 * @param agency the code this agency is registered under; only needed to enroll
 * @param enrollmentToken the one-time token from an operator; only needed to enroll
 */
@ConfigurationProperties("civicmesh.security-server.identity")
record IdentityProperties(
        String file, String rootCertificate, String trustCaUrl, String agency, String enrollmentToken) {

    /** @throws InvalidIdentityException if it was not configured */
    Path identityFile() {
        return required(file, "SECURITY_SERVER_IDENTITY_FILE");
    }

    /** @throws InvalidIdentityException if it was not configured */
    Path rootCertificateFile() {
        return required(rootCertificate, "SECURITY_SERVER_ROOT_CERTIFICATE");
    }

    private static Path required(String path, String variable) {
        if (!StringUtils.hasText(path)) {
            throw new InvalidIdentityException(variable + " is not set.");
        }
        return Path.of(path);
    }

    boolean canEnroll() {
        return StringUtils.hasText(agency) && StringUtils.hasText(enrollmentToken);
    }

    @Override
    public String toString() {
        return "IdentityProperties[file=" + file + ", trustCaUrl=" + trustCaUrl + ", agency=" + agency
                + ", enrollmentToken=***]";
    }
}
