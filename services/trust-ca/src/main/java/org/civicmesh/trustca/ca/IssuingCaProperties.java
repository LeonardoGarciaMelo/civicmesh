package org.civicmesh.trustca.ca;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.nio.file.Path;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Where the issuing CA keystore is and how to open it (ADR-0007, "Key storage").
 *
 * <p>Both values come from the environment ({@code TRUST_CA_ISSUING_KEYSTORE}, {@code TRUST_CA_ISSUING_PASSPHRASE}),
 * never from a file in the repository (rule 6). The keystore itself is produced by the issuing CA key ceremony
 * (ADR-0009).
 *
 * @param keystore path to {@code issuing-ca.p12}, outside the repository
 * @param passphrase the keystore passphrase
 */
@Validated
@ConfigurationProperties("civicmesh.trust-ca.issuing-ca")
public record IssuingCaProperties(
        @NotNull Path keystore, @NotBlank String passphrase) {

    /** Records print every field by default; a passphrase must never end up in a log or an error message. */
    @Override
    public String toString() {
        return "IssuingCaProperties[keystore=" + keystore + ", passphrase=***]";
    }
}
