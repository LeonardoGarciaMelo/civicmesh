package org.civicmesh.trustca.ca;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.nio.file.Path;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * The HSM token holding the issuing CA key, and how to open it (ADR-0013).
 *
 * <p>The values come from the environment ({@code TRUST_CA_HSM_SLOT}, {@code TRUST_CA_HSM_PIN}, ...), never from a file
 * in the repository (rule 6). The token is prepared by the issuing CA key ceremony (ADR-0009).
 *
 * @param pkcs11Library the HSM vendor's PKCS #11 library
 * @param slot the token's slot
 * @param pin the token's user PIN
 */
@Validated
@ConfigurationProperties("civicmesh.trust-ca.issuing-ca")
public record IssuingCaProperties(
        @NotNull Path pkcs11Library,
        @NotNull Long slot,
        @NotBlank String pin) {

    /** Records print every field by default; a PIN must never end up in a log or an error message. */
    @Override
    public String toString() {
        return "IssuingCaProperties[pkcs11Library=" + pkcs11Library + ", slot=" + slot + ", pin=***]";
    }
}
