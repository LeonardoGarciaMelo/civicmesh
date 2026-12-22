package org.civicmesh.pki;

/**
 * The names CA keys have inside their tokens. A contract between {@code ca-cli}, which creates the keys, and trust-ca,
 * which uses the issuing one.
 */
public final class CaKeyAliases {

    public static final String ROOT_CA = "root-ca";
    public static final String ISSUING_CA = "issuing-ca";

    private CaKeyAliases() {}
}
