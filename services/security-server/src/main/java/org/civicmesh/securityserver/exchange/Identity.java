package org.civicmesh.securityserver.exchange;

/**
 * How a security server introduces itself.
 *
 * @param agency the agency it speaks for
 * @param caller the agency it recognised in the caller's certificate
 */
public record Identity(String agency, String caller) {}
