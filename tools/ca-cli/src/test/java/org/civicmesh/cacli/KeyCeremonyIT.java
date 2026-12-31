package org.civicmesh.cacli;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.CertificateRequests;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.Pkcs11Token;
import org.civicmesh.pki.RevocationLists;
import org.civicmesh.pki.SoftHsm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The key ceremonies, end to end, through the real command line and real SoftHSM2 tokens:
 * {@code init-root → issuing-request → issuing-sign → issuing-install}. The root and the issuing CA use separate
 * tokens, as they would use separate HSMs.
 */
class KeyCeremonyIT {

    private static final Instant ROOT_CREATED = Instant.parse("2026-12-01T10:00:00Z");
    private static final Instant CEREMONY = Instant.parse("2026-12-05T14:00:00Z");
    private static final Map<String, String> ENVIRONMENT = Map.of("PIN", SoftHsm.PIN);

    @TempDir
    Path dir;

    private final CliRunner cli = new CliRunner();
    private long rootSlot;
    private long issuingSlot;
    private Path rootCertificate;
    private Path request;
    private Path issuingCertificate;

    @BeforeEach
    void createRootAndRequest() {
        rootSlot = SoftHsm.newToken();
        issuingSlot = SoftHsm.newToken();
        rootCertificate = dir.resolve("root-ca.crt");
        request = dir.resolve("issuing-ca.csr");
        issuingCertificate = dir.resolve("issuing-ca.crt");
        succeed(initRoot(rootSlot, rootCertificate));
        succeed(issuingRequest(issuingSlot, request));
    }

    // --- the ceremony that works ---------------------------------------------------------------------------------

    @Test
    void rootCertificateMatchesTheOneInTheToken() throws Exception {
        X509Certificate certificate = read(rootCertificate);

        assertThat(entry(rootSlot, "root-ca").getCertificate()).isEqualTo(certificate);
        assertThat(certificate.getSubjectX500Principal().getName())
                .isEqualTo("CN=CivicMesh Root CA R1,OU=Root CA,O=CivicMesh");
        assertThat(certificate.getNotBefore().toInstant()).isEqualTo(ROOT_CREATED.minus(Duration.ofMinutes(5)));
    }

    @Test
    void initRootPrintsTheFingerprintForTheCeremonyLogButNeverThePin() throws Exception {
        Path certificate = dir.resolve("another-root.crt");

        succeed(initRoot(SoftHsm.newToken(), certificate));

        assertThat(cli.out())
                .contains(CertificateEncoding.sha256Fingerprint(read(certificate)))
                .doesNotContain(SoftHsm.PIN);
    }

    @Test
    void fullCeremonyLeavesAWorkingIssuingCaInItsToken() throws Exception {
        succeed(sign(request));
        succeed(install(rootCertificate));

        KeyStore.PrivateKeyEntry issuing = entry(issuingSlot, "issuing-ca");
        X509Certificate root = read(rootCertificate);
        assertThat(issuing.getCertificateChain()).containsExactly(read(issuingCertificate), root);
        assertValidChain((X509Certificate) issuing.getCertificate(), root);
        assertSigns(issuing.getPrivateKey(), (X509Certificate) issuing.getCertificate());
    }

    @Test
    void privateKeysCannotLeaveTheirTokens() throws Exception {
        succeed(sign(request));
        succeed(install(rootCertificate));

        assertThat(entry(rootSlot, "root-ca").getPrivateKey().getEncoded()).isNull();
        assertThat(entry(issuingSlot, "issuing-ca").getPrivateKey().getEncoded())
                .isNull();
        for (Path file : List.of(rootCertificate, request, issuingCertificate)) {
            assertThat(Files.readString(file)).as(file.toString()).doesNotContain("PRIVATE KEY");
        }
    }

    @Test
    void anOperatorCertificateComesWithTheChainUpToTheRoot() throws Exception {
        SecureRandom random = new SecureRandom();
        var keys = KeyPairs.generate(EcCurve.P256, random);
        Path csr = dir.resolve("alice.csr");
        Files.writeString(
                csr, CertificateRequests.toPem(CertificateRequests.create(keys, new X500Name("CN=x"), random)));
        Path out = dir.resolve("alice.crt");
        String[] arguments = {
            "issue-operator",
            "--slot",
            "" + issuingSlot,
            "--pin-env",
            "PIN",
            "--name",
            "alice",
            "--csr",
            csr.toString(),
            "--out",
            out.toString()
        };

        fail("no installed issuing CA", arguments); // the ceremony is not finished yet
        succeed(sign(request));
        succeed(install(rootCertificate));
        succeed(arguments);

        List<X509Certificate> chain;
        try (var in = Files.newInputStream(out)) {
            chain = CertificateFactory.getInstance("X.509").generateCertificates(in).stream()
                    .map(X509Certificate.class::cast)
                    .toList();
        }
        assertThat(chain).hasSize(2);
        assertThat(chain.get(0).getSubjectX500Principal().getName()).isEqualTo("CN=alice,OU=Operators,O=CivicMesh");
        assertThat(chain.get(0).getPublicKey()).isEqualTo(keys.getPublic());
        chain.get(0).verify(chain.get(1).getPublicKey());
        assertThat(chain.get(1)).isEqualTo(read(issuingCertificate));
    }

    // --- the root's revocation list (ADR-0016) -------------------------------------------------------------------

    @Test
    void theRootListRevokesAnIssuingCaAndRemembersItFromThenOn() throws Exception {
        succeed(sign(request));
        Path first = dir.resolve("root-1.crl");
        Path second = dir.resolve("root-2.crl");
        Path third = dir.resolve("root-3.crl");

        succeed(rootCrl(first, "--first"));
        succeed(rootCrl(
                second,
                "--previous",
                first.toString(),
                "--revoke",
                issuingCertificate.toString(),
                "--reason",
                "CA_COMPROMISE"));
        succeed(rootCrl(third, "--previous", second.toString()));

        assertThat(readCrl(first).isRevoked(read(issuingCertificate))).isFalse();
        assertThat(readCrl(second).isRevoked(read(issuingCertificate))).isTrue();
        assertThat(readCrl(third).isRevoked(read(issuingCertificate))).isTrue();
        assertThat(RevocationLists.number(readCrl(third))).isEqualTo(3);
        assertThat(readCrl(third).getNextUpdate().toInstant()).isEqualTo(CEREMONY.plus(Duration.ofDays(365)));
    }

    @Test
    void theRootListRefusesToForgetOrToListTheWrongThing() throws Exception {
        succeed(sign(request));
        Path out = dir.resolve("root.crl");
        Path otherRoot = dir.resolve("other-root.crt");
        succeed(initRoot(SoftHsm.newToken(), otherRoot));

        assertThat(cli.run(ENVIRONMENT, CEREMONY, rootCrl(out)))
                .as("a usage error")
                .isEqualTo(2);
        assertThat(cli.err()).contains("--previous").contains("--first");
        fail("CRL", rootCrl(out, "--previous", request.toString()));
        fail(
                "not issued by this root",
                rootCrl(out, "--first", "--revoke", otherRoot.toString(), "--reason", "SUPERSEDED"));
        fail(
                "cannot revoke itself",
                rootCrl(out, "--first", "--revoke", rootCertificate.toString(), "--reason", "SUPERSEDED"));
        assertThat(out).doesNotExist();
    }

    // --- mistakes and attacks ------------------------------------------------------------------------------------

    @Test
    void aTokenNeverGetsASecondCa() throws Exception {
        KeyStore.PrivateKeyEntry before = entry(rootSlot, "root-ca");

        fail("already holds a root CA", initRoot(rootSlot, dir.resolve("second-root.crt")));
        fail("already holds an issuing CA", issuingRequest(issuingSlot, dir.resolve("second.csr")));

        assertThat(entry(rootSlot, "root-ca").getCertificate()).isEqualTo(before.getCertificate());
    }

    @Test
    void aRefusedOutputFileLeavesTheTokenEmpty() throws Exception {
        long slot = SoftHsm.newToken();
        Path repository = Files.createDirectories(dir.resolve("repo/.git")).getParent();

        fail("git working tree", initRoot(slot, repository.resolve("ca/root.crt")));
        fail("already exists", initRoot(slot, rootCertificate));

        assertThat(open(slot).aliases()).as("no orphan key generated").isEmpty();
        assertThat(repository.resolve("ca")).doesNotExist();
    }

    @Test
    void aWrongPinFailsCleanly() {
        int exitCode = cli.run(Map.of("PIN", "not-the-pin"), CEREMONY, sign(request));

        assertThat(exitCode).isEqualTo(1);
        assertThat(cli.err())
                .contains("Wrong PIN for token slot " + rootSlot)
                .doesNotContain("Exception")
                .doesNotContain("not-the-pin");
        assertThat(issuingCertificate).doesNotExist();
    }

    @Test
    void aPinIsRequired() {
        assertThat(cli.run(Map.of(), CEREMONY, sign(request))).isEqualTo(1);
        assertThat(cli.err()).contains("PIN is not set");

        String[] withoutPinEnv = {
            "init-root", "--slot", "" + rootSlot, "--out", dir.resolve("x.crt").toString()
        };
        assertThat(cli.run(Map.of(), CEREMONY, withoutPinEnv)).isEqualTo(1);
        assertThat(cli.err()).as("no terminal to prompt on").contains("--pin-env");
    }

    @Test
    void signingWithTheWrongTokenIsExplained() {
        String[] arguments = {
            "issuing-sign",
            "--slot",
            "" + issuingSlot,
            "--pin-env",
            "PIN",
            "--csr",
            request.toString(),
            "--out",
            issuingCertificate.toString()
        };

        fail("holds no root CA", arguments);
    }

    @Test
    void signRejectsARequestThatDoesNotProveKeyPossession() throws Exception {
        // The issuing CA's public key, but a signature made with someone else's key.
        SecureRandom random = new SecureRandom();
        var genuine = CertificateRequests.fromPem(Files.readString(request)).toASN1Structure();
        var other = CertificateRequests.create(KeyPairs.generate(EcCurve.P384, random), new X500Name("CN=x"), random)
                .toASN1Structure();
        Path forged = dir.resolve("forged.csr");
        Files.writeString(
                forged,
                CertificateRequests.toPem(new PKCS10CertificationRequest(new CertificationRequest(
                        genuine.getCertificationRequestInfo(), other.getSignatureAlgorithm(), other.getSignature()))));

        fail("possession", sign(forged));
        assertThat(issuingCertificate).doesNotExist();
    }

    @Test
    void signRejectsAKeyOnTheWrongCurve() throws Exception {
        SecureRandom random = new SecureRandom();
        Path p256 = dir.resolve("p256.csr");
        Files.writeString(
                p256,
                CertificateRequests.toPem(CertificateRequests.create(
                        KeyPairs.generate(EcCurve.P256, random), new X500Name("CN=x"), random)));

        fail("secp384r1", sign(p256));
    }

    @Test
    void signRefusesAnHttpsCrlUrl() {
        String[] arguments = {
            "issuing-sign",
            "--slot",
            "" + rootSlot,
            "--pin-env",
            "PIN",
            "--csr",
            request.toString(),
            "--out",
            issuingCertificate.toString(),
            "--root-crl-url",
            "https://pki.civicmesh.test/crl/root-ca.crl"
        };

        fail("http://", arguments);
    }

    @Test
    void installRejectsACertificateForAnotherKey() throws Exception {
        Path otherRequest = dir.resolve("other.csr");
        succeed(issuingRequest(SoftHsm.newToken(), otherRequest));
        succeed(sign(otherRequest));

        assertInstallRefused("different key", rootCertificate, CEREMONY);
    }

    @Test
    void installRejectsAChainToAnotherRoot() throws Exception {
        succeed(sign(request));
        Path impostor = dir.resolve("impostor-root.crt");
        succeed(initRoot(SoftHsm.newToken(), impostor)); // same NAME, different KEY

        assertInstallRefused("does not validate", impostor, CEREMONY);
    }

    @Test
    void installRejectsAnExpiredCertificate() throws Exception {
        succeed(sign(request));

        assertInstallRefused("does not validate", rootCertificate, CEREMONY.plus(Duration.ofDays(2 * 365)));
    }

    // --- helpers -------------------------------------------------------------------------------------------------

    private static String[] initRoot(long slot, Path out) {
        return new String[] {"init-root", "--slot", "" + slot, "--pin-env", "PIN", "--out", out.toString()};
    }

    private static String[] issuingRequest(long slot, Path out) {
        return new String[] {"issuing-request", "--slot", "" + slot, "--pin-env", "PIN", "--out", out.toString()};
    }

    private String[] sign(Path csr) {
        return new String[] {
            "issuing-sign",
            "--slot",
            "" + rootSlot,
            "--pin-env",
            "PIN",
            "--csr",
            csr.toString(),
            "--out",
            issuingCertificate.toString()
        };
    }

    private String[] rootCrl(Path out, String... options) {
        return Stream.concat(
                        Stream.of("root-crl", "--slot", "" + rootSlot, "--pin-env", "PIN", "--out", out.toString()),
                        Stream.of(options))
                .toArray(String[]::new);
    }

    /** Also checks that the root signed it. */
    private X509CRL readCrl(Path file) throws Exception {
        return RevocationLists.read(Files.readAllBytes(file), read(rootCertificate));
    }

    private String[] install(Path root) {
        return new String[] {
            "issuing-install",
            "--slot",
            "" + issuingSlot,
            "--pin-env",
            "PIN",
            "--certificate",
            issuingCertificate.toString(),
            "--root-certificate",
            root.toString()
        };
    }

    private void succeed(String... arguments) {
        Instant now = arguments[0].equals("init-root") ? ROOT_CREATED : CEREMONY;
        assertThat(cli.run(ENVIRONMENT, now, arguments)).as(cli.err()).isZero();
    }

    private void fail(String expectedMessage, String... arguments) {
        assertThat(cli.run(ENVIRONMENT, CEREMONY, arguments)).isEqualTo(1);
        assertThat(cli.err()).startsWith("error: ").contains(expectedMessage);
    }

    /** The install fails and the token still holds the key with its placeholder, ready for a correct certificate. */
    private void assertInstallRefused(String expectedMessage, Path root, Instant now) {
        var before = entry(issuingSlot, "issuing-ca").getCertificateChain();

        assertThat(cli.run(ENVIRONMENT, now, install(root))).isEqualTo(1);

        assertThat(cli.err()).contains(expectedMessage);
        assertThat(entry(issuingSlot, "issuing-ca").getCertificateChain()).isEqualTo(before);
    }

    private static Pkcs11Token open(long slot) {
        return Pkcs11Token.open(SoftHsm.LIBRARY, slot, SoftHsm.PIN.toCharArray());
    }

    private static KeyStore.PrivateKeyEntry entry(long slot, String alias) {
        return open(slot).find(alias).orElseThrow();
    }

    private static X509Certificate read(Path pem) throws Exception {
        return CertificateEncoding.fromPem(Files.readString(pem));
    }

    private static void assertSigns(PrivateKey key, X509Certificate certificate) throws Exception {
        byte[] message = {1, 2, 3};
        Signature signer = Signature.getInstance("SHA384withECDSA");
        signer.initSign(key);
        signer.update(message);
        Signature verifier = Signature.getInstance("SHA384withECDSA");
        // The bare key: the certificate's Key Usage (keyCertSign, cRLSign) forbids general-purpose signatures.
        verifier.initVerify(certificate.getPublicKey());
        verifier.update(message);
        assertThat(verifier.verify(signer.sign())).isTrue();
    }

    private static void assertValidChain(X509Certificate issuing, X509Certificate root) throws Exception {
        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(issuing));
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false);
        parameters.setDate(Date.from(CEREMONY));
        CertPathValidator.getInstance("PKIX").validate(path, parameters);
    }
}
