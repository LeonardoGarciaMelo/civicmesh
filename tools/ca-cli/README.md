# ca-cli — offline certificate authority tool

The only program that ever touches the **root CA private key** ([ADR-0007](../../docs/adr/0007-pki-hierarchy-and-certificate-profile.md)).
It runs during *key ceremonies*, not as a service.

## Build

```bash
./mvnw -pl tools/ca-cli -am package
# → tools/ca-cli/target/ca-cli-0.1.0-SNAPSHOT.jar
```

## Commands

### `init-root` — create the root CA

```bash
java -jar tools/ca-cli/target/ca-cli-0.1.0-SNAPSHOT.jar init-root --out-dir ~/civicmesh-ca/root
```

Prompts twice for a passphrase (at least 16 characters) and writes:

| File | Content | Permissions | Where it goes |
|---|---|---|---|
| `root-ca.p12` | Private key + certificate, encrypted (AES-256, PBKDF2-HMAC-SHA256 × 600,000) | `0600` | Offline storage only |
| `root-ca.crt` | Certificate (PEM) | `0644` | Every trust store — it is public |

| Option | Default | Meaning |
|---|---|---|
| `--out-dir` | — (required) | Output directory, created with `0700` if missing. Must be **outside** any git repository. |
| `--common-name` | `CivicMesh Root CA R1` | Common name; the `R1` suffix numbers root generations. |
| `--passphrase-env VAR` | prompt | Read the passphrase from environment variable `VAR` (automation only). |

The tool refuses to overwrite existing files, to write inside a git working tree, and to accept short
passphrases. The passphrase is never accepted as a command-line argument, because arguments are visible to other
users (`ps`) and saved in shell history.

## Key ceremony checklist

In a real deployment the root key is created on an air-gapped machine with witnesses. For CivicMesh, a local
simulation of the same steps:

1. Build the jar and confirm the build is from a clean, reviewed commit.
2. Run `init-root` with an output directory **outside the repository**, typing the passphrase at the prompt.
3. Record in the ceremony log: date, operator, subject, serial and **SHA-256 fingerprint** printed by the tool.
4. Verify the certificate independently:
   ```bash
   openssl x509 -in root-ca.crt -noout -text
   openssl x509 -in root-ca.crt -noout -fingerprint -sha256   # must match the log
   ```
5. Move `root-ca.p12` to offline storage (e.g. an encrypted USB drive) and keep a second copy in a separate place.
   Store the passphrase separately from the file.
6. Distribute `root-ca.crt` to the trust stores; whoever installs it compares the fingerprint with the log.
