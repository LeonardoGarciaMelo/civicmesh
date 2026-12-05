# ca-cli — certificate authority tool for key ceremonies

The only program that ever touches the **root CA private key**
([ADR-0007](../../docs/adr/0007-pki-hierarchy-and-certificate-profile.md)), and the tool that prepares the issuing
CA key on the trust-ca host without that key ever leaving it
([ADR-0009](../../docs/adr/0009-issuing-ca-key-ceremony.md)). It runs during *key ceremonies*, not as a service.

## Build

```bash
./mvnw -pl tools/ca-cli -am package
# → tools/ca-cli/target/ca-cli-0.1.0-SNAPSHOT.jar
alias ca-cli='java -jar tools/ca-cli/target/ca-cli-0.1.0-SNAPSHOT.jar'
```

## Safeguards (all commands)

- Passphrases are typed at a prompt (or, for automation, read from an environment variable named with
  `--passphrase-env`) — never passed as arguments, which are visible to other users (`ps`) and saved in shell history.
- New keystores need a passphrase of at least 16 characters and are encrypted with AES-256 under PBKDF2-HMAC-SHA256
  × 600,000; files holding keys are `0600`, new directories `0700`.
- Output is refused inside a git working tree, and existing files are never overwritten (except the issuing
  keystore by `issuing-install`, atomically).
- Errors print one line, without a stack trace, and exit with status `1`.

## Commands

| Command | Machine | Purpose |
|---|---|---|
| `init-root` | offline root machine | Create the root CA key and self-signed certificate |
| `issuing-request` | trust-ca host | Step 1/3: create the issuing CA key and a CSR |
| `issuing-sign` | offline root machine | Step 2/3: sign the issuing CA certificate with the root key |
| `issuing-install` | trust-ca host | Step 3/3: install the signed chain into the issuing keystore |

Run `ca-cli <command> --help` for every option.

### `init-root`

```bash
ca-cli init-root --out-dir ~/civicmesh-ca/root
```

| File | Content | Where it goes |
|---|---|---|
| `root-ca.p12` | Root private key + certificate | Offline storage only |
| `root-ca.crt` | Root certificate (PEM) | Every trust store — it is public |

Options: `--common-name` (default `CivicMesh Root CA R1`; the `R1` suffix numbers root generations).

### `issuing-request` → `issuing-sign` → `issuing-install`

```bash
# 1. trust-ca host: the key is generated here and never leaves
ca-cli issuing-request --out-dir ~/civicmesh-ca/issuing
#    → issuing-ca.p12 (key + placeholder certificate, stays)   issuing-ca.csr (public, travels)

# 2. offline root machine: verify the CSR, sign with the root key
ca-cli issuing-sign --root-keystore ~/civicmesh-ca/root/root-ca.p12 \
                    --csr /media/usb/issuing-ca.csr --out /media/usb/issuing-ca.crt
#    → issuing-ca.crt (public, travels back)

# 3. trust-ca host: check and install the chain [issuing CA, root CA]
ca-cli issuing-install --keystore ~/civicmesh-ca/issuing/issuing-ca.p12 \
                       --certificate /media/usb/issuing-ca.crt --root-certificate /media/usb/root-ca.crt
```

`issuing-sign` options: `--common-name` (default `CivicMesh Issuing CA 1`) and `--root-crl-url` (default
`http://pki.civicmesh.test/crl/root-ca.crl`; must be `http://`, see ADR-0009).

`issuing-install` refuses a certificate that certifies a different key, is not an issuing CA, has expired, or does
not validate against the given root.

## Key ceremony checklist

In a real deployment the root key lives on an air-gapped machine and ceremonies have witnesses. For CivicMesh, a
local simulation of the same steps:

1. Build the jar from a clean, reviewed commit.
2. **Root (once):** run `init-root` outside the repository. Record date, operator, subject, serial and **SHA-256
   fingerprint** in the ceremony log. Verify independently:
   ```bash
   openssl x509 -in root-ca.crt -noout -text
   openssl x509 -in root-ca.crt -noout -fingerprint -sha256   # must match the log
   ```
   Move `root-ca.p12` to offline storage, keep a second copy elsewhere, and store the passphrase apart from both.
3. **Issuing CA (yearly):** run the three steps above. Record the issuing serial and fingerprint, then verify:
   ```bash
   openssl verify -CAfile root-ca.crt issuing-ca.crt          # must print OK
   ```
4. Distribute `root-ca.crt` to the trust stores; whoever installs it compares the fingerprint with the log.
