# ca-cli — certificate authority tool for key ceremonies

Creates the root CA and certifies the issuing CA
([ADR-0009](../../docs/adr/0009-issuing-ca-key-ceremony.md)). Private keys are generated and used **inside HSM
tokens** and can never be exported ([ADR-0013](../../docs/adr/0013-ca-keys-in-pkcs11-tokens.md)): the tool asks the
token to sign, it never sees a key. It runs during *key ceremonies*, not as a service.

In development the HSM is SoftHSM2. With real hardware, only `--pkcs11-library` and `--slot` change.

## Commands

| Command | Machine and token | Purpose |
|---|---|---|
| `init-root` | offline machine, root token | Create the root CA key and self-signed certificate |
| `issuing-request` | trust-ca host, issuing token | Step 1/3: create the issuing CA key and a CSR |
| `issuing-sign` | offline machine, root token | Step 2/3: sign the issuing CA certificate |
| `issuing-install` | trust-ca host, issuing token | Step 3/3: store the signed chain next to the key |
| `root-crl` | offline machine, root token | Sign the root's list of revoked issuing CAs, for a year |
| `issue-operator` | trust-ca host, issuing token | Certify an operator's key for 7 days |

Options shared by all: `--slot` (the token), `--pin-env VARIABLE` (automation; otherwise the PIN is prompted for) and
`--pkcs11-library` (default: SoftHSM2). Run `ca-cli <command> --help` for the rest.

PINs are never accepted as arguments, which other users can see (`ps`) and the shell saves in its history. The tool
refuses to write inside a git working tree, to overwrite files, and to create a second CA in a token.

## A complete ceremony, simulated on one machine

Run from the repository root, in one terminal.

**1. Once per HSM:** create the two tokens, choosing their PINs.

```bash
infra/hsm/create-token.sh civicmesh-root    ~/.civicmesh/hsm/root
infra/hsm/create-token.sh civicmesh-issuing ~/.civicmesh/hsm/issuing
```

**2. Prepare the terminal**, in every new one. [shell.sh](shell.sh) defines `ca-cli` and `use_hsm`. `use_hsm` selects a
device through `SOFTHSM2_CONF`, as plugging in a different HSM would, and reads the token's slot number from it.

```bash
./mvnw -q -pl tools/ca-cli -am package -DskipTests
source tools/ca-cli/shell.sh
```

**3. Root CA** (once in the life of the system).

```bash
use_hsm root && ca-cli init-root --slot $SLOT --out ~/.civicmesh/ca/root-ca.crt
```

**4. Issuing CA** (yearly). The last command is an independent check and must print `OK`.

```bash
use_hsm issuing && ca-cli issuing-request --slot $SLOT --out ~/.civicmesh/ca/issuing-ca.csr
use_hsm root && ca-cli issuing-sign --slot $SLOT --csr ~/.civicmesh/ca/issuing-ca.csr --out ~/.civicmesh/ca/issuing-ca.crt
use_hsm issuing && ca-cli issuing-install --slot $SLOT --certificate ~/.civicmesh/ca/issuing-ca.crt --root-certificate ~/.civicmesh/ca/root-ca.crt
openssl verify -CAfile ~/.civicmesh/ca/root-ca.crt ~/.civicmesh/ca/issuing-ca.crt
```

**5. First operator.** The operator creates a key and a request on their own machine; OpenSSL asks for a passphrase to
protect the key.

```bash
mkdir -p ~/.civicmesh/operator
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -subj "/CN=alice" -keyout ~/.civicmesh/operator/alice.key -out ~/.civicmesh/operator/alice.csr
use_hsm issuing && ca-cli issue-operator --slot $SLOT --name alice --csr ~/.civicmesh/operator/alice.csr --out ~/.civicmesh/operator/alice.crt
```

**6. The root's revocation list** ([ADR-0016](../../docs/adr/0016-certificate-revocation.md)), at every yearly ceremony.
Then set `TRUST_CA_ROOT_CRL` in `.env` to the file's full path and restart trust-ca.

```bash
use_hsm root && ca-cli root-crl --slot $SLOT --first --out ~/.civicmesh/ca/root-ca-1.crl
```

Later lists start from the latest one, so that nothing revoked is forgotten: `--previous ~/.civicmesh/ca/root-ca-1.crl`
instead of `--first`. To revoke an issuing CA, add `--revoke <its certificate> --reason CA_COMPROMISE`.

## Ceremony log

Record the date, the operator, and the subject, serial and **SHA-256 fingerprint** the tool prints. Whoever installs
`root-ca.crt` in a trust store compares its fingerprint with the log
(`openssl x509 -in root-ca.crt -noout -fingerprint -sha256`).

In a real deployment the root token stays on an air-gapped machine or in a safe, with a second copy made by the HSM's
own backup mechanism, and ceremonies have witnesses.
