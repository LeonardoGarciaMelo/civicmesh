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

Options shared by all: `--slot` (the token), `--pin-env VARIABLE` (automation; otherwise the PIN is prompted for) and
`--pkcs11-library` (default: SoftHSM2). Run `ca-cli <command> --help` for the rest.

PINs are never accepted as arguments, which other users can see (`ps`) and the shell saves in its history. The tool
refuses to write inside a git working tree, to overwrite files, and to create a second CA in a token.

## A complete ceremony, simulated on one machine

Run from the repository root.

```bash
./mvnw -pl tools/ca-cli -am package -DskipTests
alias ca-cli='java -jar tools/ca-cli/target/ca-cli-0.1.0-SNAPSHOT.jar'

# Once per HSM: create the two tokens. Each command prints the slot number to use below.
infra/hsm/create-token.sh civicmesh-root    ~/.civicmesh/hsm/root
infra/hsm/create-token.sh civicmesh-issuing ~/.civicmesh/hsm/issuing
ROOT_SLOT=...        # printed by the first command
ISSUING_SLOT=...     # printed by the second command

# SOFTHSM2_CONF selects the device, as plugging in a different HSM would.
root_hsm()    { export SOFTHSM2_CONF=~/.civicmesh/hsm/root/softhsm2.conf; }
issuing_hsm() { export SOFTHSM2_CONF=~/.civicmesh/hsm/issuing/softhsm2.conf; }

# Root CA (once in the system's life)
root_hsm;    ca-cli init-root       --slot $ROOT_SLOT    --out ~/.civicmesh/ca/root-ca.crt

# Issuing CA (yearly)
issuing_hsm; ca-cli issuing-request --slot $ISSUING_SLOT --out ~/.civicmesh/ca/issuing-ca.csr
root_hsm;    ca-cli issuing-sign    --slot $ROOT_SLOT    --csr ~/.civicmesh/ca/issuing-ca.csr \
                                    --out ~/.civicmesh/ca/issuing-ca.crt
issuing_hsm; ca-cli issuing-install --slot $ISSUING_SLOT --certificate ~/.civicmesh/ca/issuing-ca.crt \
                                    --root-certificate ~/.civicmesh/ca/root-ca.crt

# Independent check: must print OK
openssl verify -CAfile ~/.civicmesh/ca/root-ca.crt ~/.civicmesh/ca/issuing-ca.crt
```

## Ceremony log

Record the date, the operator, and the subject, serial and **SHA-256 fingerprint** the tool prints. Whoever installs
`root-ca.crt` in a trust store compares its fingerprint with the log
(`openssl x509 -in root-ca.crt -noout -fingerprint -sha256`).

In a real deployment the root token stays on an air-gapped machine or in a safe, with a second copy made by the HSM's
own backup mechanism, and ceremonies have witnesses.
