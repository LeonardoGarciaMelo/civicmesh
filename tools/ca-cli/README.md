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

Run from the repository root, in one terminal.

**1. Once per HSM:** create the two tokens, choosing their PINs.

```bash
infra/hsm/create-token.sh civicmesh-root    ~/.civicmesh/hsm/root
infra/hsm/create-token.sh civicmesh-issuing ~/.civicmesh/hsm/issuing
```

**2. Prepare the terminal.** `SOFTHSM2_CONF` selects the device, as plugging in a different HSM would; `use_hsm` sets it
and reads the token's slot number from the device.

```bash
./mvnw -q -pl tools/ca-cli -am package -DskipTests
function ca-cli { java -jar tools/ca-cli/target/ca-cli-0.1.0-SNAPSHOT.jar "$@"; }
function use_hsm {
  export SOFTHSM2_CONF=~/.civicmesh/hsm/$1/softhsm2.conf
  SLOT=$(softhsm2-util --show-slots | awk -v label="civicmesh-$1" '/^Slot [0-9]+/{s=$2} $1=="Label:" && $2==label{print s}')
  if [ -z "$SLOT" ]; then echo "No token named civicmesh-$1: run step 1 for it."; return 1; fi
  echo "Using the $1 token, slot $SLOT"
}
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

## Ceremony log

Record the date, the operator, and the subject, serial and **SHA-256 fingerprint** the tool prints. Whoever installs
`root-ca.crt` in a trust store compares its fingerprint with the log
(`openssl x509 -in root-ca.crt -noout -fingerprint -sha256`).

In a real deployment the root token stays on an air-gapped machine or in a safe, with a second copy made by the HSM's
own backup mechanism, and ceremonies have witnesses.
