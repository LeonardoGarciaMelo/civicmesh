# security-server — an agency's door to the others

Every agency runs one, with its own certificate. It accepts connections from other agencies' security servers and calls
them, over mutual TLS: each side proves who it is, and each asks trust-ca whether the other's certificate was revoked. If
there is no answer, the other side is refused. Why it works this way is in
[ADR-0017](../../docs/adr/0017-security-server-and-inter-agency-mtls.md).

| Endpoint | Port | Caller | Purpose |
|---|---|---|---|
| `GET /v1/identity` | 9443, mutual TLS | agency certificate | Which agency this is, and which one it recognised in the caller |
| `GET /actuator/health` | 9080, this machine only | anyone | Health probes |

| Variable | Meaning |
|---|---|
| `SECURITY_SERVER_IDENTITY_FILE` | Where it keeps its private key and certificate. Created at the first start; must survive restarts |
| `SECURITY_SERVER_ROOT_CERTIFICATE` | The CivicMesh root CA certificate |
| `SECURITY_SERVER_TRUST_CA_URL` | `https://localhost:8443` by default |
| `SECURITY_SERVER_AGENCY`, `SECURITY_SERVER_ENROLLMENT_TOKEN` | Only for the first start: the agency's code and a one-time token |
| `SECURITY_SERVER_PEERS` | Other agencies' addresses, comma-separated. Optional |
| `SECURITY_SERVER_PORT`, `SECURITY_SERVER_MANAGEMENT_PORT` | 9443 and 9080 by default |

## Two agencies on one machine

**1. Names.** The agencies' addresses do not exist in DNS. Point them at this machine by adding a line to `/etc/hosts`:

```
127.0.0.1 traffic-department.agencies.civicmesh.test civil-registry.agencies.civicmesh.test pki.civicmesh.test
```

**2. Tokens.** As an operator, register both agencies and create a token for each, saved in a file only you can read. A
token works once, within 4 hours.

```bash
cd ~/.civicmesh
curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key --json '{"code": "traffic-department", "displayName": "Traffic Department"}' https://localhost:8443/v1/agencies
curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key --json '{"code": "civil-registry", "displayName": "Civil Registry"}' https://localhost:8443/v1/agencies
mkdir -p -m 700 traffic-department civil-registry
(umask 077; curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key -X POST https://localhost:8443/v1/agencies/traffic-department/enrollment-tokens | sed -nE 's/.*"token":"([^"]+)".*/\1/p' > traffic-department/token)
(umask 077; curl --cacert ca/root-ca.crt --cert operator/alice.crt --key operator/alice.key -X POST https://localhost:8443/v1/agencies/civil-registry/enrollment-tokens | sed -nE 's/.*"token":"([^"]+)".*/\1/p' > civil-registry/token)
wc -c traffic-department/token civil-registry/token
```

Each file must have 44 bytes; an empty one means that trust-ca refused.

**3. Revocation.** The certificates say that it is checked at `http://pki.civicmesh.test`, port 80, but trust-ca listens on
8080. While you try this out, pass one on to the other in a separate terminal (Ctrl+C ends it and leaves nothing behind):

```bash
docker run --rm --network host alpine/socat TCP-LISTEN:80,bind=127.0.0.1,fork,reuseaddr TCP:127.0.0.1:8080
```

trust-ca must also publish the root CA's revocation list: set `TRUST_CA_ROOT_CRL` as described in the
[key ceremony](../../tools/ca-cli/README.md). To see that both answer:

```bash
curl -s http://pki.civicmesh.test/crl/root-ca.crl | openssl crl -inform DER -noout -issuer -nextupdate
```

**4. Settings.** One file per agency, so that any terminal can start it:

```bash
cat > ~/.civicmesh/traffic-department/server.env <<'END'
SECURITY_SERVER_AGENCY=traffic-department
SECURITY_SERVER_ENROLLMENT_TOKEN=$(cat ~/.civicmesh/traffic-department/token)
SECURITY_SERVER_IDENTITY_FILE=~/.civicmesh/traffic-department/identity.pem
SECURITY_SERVER_ROOT_CERTIFICATE=~/.civicmesh/ca/root-ca.crt
SECURITY_SERVER_PEERS=https://civil-registry.agencies.civicmesh.test:9444
END
cat > ~/.civicmesh/civil-registry/server.env <<'END'
SECURITY_SERVER_AGENCY=civil-registry
SECURITY_SERVER_ENROLLMENT_TOKEN=$(cat ~/.civicmesh/civil-registry/token)
SECURITY_SERVER_IDENTITY_FILE=~/.civicmesh/civil-registry/identity.pem
SECURITY_SERVER_ROOT_CERTIFICATE=~/.civicmesh/ca/root-ca.crt
SECURITY_SERVER_PEERS=https://traffic-department.agencies.civicmesh.test:9443
SECURITY_SERVER_PORT=9444
SECURITY_SERVER_MANAGEMENT_PORT=9081
END
```

**5. Build, then start them,** each in its own terminal, from the repository root:

```bash
./mvnw -pl services/security-server -am package -DskipTests
```

```bash
set -a && source ~/.civicmesh/traffic-department/server.env && set +a
java -jar services/security-server/target/security-server-0.1.0-SNAPSHOT.jar
```

```bash
set -a && source ~/.civicmesh/civil-registry/server.env && set +a
java -jar services/security-server/target/security-server-0.1.0-SNAPSHOT.jar
```

Within a minute both log `Connected to agency ...: each side verified the other`. The token files can be deleted: from now on
the servers start without a token and renew their certificates by themselves. To ask by hand, as the civil registry:

```bash
cd ~/.civicmesh
curl --cacert ca/root-ca.crt --cert civil-registry/identity.pem https://traffic-department.agencies.civicmesh.test:9443/v1/identity
```

Now [revoke](../trust-ca/README.md#revoking) the civil registry's certificate and ask again: the answer is `401`, and the
traffic department's log says `REVOKED`. To let it back in, delete its `identity.pem` and start it with a new token.
