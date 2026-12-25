# Shortcuts for key ceremonies. Load them into the current terminal (bash or zsh) from anywhere in the repository:
#
#   source tools/ca-cli/shell.sh
#
# ca-cli ...          runs the tool (build it first: ./mvnw -pl tools/ca-cli -am package -DskipTests)
# use_hsm root        selects the root CA's token:    sets SOFTHSM2_CONF and SLOT
# use_hsm issuing     selects the issuing CA's token

CIVICMESH_ROOT="$(git rev-parse --show-toplevel)"
unalias ca-cli 2>/dev/null || true

function ca-cli {
  java -jar "$CIVICMESH_ROOT/tools/ca-cli/target/ca-cli-0.1.0-SNAPSHOT.jar" "$@"
}

function use_hsm {
  export SOFTHSM2_CONF="$HOME/.civicmesh/hsm/$1/softhsm2.conf"
  SLOT="$(softhsm2-util --show-slots | awk -v label="civicmesh-$1" '/^Slot [0-9]+/{s=$2} $1=="Label:" && $2==label{print s}')"
  if [ -z "$SLOT" ]; then
    echo "No token named civicmesh-$1. Create it with infra/hsm/create-token.sh (see tools/ca-cli/README.md)." >&2
    return 1
  fi
  echo "Using the $1 token, slot $SLOT"
}
