#!/usr/bin/env bash
set -euo pipefail

VM_NAME=dns-filter
VM_DIR="$(cd "$(dirname "$0")" && pwd)"
DEMO_DIR="$(dirname "$VM_DIR")"

if limactl list --quiet | grep -qx "$VM_NAME"; then
  echo "VM $VM_NAME already exists. To re-create it: limactl delete -f $VM_NAME" >&2
  exit 1
fi

# The same path inside the VM, so `limactl shell` from this directory lands here.
limactl start --yes --name="$VM_NAME" --mount-only="$DEMO_DIR:w" "$VM_DIR/lima.yaml"

limactl shell --workdir "$DEMO_DIR" "$VM_NAME" -- bash -c '
  uname -r
  go version
  clang --version | head -1
  sudo bpftool version | head -1
  ip -br link show eth0
'
