#!/bin/bash
# Install an SSH public key on a device where rmdump (60011) is reachable.
# Covers both dropbear (/etc/dropbear/authorized_keys) and OpenSSH
# (/root/.ssh/authorized_keys) so whichever daemon owns port 22 accepts us.
#
# Usage: ./ssh_provision.sh HOST
#        KEY=/path/to/key ./ssh_provision.sh HOST
set -euo pipefail

HOST=${1:?usage: ssh_provision.sh HOST}
KEY=${KEY:-$HOME/.ssh/rmdump_rsa}
HERE=$(cd "$(dirname "$0")" && pwd)

if [ ! -f "$KEY" ]; then
    ssh-keygen -t rsa -b 2048 -N '' -C rmdump -f "$KEY"
fi
chmod 600 "$KEY"

python3 -I "$HERE/rmd_shell.py" "$HOST" \
    -c "put $KEY.pub /tmp/rmdump_rsa.pub" \
    -c 'sh mkdir -p /root/.ssh /etc/dropbear' \
    -c 'sh cp /tmp/rmdump_rsa.pub /root/.ssh/authorized_keys' \
    -c 'sh cp /tmp/rmdump_rsa.pub /etc/dropbear/authorized_keys' \
    -c 'sh chmod 700 /root/.ssh /etc/dropbear' \
    -c 'sh chmod 600 /root/.ssh/authorized_keys /etc/dropbear/authorized_keys' \
    -c 'sh rm -f /tmp/rmdump_rsa.pub'

echo "now: ssh -i $KEY root@$HOST"
