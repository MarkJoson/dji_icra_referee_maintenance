#!/bin/bash
# Locate the extracted MC02 OpenWrt SDK.
tools_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
rebuild_dir=$tools_dir/../../rebuild_mc02
if [[ -n ${MC02_SDK:-} ]]; then
    SDK=$MC02_SDK
elif [[ -d $rebuild_dir/tools/toolchain/sdk/staging_dir ]]; then
    SDK=$rebuild_dir/tools/toolchain/sdk
else
    SDK=$rebuild_dir/tools/toolchain/sdk
fi
if [[ ! -d $SDK ]]; then
    printf '%s\n' 'Set MC02_SDK to the extracted OpenWrt SDK directory.' >&2
    exit 1
fi
SDK=$(cd "$SDK" && pwd)
toolchains=("$SDK"/staging_dir/toolchain-*)
TC=${toolchains[0]}
export STAGING_DIR="$SDK/staging_dir/target-mips_34kc_uClibc-0.9.33.2"
