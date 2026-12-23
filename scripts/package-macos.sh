#!/usr/bin/env bash
# Build and verify the same ZIP for CI artifacts and release assets.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

export MACOSX_DEPLOYMENT_TARGET=12.0
target_dir=${CARGO_TARGET_DIR:-target}
cargo build --release --locked --target-dir "$target_dir" \
  --target aarch64-apple-darwin --target x86_64-apple-darwin \
  -p senbei-cli

version=$(awk -F '"' '/^version = / { print $2; exit }' Cargo.toml)
name="senbei-$version-universal-apple-darwin"
work=$(mktemp -d "${TMPDIR:-/tmp}/senbei-macos.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
package="$work/$name"
mkdir -p "$package"

lipo -create \
  "$target_dir/aarch64-apple-darwin/release/senbei" \
  "$target_dir/x86_64-apple-darwin/release/senbei" \
  -output "$package/senbei"
chmod 755 "$package/senbei"

cp LICENSE README.md "$package/"
awk '/^## Legal notice and intended use/{f=1} f && /^## / && !/Legal notice/{exit} f' \
  README.md > "$package/LEGAL-NOTICE.md"

# lipo changes the executable layout. Sign the final binary. This is ad-hoc
# signing, not notarization.
codesign --force --sign - "$package/senbei"
ditto -c -k --keepParent "$package" "$work/$name.zip"

# Verify the distributed archive, not just the staging directory.
ditto -x -k "$work/$name.zip" "$work/check"
extracted="$work/check/$name"
lipo "$extracted/senbei" -verify_arch arm64 x86_64
[[ -x "$extracted/senbei" ]]
codesign --verify --strict --all-architectures "$extracted/senbei"
[[ $("$extracted/senbei" --version) == "Senbei $version" ]]

mkdir -p stage
archive="stage/$name.zip"
mv -f -- "$work/$name.zip" "$archive"
if [[ -n ${GITHUB_OUTPUT:-} ]]; then
  printf 'archive=%s\n' "$archive" >> "$GITHUB_OUTPUT"
fi
printf 'Verified %s\n' "$archive"
