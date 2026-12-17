#!/bin/sh
# Builds the policy translator of the browser package (npm/solana/translator) for the browser and
# compares it with the committed build and its hash pins. With --update it writes them.
# scripts/build-policy-translator-image.sh runs this script in a pinned image, so that every host
# gives the same bytes.
set -eu

cd "$(dirname "$0")/.."
target_dir="${CARGO_TARGET_DIR:-$PWD/target/policy-translator}"
# The paths of the build do not go into the Wasm.
flags=$(printf '%s\037%s' "--remap-path-prefix=$PWD=/allowit-solana" \
  "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo")
CARGO_ENCODED_RUSTFLAGS="$flags" cargo +1.98.0 build \
  --manifest-path npm/solana/translator/Cargo.toml --locked --release \
  --target wasm32-unknown-unknown --target-dir "$target_dir" --lib
built="$target_dir/wasm32-unknown-unknown/release/allowit_solana_policy_translator.wasm"
# The package pins the translator by this hash in its source and in dist/.
pins="npm/solana/src/policy-translator.ts npm/solana/dist/policy-translator.js"
hash=$(sha256sum "$built" | cut -d ' ' -f 1)
if [ "${1:-}" = "--update" ]; then
  mkdir -p npm/solana/dist
  install -m 644 "$built" npm/solana/dist/policy-translator.wasm
  for pin in $pins; do
    sed -i.bak "s/^const translatorHash = '[0-9a-f]*';$/const translatorHash = '$hash';/" "$pin"
    rm "$pin.bak"
  done
else
  cmp "$built" npm/solana/dist/policy-translator.wasm
fi
for pin in $pins; do
  grep -qx "const translatorHash = '$hash';" "$pin" || { echo "$pin does not pin $hash" >&2; exit 1; }
done
echo "policy-translator.wasm $hash"
