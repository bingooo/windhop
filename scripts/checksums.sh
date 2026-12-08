#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/target/dist"

if [[ ! -d "${DIST_DIR}" ]]; then
  echo "Nothing in ${DIST_DIR}" >&2
  exit 1
fi

cd "${DIST_DIR}"
rm -f SHA256SUMS.txt

FILES=()
while IFS= read -r -d '' f; do
  FILES+=("${f#./}")
done < <(find . -maxdepth 1 -type f \( -name "*.tar.gz" -o -name "*.dmg" -o -name "*.zip" -o -name "*.apk" \) -print0 | sort -z)

if [[ ${#FILES[@]} -eq 0 ]]; then
  echo "No release archives found in ${DIST_DIR}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${FILES[@]}" > SHA256SUMS.txt
else
  shasum -a 256 "${FILES[@]}" > SHA256SUMS.txt
fi

echo "Generated ${DIST_DIR}/SHA256SUMS.txt:"
cat SHA256SUMS.txt
