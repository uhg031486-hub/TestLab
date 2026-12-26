#!/usr/bin/env sh
set -eu

REPO="uhg031486-hub/TestLab"
INSTALL_ROOT="${HOME}/.testlab"
BIN_DIR="${INSTALL_ROOT}/bin"
ADAPTERS_DIR="${INSTALL_ROOT}/adapters"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Linux-x86_64)   TARGET="x86_64-unknown-linux-gnu" ;;
  Darwin-arm64)   TARGET="aarch64-apple-darwin" ;;
  Darwin-aarch64) TARGET="aarch64-apple-darwin" ;;
  *)
    TARGET=""
    ;;
esac

mkdir -p "${BIN_DIR}" "${ADAPTERS_DIR}"
echo "Installing TestLab to ${INSTALL_ROOT} ..."

DOWNLOADED=0
if [ -n "${TARGET}" ] && command -v curl >/dev/null 2>&1; then
  ASSET_URL="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
    | grep -o "https://github.com/${REPO}/releases/download/[^\"]*${TARGET}\.tar\.gz" \
    | head -n 1 || true)"
  if [ -n "${ASSET_URL}" ]; then
    TMP_DIR="$(mktemp -d)"
    curl -fsSL "${ASSET_URL}" -o "${TMP_DIR}/testlab.tar.gz"
    tar -xzf "${TMP_DIR}/testlab.tar.gz" -C "${TMP_DIR}"
    BIN_PATH="$(find "${TMP_DIR}" -name testlab -type f | head -n 1)"
    ADP_DIR="$(find "${TMP_DIR}" -name adapters -type d | head -n 1)"
    cp "${BIN_PATH}" "${BIN_DIR}/testlab"
    chmod +x "${BIN_DIR}/testlab"
    if [ -n "${ADP_DIR}" ]; then
      cp "${ADP_DIR}"/*.json "${ADAPTERS_DIR}/"
    fi
    rm -rf "${TMP_DIR}"
    DOWNLOADED=1
    echo "Installed prebuilt binary from GitHub Releases."
  fi
fi

if [ "${DOWNLOADED}" -eq 0 ]; then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: no prebuilt binary for ${OS}-${ARCH} and cargo is not installed." >&2
    echo "Install Rust from https://rustup.rs/ or grab a release at https://github.com/${REPO}/releases" >&2
    exit 1
  fi
  echo "Falling back to building from source via cargo..."
  TMP_DIR="$(mktemp -d)"
  git clone --depth 1 "https://github.com/${REPO}.git" "${TMP_DIR}/TestLab"
  (cd "${TMP_DIR}/TestLab" && cargo build --release)
  cp "${TMP_DIR}/TestLab/target/release/testlab" "${BIN_DIR}/testlab"
  chmod +x "${BIN_DIR}/testlab"
  cp "${TMP_DIR}/TestLab/adapters"/*.json "${ADAPTERS_DIR}/"
  rm -rf "${TMP_DIR}"
  echo "Built and installed TestLab from source."
fi

if [ -d "${HOME}/.local/bin" ]; then
  ln -sf "${BIN_DIR}/testlab" "${HOME}/.local/bin/testlab"
  echo "Linked ${HOME}/.local/bin/testlab -> ${BIN_DIR}/testlab"
fi

echo "Done! Add ${BIN_DIR} to PATH (if not linked) and run: testlab --version"
