#!/usr/bin/env sh
set -eu

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo belum terpasang. Install Rust dulu lewat: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
  exit 1
fi

echo "Building ketok (release)..."
cargo build --release --locked

INSTALL_DIR="${HOME}/.local/bin"
if [ "$(id -u)" -eq 0 ]; then
  INSTALL_DIR="/usr/local/bin"
fi

mkdir -p "$INSTALL_DIR"
cp target/release/ketok "$INSTALL_DIR/ketok"
chmod +x "$INSTALL_DIR/ketok"

echo "ketok berhasil dipasang ke $INSTALL_DIR/ketok"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Tambahkan ke PATH (~/.bashrc atau ~/.zshrc): export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac
