#!/bin/bash
#
# Build one fnOS .fpk target (Rust native musl binary by default):
#   ./build.sh arm    -> dist/com.aurora.app-arm64.fpk
#   ./build.sh x86    -> dist/com.aurora.app-x86_64.fpk
#
# Overrides: VERSION, FNPACK_BIN, FNPACK_VERSION, RUST_BIN_PATH, CARGO_TARGET_DIR.
set -euo pipefail

ARCH="${1:-${ARCH:-arm}}"
case "$ARCH" in
    arm|arm64)        RUST_TARGET=aarch64-unknown-linux-musl; PLATFORM=arm; OUT_SUFFIX=arm64 ;;
    x86|x86_64|amd64) RUST_TARGET=x86_64-unknown-linux-musl;  PLATFORM=x86; OUT_SUFFIX=x86_64 ;;
    *) echo "Usage: $0 {arm|x86}" >&2; exit 1 ;;
esac

FNPACK_VERSION="${FNPACK_VERSION:-1.3.4}"
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

VERSION="${VERSION:-$(awk -F= '$1 ~ /^version[[:space:]]*$/ {gsub(/[[:space:]]/, "", $2); print $2; exit}' manifest)}"
[ -n "$VERSION" ] || { echo "无法从 manifest 读取 version" >&2; exit 1; }

echo "==> [1/6] 校验图标与打包必需项 (${ARCH})..."
if command -v python3 >/dev/null 2>&1 && [ -f scripts/generate_icons.py ]; then
    python3 scripts/generate_icons.py
fi
for icon in ICON.PNG ICON_256.PNG app/ui/images/icon_64.png app/ui/images/icon_256.png; do
    [ -f "$icon" ] || { echo "缺少必需图标: $icon" >&2; exit 1; }
done
for required in manifest config/privilege config/resource app/www app/ui app/server-rs cmd; do
    [ -e "$required" ] || { echo "缺少打包必需项: $required" >&2; exit 1; }
done

echo "==> [2/6] 编译 Rust 原生静态二进制 (${RUST_TARGET})..."
RUST_BIN="${RUST_BIN_PATH:-}"
if [ -z "$RUST_BIN" ]; then
    CARGO_DIR="${CARGO_TARGET_DIR:-$ROOT/app/server-rs/target}"
    if command -v cargo-zigbuild >/dev/null 2>&1; then
        (cd "$ROOT/app/server-rs" && CARGO_TARGET_DIR="$CARGO_DIR" cargo zigbuild --release --target "$RUST_TARGET")
    else
        (cd "$ROOT/app/server-rs" && CARGO_TARGET_DIR="$CARGO_DIR" cargo build --release --target "$RUST_TARGET")
    fi
    RUST_BIN="$CARGO_DIR/$RUST_TARGET/release/aurora-server"
fi
[ -x "$RUST_BIN" ] || { echo "未找到已编译的 Rust 二进制: $RUST_BIN" >&2; exit 1; }
echo "    二进制就绪: $RUST_BIN ($(du -h "$RUST_BIN" | awk '{print $1}'))"

echo "==> [3/6] 准备精简前端 Scramjet / Epoxy 静态资源..."
NM="$ROOT/app/server/node_modules/@mercuryworkshop"
if [ ! -f "$NM/scramjet/dist/scramjet.js" ] || [ ! -f "$NM/epoxy-transport/dist/index.mjs" ]; then
    if command -v npm >/dev/null 2>&1; then
        (cd "$ROOT/app/server" && npm ci --omit=dev --omit=optional --no-bin-links --ignore-scripts)
    else
        echo "缺少 Scramjet 前端资源且当前环境无 npm" >&2
        exit 1
    fi
fi

echo "==> [4/6] 准备 fnpack (按构建主机架构，与目标架构无关)..."
FNPACK_BIN="${FNPACK_BIN:-$(command -v fnpack || true)}"
if [ -z "$FNPACK_BIN" ]; then
    case "$(uname -m)" in
        aarch64|arm64) FNPACK_HOST_ARCH=arm64 ;;
        *)             FNPACK_HOST_ARCH=amd64 ;;
    esac
    FNPACK_BIN="/tmp/fnpack-cli-${FNPACK_HOST_ARCH}"
    if [ ! -x "$FNPACK_BIN" ]; then
        curl -fSL "https://static2.fnnas.com/fnpack/fnpack-${FNPACK_VERSION}-linux-${FNPACK_HOST_ARCH}" \
            -o "$FNPACK_BIN" || \
        curl -fSL "https://static2.fnnas.com/fnpack/fnpack-1.2.1-linux-${FNPACK_HOST_ARCH}" \
            -o "$FNPACK_BIN"
        chmod +x "$FNPACK_BIN"
    fi
fi

echo "==> [5/6] 隔离目录打包 (platform=${PLATFORM}, version=${VERSION})..."
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT
mkdir -p "$STAGE_DIR/app/runtime" "$STAGE_DIR/app/vendor/scramjet" "$STAGE_DIR/app/vendor/controller" "$STAGE_DIR/app/vendor/utils" "$STAGE_DIR/app/vendor/epoxy"

cp -a manifest ICON.PNG ICON_256.PNG cmd config wizard "$STAGE_DIR/"
cp -a app/www app/ui "$STAGE_DIR/app/"
[ -f LICENSE ] && install -m 644 LICENSE "$STAGE_DIR/app/LICENSE"
install -m 755 "$RUST_BIN" "$STAGE_DIR/app/runtime/aurora-server"

# Copy ONLY the 7 static client files required by Scramjet/Epoxy (zero Node.js runtime or node_modules).
cp "$NM/scramjet/dist/scramjet.js" "$NM/scramjet/dist/scramjet.wasm" "$STAGE_DIR/app/vendor/scramjet/"
cp "$NM/scramjet-controller/dist/controller.api.js" "$NM/scramjet-controller/dist/controller.inject.js" "$NM/scramjet-controller/dist/controller.sw.js" "$STAGE_DIR/app/vendor/controller/"
cp "$NM/scramjet-utils/dist/scramjet-utils.js" "$STAGE_DIR/app/vendor/utils/"
cp "$NM/epoxy-transport/dist/index.mjs" "$STAGE_DIR/app/vendor/epoxy/"

# Normalize LF and executable bits on lifecycle scripts.
sed -i 's/\r$//' "$STAGE_DIR/manifest" "$STAGE_DIR"/cmd/* "$STAGE_DIR"/config/* "$STAGE_DIR"/wizard/*
chmod +x "$STAGE_DIR"/cmd/* "$STAGE_DIR/app/runtime/aurora-server"

# fnOS installer fails with code 10234 (acl_get_file) if app.tgz contains dangling/relative symlinks.
find "$STAGE_DIR/app" -type l -delete 2>/dev/null || true
if [ -n "$(find "$STAGE_DIR/app" -type l -print -quit 2>/dev/null)" ]; then
    echo "打包失败: 检测到残留符号链接" >&2
    exit 1
fi

python3 - "$STAGE_DIR/manifest" "$PLATFORM" "$VERSION" <<'PY'
import sys
path, platform, version = sys.argv[1:4]
lines = []
for line in open(path, encoding="utf-8"):
    key = line.split("=", 1)[0].strip()
    if key == "platform":
        line = f"platform = {platform}\n"
    elif key == "version":
        line = f"version = {version}\n"
    lines.append(line)
open(path, "w", encoding="utf-8").writelines(lines)
PY

if [ -n "${FNPACK_KEY:-}" ] && [ -n "${FNPACK_CERT:-}" ]; then
    (cd "$STAGE_DIR" && "$FNPACK_BIN" build --key "$FNPACK_KEY" --cert "$FNPACK_CERT")
else
    (cd "$STAGE_DIR" && "$FNPACK_BIN" build --nosign)
fi
FPK_OUT="$(ls -1 "$STAGE_DIR"/*.fpk | head -n 1)"

echo "==> [6/6] 输出产物..."
mkdir -p dist
cp "$FPK_OUT" "dist/com.aurora.app-${OUT_SUFFIX}.fpk"
rm -rf "$STAGE_DIR"
trap - EXIT

echo "构建完成: dist/com.aurora.app-${OUT_SUFFIX}.fpk ($(du -h "dist/com.aurora.app-${OUT_SUFFIX}.fpk" | awk '{print $1}'))"
