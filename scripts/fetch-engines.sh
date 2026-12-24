#!/bin/bash
# 下載官方核心（sing-box 與 Xray）與常用規則集到 vendor/，供 make app 打包進 .app。
# App 本身也能在需要時自動下載核心，這個腳本只是 CLI 同好的捷徑。
# 指定版本：SINGBOX_VERSION=1.14.11 XRAY_VERSION=26.12.22 ./scripts/fetch-engines.sh
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p vendor

case "$(uname -m)" in
  arm64)  SINGBOX_ARCH="arm64"; XRAY_ARCH="arm64-v8a" ;;
  x86_64) SINGBOX_ARCH="amd64"; XRAY_ARCH="64" ;;
  *) echo "不支援的架構: $(uname -m)"; exit 1 ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# 從 GitHub release 的 JSON 取出「下載網址 SHA-256」
PICK_ASSET='import json, sys
release = json.load(open(sys.argv[1]))
asset = next(a for a in release["assets"] if a["name"].endswith(sys.argv[2]))
print(asset["browser_download_url"], asset["digest"].split(":")[1])'

# fetch <執行檔名> <GitHub repo> <版本；空白代表最新> <附件檔名結尾>
fetch() {
  local name="$1" repo="$2" version="${3#v}" suffix="$4" release url digest
  release="latest"
  [ -z "$version" ] || release="tags/v${version}"
  echo "==> 查詢 ${name} 版本（${release}）…"
  curl -fsSL ${GITHUB_TOKEN:+-H "Authorization: Bearer $GITHUB_TOKEN"} \
    -o "$TMP/$name.json" "https://api.github.com/repos/${repo}/releases/${release}"
  read -r url digest <<< "$(python3 -I -c "$PICK_ASSET" "$TMP/$name.json" "$suffix")"

  echo "==> 下載 ${url}"
  curl -fL --progress-bar -o "$TMP/$name.pkg" "$url"
  echo "${digest}  $TMP/$name.pkg" | shasum -a 256 -c - >/dev/null || { echo "❌ ${name} 校驗碼不符"; exit 1; }

  mkdir "$TMP/$name"
  tar -xf "$TMP/$name.pkg" -C "$TMP/$name"   # macOS 的 tar 同時能解 .tar.gz 與 .zip
  mv "$(find "$TMP/$name" -type f -name "$name" | head -n1)" "vendor/$name"
  chmod +x "vendor/$name"
  xattr -c "vendor/$name" 2>/dev/null || true
  echo "==> 完成：$("./vendor/$name" version | head -n1)"
}

fetch sing-box SagerNet/sing-box "${SINGBOX_VERSION:-}" "darwin-${SINGBOX_ARCH}.tar.gz"
# 預設設定會用到的規則集：內嵌後第一次連線不必先連上 GitHub
echo "==> 下載規則集…"
mkdir -p vendor/rules
for rule in geosite/geosite-cn geoip/geoip-cn geosite/geosite-category-ads-all; do
  name="${rule#*/}.srs"
  curl -fsSL -o "$TMP/$name" "https://raw.githubusercontent.com/SagerNet/sing-${rule%/*}/rule-set/${name}"
  mv "$TMP/$name" "vendor/rules/$name"
done

fetch xray XTLS/Xray-core "${XRAY_VERSION:-}" "macos-${XRAY_ARCH}.zip"
