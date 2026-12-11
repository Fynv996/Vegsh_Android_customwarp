#!/usr/bin/env bash
# Vegsh_Android 一键打包脚本（含自定义节点二改版）
# 用法： ./build.sh            出 debug 包
#        ./build.sh release    出 release 包（若无 vegsh-release.jks 则自动用 debug 签名）
#
# 依赖：JDK 17、Go 1.25+、Android SDK(API 34)、Android NDK r26+、Gradle 8.7+
# 可用环境变量覆盖：ANDROID_HOME / ANDROID_NDK_HOME / GRADLE_CMD

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

MODE="${1:-debug}"
GREEN='\033[0;32m'; RED='\033[0;31m'; YEL='\033[0;33m'; NC='\033[0m'
ok(){ echo -e "${GREEN}[OK]${NC} $*"; }
warn(){ echo -e "${YEL}[WARN]${NC} $*"; }
die(){ echo -e "${RED}[FAIL]${NC} $*"; exit 1; }

echo "===== 0. 环境检查 ====="
command -v java >/dev/null || die "找不到 java，请安装 JDK 17"
JAVA_VER="$(java -version 2>&1 | head -1)"
echo "  java: $JAVA_VER"
case "$JAVA_VER" in
  *\"17*|*\"21*) ok "JDK 版本可用" ;;
  *) warn "建议使用 JDK 17（当前可能不是 17）" ;;
esac

command -v go >/dev/null || die "找不到 go，请安装 Go 1.25+"
echo "  go: $(go version)"
GO_VER="$(go version | awk '{print $3}' | sed 's/go//')"
GO_MAJOR="${GO_VER%%.*}"
if [ "${GO_MAJOR:-0}" -lt 1 ]; then die "Go 版本解析失败: $GO_VER"; fi

# --- 定位 Android SDK ---
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ]; then
  for c in "$HOME/Android/Sdk" "$HOME/Library/Android/sdk" "/opt/android-env/sdk"; do
    [ -d "$c" ] && SDK="$c" && break
  done
fi
[ -n "$SDK" ] && [ -d "$SDK" ] || die "找不到 Android SDK，请设置 ANDROID_HOME"
ok "SDK: $SDK"
[ -d "$SDK/platforms/android-34" ] || die "缺少 SDK Platform 34（compileSdk=34），请在 SDK Manager 安装"
[ -d "$SDK/build-tools" ] || die "缺少 Build Tools，请在 SDK Manager 安装"

# --- 定位 NDK（脚本内硬编码路径优先被 ANDROID_NDK_HOME 覆盖）---
NDK="${ANDROID_NDK_HOME:-}"
if [ -z "$NDK" ]; then
  if [ -d "$SDK/ndk" ]; then
    # 取版本号最大的一个
    NDK="$(ls -1 "$SDK/ndk" 2>/dev/null | sort -V | tail -1)"
    [ -n "$NDK" ] && NDK="$SDK/ndk/$NDK"
  fi
fi
[ -n "$NDK" ] && [ -d "$NDK" ] || die "找不到 Android NDK（需 r26+），请设置 ANDROID_NDK_HOME"
ok "NDK: $NDK"
export ANDROID_NDK_HOME="$NDK"

# --- 写 local.properties（Gradle 需要知道 sdk.dir）---
echo "sdk.dir=$SDK" > local.properties
ok "已生成 local.properties"

echo
echo "===== 1. 编译 Go 内核 libvegshcore.so（arm64-v8a + armeabi-v7a）====="
cd "$ROOT/core"
bash build_android_libs.sh
cd "$ROOT"
for abi in arm64-v8a armeabi-v7a; do
  f="app/src/main/jniLibs/$abi/libvegshcore.so"
  [ -f "$f" ] || die "未生成 $f"
  ok "生成 $f ($(du -h "$f" | cut -f1))"
done

echo
echo "===== 2. 生成 Gradle Wrapper（本项目未自带）====="
GRADLE_CMD="${GRADLE_CMD:-gradle}"
if [ -x "./gradlew" ]; then
  ok "已存在 gradlew，跳过"
elif command -v "$GRADLE_CMD" >/dev/null; then
  echo "  使用系统 gradle 生成 wrapper：$("$GRADLE_CMD" --version 2>/dev/null | grep -i '^Gradle' | head -1)"
  "$GRADLE_CMD" wrapper --gradle-version 8.7 || warn "wrapper 生成失败，将直接用系统 gradle"
else
  warn "系统无 gradle 且项目无 wrapper。"
  echo "  方案A：安装 Gradle 8.7+ 后重跑本脚本"
  echo "  方案B：用 Android Studio 打开本目录，会自动下载 Gradle"
  die "缺少 Gradle，无法继续"
fi

echo
echo "===== 3. 执行 assemble（$MODE）====="
if [ -x "./gradlew" ]; then
  GRADLE_RUN="./gradlew"
else
  GRADLE_RUN="$GRADLE_CMD"
fi

if [ "$MODE" = "release" ]; then
  if [ -f "vegsh-release.jks" ]; then
    ok "检测到 vegsh-release.jks，将使用正式签名"
  else
    warn "未找到 vegsh-release.jks"
    warn "按 app/build.gradle.kts 的逻辑，此时 release 不设置 signingConfig，"
    warn "产物是 app-release-UNSIGNED.apk，无法直接安装，需要手动 apksigner 签名。"
    warn "生成签名文件："
    warn "  keytool -genkeypair -v -keystore vegsh-release.jks -alias vegsh \\"
    warn "    -keyalg RSA -keysize 2048 -validity 10000 \\"
    warn "    -storepass vegsh_release_store_2026 -keypass vegsh_release_store_2026"
    warn "签名产物："
    warn "  \$SDK/build-tools/<ver>/apksigner sign --ks vegsh-release.jks \\"
    warn "    --ks-pass pass:vegsh_release_store_2026 \\"
    warn "    --out app-release-signed.apk app-release-unsigned.apk"
  fi
  $GRADLE_RUN assembleRelease
  OUT="app/build/outputs/apk/release"
else
  $GRADLE_RUN assembleDebug
  OUT="app/build/outputs/apk/debug"
fi

echo
echo "===== 完成 ====="
if [ -d "$OUT" ]; then
  find "$OUT" -name '*.apk' -exec ls -lh {} \;
else
  die "未找到输出目录 $OUT，请检查上面的 Gradle 日志"
fi