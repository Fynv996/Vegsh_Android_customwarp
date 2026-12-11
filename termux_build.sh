#!/data/data/com.termux/files/usr/bin/bash
# ============================================================
# Vegsh_Android 纯 Termux 打包脚本（含自定义节点二改版）
#
# 为什么不用 Gradle/AGP：
#   AGP 内置的 aapt2 是 x86_64 ELF 二进制（已核实 ELF 机器码 0x3e），
#   arm64 手机上无法执行。Termux 仓库提供的是 arm64 原生版：
#     - aapt 包  -> /usr/bin/aapt、/usr/bin/zipalign（注意：不含 aapt2）
#     - aapt2 包 -> /usr/bin/aapt2（独立包，必须单独装）
#   所以必须绕过 AGP，手工走：
#     aapt2 -> javac(R) -> 生成Binding -> javac(Binding) -> kotlinc -> d8 -> zip -> zipalign -> apksigner
#
# 用法：
#   bash termux_build.sh                # 完整构建（只编 arm64-v8a）
#   bash termux_build.sh --with-v7a     # 同时编 armeabi-v7a（需 pkg install ndk-multilib）
#   bash termux_build.sh --skip-so      # 已有 .so，跳过 Go 编译
#   bash termux_build.sh --skip-deps    # 依赖 jar 已缓存，跳过下载
# ============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

G=$'\033[0;32m'; R=$'\033[0;31m'; Y=$'\033[0;33m'; N=$'\033[0m'
ok(){   printf '%s[OK]%s %s\n'  "$G" "$N" "$*"; }
info(){ printf '     %s\n' "$*"; }
warn(){ printf '%s[!]%s %s\n'  "$Y" "$N" "$*"; }
die(){  printf '%s[X]%s %s\n'  "$R" "$N" "$*"; exit 1; }

SKIP_SO=0; SKIP_DEPS=0; WITH_V7A=0
for a in "$@"; do
  case "$a" in
    --skip-so)   SKIP_SO=1 ;;
    --skip-deps) SKIP_DEPS=1 ;;
    --with-v7a)  WITH_V7A=1 ;;
    *) die "未知参数: $a（可用：--skip-so --skip-deps --with-v7a）" ;;
  esac
done

APP=app
SRC=$APP/src/main
B=$ROOT/build/termux

# ---------- 0. 依赖检查 ----------
echo "===== 0. 检查 Termux 依赖 ====="
MISS=""
need(){ command -v "$1" >/dev/null 2>&1 || MISS="$MISS $2"; }
need java      openjdk-17
need javac     openjdk-17
need keytool   openjdk-17
need kotlinc   kotlin
need aapt2     aapt2
need d8        d8
need apksigner apksigner
need zip       zip
need unzip     unzip
need curl      curl
need python3   python
[ "$SKIP_SO" = 1 ] || need go golang

if [ -n "$MISS" ]; then
  die "缺少依赖:$MISS

安装命令：
  pkg update && pkg install$MISS

注意：aapt2 与 aapt 是两个不同的包。
  aapt  提供 aapt + zipalign
  aapt2 只提供 aapt2（aapt2 compile/link 必须用它）"
fi
ok "依赖齐全"

HAS_ZIPALIGN=0
if command -v zipalign >/dev/null 2>&1; then
  HAS_ZIPALIGN=1; ok "zipalign 可用"
else
  warn "无 zipalign（pkg install aapt），继续但可能影响对齐"
fi

# ---------- 版本号（从 build.gradle.kts 读取，避免硬编码漂移）----------
VCODE=$(sed -n 's/.*versionCode *= *\([0-9]\+\).*/\1/p' $APP/build.gradle.kts | head -1)
VNAME=$(sed -n 's/.*versionName *= *"\([^"]*\)".*/\1/p' $APP/build.gradle.kts | head -1)
MINSDK=$(sed -n 's/.*minSdk *= *\([0-9]\+\).*/\1/p' $APP/build.gradle.kts | head -1)
TARGETSDK=$(sed -n 's/.*targetSdk *= *\([0-9]\+\).*/\1/p' $APP/build.gradle.kts | head -1)
VCODE=${VCODE:-24}; VNAME=${VNAME:-1.2.3}; MINSDK=${MINSDK:-24}; TARGETSDK=${TARGETSDK:-34}
info "versionCode=$VCODE versionName=$VNAME minSdk=$MINSDK targetSdk=$TARGETSDK"

# ---------- 1. android.jar ----------
echo; echo "===== 1. 准备 android.jar (API $TARGETSDK) ====="
SDK_DIR="$HOME/android-sdk"
AJAR="$SDK_DIR/platforms/android-$TARGETSDK/android.jar"
if [ -f "$AJAR" ]; then
  ok "已存在: $AJAR"
else
  mkdir -p "$SDK_DIR/platforms/android-$TARGETSDK"
  # platform 包的 zip 文件名带 -extN_rNN 后缀（如 platform-34-ext7_r03.zip），
  # 不是简单的 platform-34_r03.zip。从 Google 官方清单里查真实文件名，避免再次 404。
  ZIPNAME=""
  REPO="$SDK_DIR/repository2-3.xml"
  if [ ! -f "$REPO" ] || [ "$(find "$REPO" -mtime +7 2>/dev/null)" != "" ]; then
    info "获取官方组件清单…"
    curl -sL --max-time 120 -o "$REPO" \
      "https://dl.google.com/android/repository/repository2-3.xml" || warn "清单下载失败"
  fi
  if [ -s "$REPO" ]; then
    ZIPNAME=$(python3 - "$REPO" "platforms;android-$TARGETSDK" <<'PYREPO'
import io, re, sys
xml, want = sys.argv[1], sys.argv[2]
s = io.open(xml, encoding='utf-8', errors='replace').read()
for b in s.split('<remotePackage '):
    m = re.match(r'path="([^"]+)"', b)
    if not m or m.group(1) != want:
        continue
    urls = [u for u in re.findall(r'<url>([^<]+)</url>', b) if u.endswith('.zip')]
    if urls:
        print(urls[0])
    break
PYREPO
)
  fi
  # 清单拿不到时退回已知可用文件名
  [ -n "$ZIPNAME" ] || ZIPNAME="platform-$TARGETSDK-ext7_r03.zip"
  info "组件包: $ZIPNAME"
  Z="$SDK_DIR/$ZIPNAME"
  if [ ! -f "$Z" ]; then
    info "下载 $(basename "$ZIPNAME")（约 63MB）…"
    curl -L --fail --progress-bar -o "$Z" \
      "https://dl.google.com/android/repository/$ZIPNAME" \
      || die "下载失败。可手动下载后放到：$Z"
  fi
  info "解压…"
  rm -rf "$SDK_DIR/tmp"; mkdir -p "$SDK_DIR/tmp"
  unzip -o -q "$Z" -d "$SDK_DIR/tmp" || die "解压失败，压缩包可能不完整（删掉 $Z 重试）"
  J=$(find "$SDK_DIR/tmp" -name android.jar | head -1)
  [ -n "$J" ] || die "包内没有 android.jar"
  cp "$J" "$AJAR"; rm -rf "$SDK_DIR/tmp"
  ok "android.jar 就绪"
fi

# ---------- 2. Go 内核 ----------
echo; echo "===== 2. 编译 Go 内核 ====="
# 必须是绝对路径：下面 go build 在 ( cd core && ... ) 子 shell 里执行，
# 若用相对路径 $SRC/jniLibs 会变成 core/app/src/main/jniLibs，产物写到错误位置。
JNI=$ROOT/$SRC/jniLibs
ABIS="arm64-v8a"
[ "$WITH_V7A" = 1 ] && ABIS="arm64-v8a armeabi-v7a"

if [ "$SKIP_SO" = 1 ]; then
  warn "跳过 Go 编译（--skip-so）"
  for abi in $ABIS; do
    [ -f "$JNI/$abi/libvegshcore.so" ] || die "缺少 $JNI/$abi/libvegshcore.so"
  done
else
  # Termux 的 clang 默认 target 就是 aarch64-linux-android，可直接产 Android .so。
  # 必须显式给 CC，否则 Go 会去找 aarch64-linux-android-gcc（Termux 没有这个二进制）。
  for abi in $ABIS; do
    mkdir -p "$JNI/$abi"
    OUT="$JNI/$abi/libvegshcore.so"
    case "$abi" in
      arm64-v8a)
        info "arm64-v8a …"
        ( cd core && CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC=clang \
            go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o "$OUT" . ) \
            || die "arm64 内核编译失败"
        ;;
      armeabi-v7a)
        info "armeabi-v7a …（需要 pkg install ndk-multilib）"
        ( cd core && CGO_ENABLED=1 GOOS=android GOARCH=arm GOARM=7 \
            CC="clang --target=armv7a-linux-androideabi$MINSDK" \
            go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o "$OUT" . ) \
            || die "armv7 内核编译失败（多半是缺 ndk-multilib）"
        ;;
    esac
    rm -f "${OUT%.so}.h"
    ok "$abi 完成"
  done
fi
for abi in $ABIS; do ls -lh "$JNI/$abi/libvegshcore.so"; done

# ---------- 3. 依赖 jar ----------
echo; echo "===== 3. 准备依赖 jar ====="
LIBS=$B/libs
mkdir -p "$LIBS"
GMAVEN="https://dl.google.com/dl/android/maven2"
CMAVEN="https://repo1.maven.org/maven2"

fetch(){
  local repo="$1" gp="$2" art="$3" ver="$4"
  local jar="$LIBS/$art-$ver.jar"
  if [ -f "$jar" ]; then return 0; fi
  if [ "$SKIP_DEPS" = 1 ]; then warn "缓存缺失且指定了 --skip-deps: $art-$ver"; return 0; fi
  local base="$CMAVEN"; [ "$repo" = google ] && base="$GMAVEN"
  local tmp="$LIBS/.tmp_$art"
  if curl -sfL --max-time 180 -o "$tmp.aar" "$base/$gp/$art/$ver/$art-$ver.aar"; then
    rm -rf "$LIBS/.x_$art"
    if unzip -o -q "$tmp.aar" classes.jar -d "$LIBS/.x_$art" 2>/dev/null; then
      mv "$LIBS/.x_$art/classes.jar" "$jar"
    else
      warn "$art aar 内无 classes.jar"
    fi
    rm -rf "$tmp.aar" "$LIBS/.x_$art"
  elif curl -sfL --max-time 180 -o "$jar" "$base/$gp/$art/$ver/$art-$ver.jar"; then
    :
  else
    rm -f "$jar"
    warn "拉取失败: $gp:$art:$ver"
  fi
}
g(){ fetch google  "$1" "$2" "$3"; }
c(){ fetch central "$1" "$2" "$3"; }

info "Google Maven 依赖…"
g androidx/core              core                     1.13.1
g androidx/core              core-ktx                 1.13.1
g androidx/appcompat         appcompat                1.7.0
g androidx/recyclerview      recyclerview             1.3.2
g androidx/constraintlayout  constraintlayout         2.1.4
g androidx/annotation        annotation               1.8.0
g androidx/lifecycle         lifecycle-runtime        2.8.4
g androidx/lifecycle         lifecycle-runtime-ktx    2.8.4
g androidx/lifecycle         lifecycle-common         2.8.4
g androidx/lifecycle         lifecycle-viewmodel      2.8.4
g androidx/lifecycle         lifecycle-viewmodel-ktx  2.8.4
g androidx/activity          activity                 1.9.0
g androidx/fragment          fragment                 1.8.0
g androidx/savedstate        savedstate               1.2.1
g androidx/webkit            webkit                   1.11.0
g com/google/android/material material                1.12.0

info "Maven Central 依赖…"
c com/google/code/gson          gson                       2.11.0
c com/squareup/okhttp3          okhttp                     4.12.0
c com/squareup/okio             okio                       3.6.0
c javax/inject                  javax.inject               1
c org/jetbrains/kotlin           kotlin-stdlib              1.9.24
c org/jetbrains/annotations      annotations                23.0.0
c org/jetbrains/kotlinx         kotlinx-coroutines-core    1.8.1
c org/jetbrains/kotlinx         kotlinx-coroutines-android 1.8.1

JAR_COUNT=$(ls "$LIBS"/*.jar 2>/dev/null | wc -l)
ok "jar 数量: $JAR_COUNT"
[ "$JAR_COUNT" -ge 20 ] || warn "jar 数量偏少（预期 24 个），检查网络后重试"

# ---------- 4. aapt2 资源 ----------
echo; echo "===== 4. 编译资源 (aapt2) ====="
# 注意：不能 rm -rf "$B"，libs/ 里是第 3 节下载好的依赖 jar
rm -rf "$B/res" "$B/gen" "$B/obj" "$B/dex" "$B/apk" "$B/src"
mkdir -p "$B/res" "$B/gen" "$B/obj" "$B/dex" "$B/apk" "$B/src" "$LIBS"
RAW_MANIFEST=$SRC/AndroidManifest.xml
MANIFEST=$B/AndroidManifest.xml

# 本项目用 AGP 的 namespace 而非 manifest 的 package 属性（源码 manifest 里没有 package=），
# 而 aapt2 link 必须有包名，所以这里读 namespace 再注入到临时 manifest。
PKG=$(sed -n 's/.*namespace *= *"\([^"]*\)".*/\1/p' $APP/build.gradle.kts | head -1)
[ -n "$PKG" ] || PKG=$(grep -o 'package="[^"]*"' "$RAW_MANIFEST" | head -1 | sed 's/package="//;s/"//')
[ -n "$PKG" ] || die "无法解析 package / namespace"
info "package: $PKG"

# 复制一份并注入 package 属性（原文件不改动）
python3 - "$RAW_MANIFEST" "$MANIFEST" "$PKG" <<'PYMANIFEST'
import io, re, sys
src, dst, pkg = sys.argv[1], sys.argv[2], sys.argv[3]
s = io.open(src, encoding='utf-8').read()
if not re.search(r'<manifest\b[^>]*\bpackage\s*=', s):
    s = re.sub(r'<manifest\b', '<manifest package="%s"' % pkg, s, count=1)
io.open(dst, 'w', encoding='utf-8').write(s)
PYMANIFEST
[ -f "$MANIFEST" ] || die "临时 manifest 生成失败"
grep -q "package=\"$PKG\"" "$MANIFEST" || die "临时 manifest 未注入 package"
ok "manifest 已注入 package"

info "aapt2 compile …"
aapt2 compile --dir "$SRC/res" -o "$B/res/res.zip" || die "aapt2 compile 失败"

info "aapt2 link …"
aapt2 link \
  -o "$B/apk/base.apk" \
  -I "$AJAR" \
  --manifest "$MANIFEST" \
  --java "$B/gen" \
  --min-sdk-version "$MINSDK" \
  --target-sdk-version "$TARGETSDK" \
  --version-code "$VCODE" \
  --version-name "$VNAME" \
  --auto-add-overlay \
  "$B/res/res.zip" \
  || die "aapt2 link 失败"

R_JAVA=$(find "$B/gen" -name R.java | head -1)
[ -n "$R_JAVA" ] || die "R.java 未生成"
ok "R.java 已生成: ${R_JAVA#$B/}"

# ---------- 5. 先编译 R.java（关键顺序）----------
echo; echo "===== 5. 编译 R.java ====="
# 必须先编译 R：下一步生成的 Binding.java 与 Kotlin 源码都引用 R 的 class 文件
javac -nowarn -source 17 -target 17 -encoding UTF-8 \
  -classpath "$AJAR" -d "$B/obj" $(find "$B/gen" -name '*.java') \
  || die "R.java 编译失败"
ok "R 类编译完成"

# ---------- 6. 生成 ViewBinding 类 ----------
echo; echo "===== 6. 生成 ViewBinding 类 ====="
python3 - "$ROOT" "$B" "$PKG" <<'PYEOF'
import os, re, sys, xml.etree.ElementTree as ET
root, B, pkg = sys.argv[1], sys.argv[2], sys.argv[3]
resdir = os.path.join(root, 'app/src/main/res/layout')
outdir = os.path.join(B, 'src')
os.makedirs(outdir, exist_ok=True)
AND = '{http://schemas.android.com/apk/res/android}'
MAP = {
 'TextView':'android.widget.TextView','Button':'android.widget.Button',
 'EditText':'android.widget.EditText','ImageView':'android.widget.ImageView',
 'ImageButton':'android.widget.ImageButton','Switch':'android.widget.Switch',
 'CheckBox':'android.widget.CheckBox','RadioButton':'android.widget.RadioButton',
 'ProgressBar':'android.widget.ProgressBar','Spinner':'android.widget.Spinner',
 'LinearLayout':'android.widget.LinearLayout','FrameLayout':'android.widget.FrameLayout',
 'RelativeLayout':'android.widget.RelativeLayout','ScrollView':'android.widget.ScrollView',
 'HorizontalScrollView':'android.widget.HorizontalScrollView',
 'View':'android.view.View','WebView':'android.webkit.WebView',
 'RecyclerView':'androidx.recyclerview.widget.RecyclerView',
 'NestedScrollView':'androidx.core.widget.NestedScrollView',
 'ConstraintLayout':'androidx.constraintlayout.widget.ConstraintLayout',
 'MaterialButton':'com.google.android.material.button.MaterialButton',
 'MaterialToolbar':'com.google.android.material.appbar.MaterialToolbar',
 'MaterialCardView':'com.google.android.material.card.MaterialCardView',
 'MaterialSwitch':'com.google.android.material.materialswitch.MaterialSwitch',
 'MaterialCheckBox':'com.google.android.material.checkbox.MaterialCheckBox',
 'MaterialRadioButton':'com.google.android.material.radiobutton.MaterialRadioButton',
 'MaterialButtonToggleGroup':'com.google.android.material.button.MaterialButtonToggleGroup',
 'TextInputLayout':'com.google.android.material.textfield.TextInputLayout',
 'TextInputEditText':'com.google.android.material.textfield.TextInputEditText',
 'ChipGroup':'com.google.android.material.chip.ChipGroup',
 'Chip':'com.google.android.material.chip.Chip',
 'BottomNavigationView':'com.google.android.material.bottomnavigation.BottomNavigationView',
 'LinearProgressIndicator':'com.google.android.material.progressindicator.LinearProgressIndicator',
 'RadioGroup':'android.widget.RadioGroup',
}
def cls_of(tag):
    simple = tag.split('.')[-1]
    if simple in MAP: return MAP[simple]
    if tag.startswith(('com.google.android.material', 'androidx.', 'android.')): return tag
    return 'android.view.View'
def camel(s):
    return ''.join(p[:1].upper() + p[1:] for p in re.split(r'[_]+', s) if p)
count = 0
pkgdir = os.path.join(outdir, pkg.replace('.', '/'), 'databinding')
os.makedirs(pkgdir, exist_ok=True)
for fn in sorted(os.listdir(resdir)):
    if not fn.endswith('.xml'): continue
    try: tree = ET.parse(os.path.join(resdir, fn))
    except Exception: continue
    ids = []
    for el in tree.iter():
        aid = el.attrib.get(AND + 'id', '')
        if not aid.startswith('@+id/'): continue
        ids.append((aid[5:], cls_of(el.tag)))
    if not ids: continue
    lay = fn[:-4]
    cls = camel(lay) + 'Binding'
    L = ['package %s.databinding;' % pkg, '',
         'import android.view.LayoutInflater;', 'import android.view.View;',
         'import android.view.ViewGroup;', '',
         'public final class %s {' % cls, '    private final View root;']
    for n, t in ids: L.append('    public final %s %s;' % (t, n))
    L += ['', '    private %s(View root) {' % cls, '        this.root = root;']
    for n, t in ids:
        L.append('        this.%s = (%s) root.findViewById(%s.R.id.%s);' % (n, t, pkg, n))
    L += ['    }', '    public View getRoot() { return root; }', '',
          '    public static %s inflate(LayoutInflater inflater) {' % cls,
          '        return new %s(inflater.inflate(%s.R.layout.%s, null));' % (cls, pkg, lay),
          '    }', '',
          '    public static %s inflate(LayoutInflater inflater, ViewGroup parent) {' % cls,
          '        return new %s(inflater.inflate(%s.R.layout.%s, parent, false));' % (cls, pkg, lay),
          '    }', '',
          '    public static %s bind(View view) {' % cls,
          '        return new %s(view);' % cls, '    }', '}', '']
    open(os.path.join(pkgdir, cls + '.java'), 'w').write('\n'.join(L))
    count += 1
print('     生成 %d 个 Binding 类' % count)
PYEOF
ok "ViewBinding 类已生成"

# ---------- 7. 编译 Binding.java ----------
echo; echo "===== 7. 编译 Binding.java ====="
BINDER_SRC=$(find "$B/src" -name '*Binding.java' 2>/dev/null || true)
if [ -n "$BINDER_SRC" ]; then
  # shellcheck disable=SC2086
  javac -nowarn -source 17 -target 17 -encoding UTF-8 \
    -classpath "$AJAR:$B/obj" -d "$B/obj" $BINDER_SRC \
    || die "Binding 编译失败"
  ok "Binding 编译完成"
else
  warn "没有生成 Binding 类"
fi

# ---------- 8. 编译 Kotlin ----------
echo; echo "===== 8. 编译 Kotlin ====="
CP="$AJAR:$B/obj"
for j in "$LIBS"/*.jar; do CP="$CP:$j"; done
find "$SRC/java" -name '*.kt' > "$B/kt.list"
info "kotlinc ($(wc -l < "$B/kt.list") 个文件)…"
kotlinc -nowarn -no-stdlib -jvm-target 17 \
  -classpath "$CP" -d "$B/obj" @"$B/kt.list" \
  || die "Kotlin 编译失败"
ok "Kotlin -> class 完成"

# ---------- 9. d8 ----------
echo; echo "===== 9. d8 生成 dex ====="
( cd "$B/obj" && zip -q -r "$B/classes.jar" . )
rm -rf "$B/dex"; mkdir -p "$B/dex"
# 关键：依赖库 class 必须一起进 dex，否则运行期 NoClassDefFoundError
DEX_INPUT="$B/classes.jar"
for f in "$LIBS"/*.jar; do DEX_INPUT="$DEX_INPUT $f"; done
info "d8（含全部依赖 jar，自动 multidex）…"
# shellcheck disable=SC2086
d8 --min-api "$MINSDK" --output "$B/dex" --lib "$AJAR" $DEX_INPUT \
   || die "d8 失败"
DEX_COUNT=$(ls "$B/dex"/*.dex 2>/dev/null | wc -l)
[ "$DEX_COUNT" -ge 1 ] || die "classes.dex 未生成"
ok "生成 $DEX_COUNT 个 dex，合计 $(du -ch "$B"/dex/*.dex | tail -1 | cut -f1)"

# ---------- 10. 组装 APK ----------
echo; echo "===== 10. 组装 APK ====="
W=$B/apk/work; rm -rf "$W"; mkdir -p "$W"
( cd "$W" && unzip -q "$B/apk/base.apk" )
cp "$B"/dex/*.dex "$W/"
for abi in $ABIS; do
  mkdir -p "$W/lib/$abi"
  cp "$JNI/$abi/libvegshcore.so" "$W/lib/$abi/"
done
# resources.arsc 必须不压缩存储（Android 11+ 要求），.so 也按不压缩处理
rm -f "$B/apk/unsigned.apk"
( cd "$W" && zip -q -r -X "$B/apk/unsigned.apk" . -x 'resources.arsc' 'lib/*' )
( cd "$W" && zip -q -X -0 "$B/apk/unsigned.apk" resources.arsc )
if [ -d "$W/lib" ]; then
  ( cd "$W" && find lib -name '*.so' -type f > /tmp/solist.txt && zip -q -X -0 "$B/apk/unsigned.apk" -@ < /tmp/solist.txt )
fi
ok "APK 打包完成（含 .so，resources.arsc 未压缩）"

if [ "$HAS_ZIPALIGN" = 1 ]; then
  zipalign -f -p 4 "$B/apk/unsigned.apk" "$B/apk/aligned.apk" && ok "zipalign 完成" \
    || { warn "zipalign 失败，使用未对齐包"; cp "$B/apk/unsigned.apk" "$B/apk/aligned.apk"; }
else
  cp "$B/apk/unsigned.apk" "$B/apk/aligned.apk"
fi

# ---------- 11. 签名 ----------
echo; echo "===== 11. 签名 ====="
KS=$ROOT/vegsh-release.jks
if [ ! -f "$KS" ]; then
  info "生成签名库 vegsh-release.jks …"
  keytool -genkeypair -keystore "$KS" -storetype JKS -alias vegsh \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass vegsh_release_store_2026 \
    -keypass vegsh_release_store_2026 \
    -dname "CN=Vegsh,OU=Dev,O=Vegsh,L=NA,ST=NA,C=CN" >/dev/null 2>&1 \
    || die "keytool 失败"
  ok "签名库已生成"
fi

OUT=$ROOT/app/build/outputs/apk/termux/vegsh-customwarp.apk
mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
apksigner sign --ks "$KS" --ks-key-alias vegsh \
  --ks-pass pass:vegsh_release_store_2026 \
  --key-pass pass:vegsh_release_store_2026 \
  --min-sdk-version "$MINSDK" \
  --v1-signing-enabled true --v2-signing-enabled true \
  --out "$OUT" "$B/apk/aligned.apk" \
  || die "签名失败"

echo
echo "===== 完成 ====="
ls -lh "$OUT"
apksigner verify --min-sdk-version "$MINSDK" "$OUT" && ok "签名校验通过" || warn "签名校验异常"
echo
echo "安装：termux-open \"$OUT\""
echo "或用文件管理器打开 app/build/outputs/apk/termux/ 点击安装"