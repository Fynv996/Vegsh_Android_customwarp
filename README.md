# Vegsh

**Vegsh** 是一款基于 Android 平台的自包含多协议 VPN 客户端（当前版本 `v1.2.3`，包名 `com.vegsh.vpn`），内置纯 Go 实现的 **WireGuard (`wireguard-go`) + AmneziaWG (AWG) + MASQUE (RFC 9484 CONNECT-IP over HTTP/3 & HTTP/2) + OpenVPN (`minivpn`) + `gVisor netstack`** 链式代理内核，无需依赖外部 VPN 客户端即可直接完成 **Cloudflare WARP 节点优选、多协议 WARP 直连、VPNGate 链式/直连** 以及 **Proton VPN 游客免邮箱注册 + 链式代理（WARP → Proton VPN）**。

- **项目主页**：https://github.com/xiaohang666999/Vegsh_Android
- **Release 下载**：https://github.com/xiaohang666999/Vegsh_Android/releases

---

## 核心特性

### 1. 三种 WARP 传输协议（主页一键切换）
- **WireGuard**：默认协议，使用 Curve25519 密钥与 Cloudflare WARP 3 字节 `reserved` 客户端标识。
- **AWG (AmneziaWG)**：面向 Cloudflare WARP 边缘兼容的混淆模式，每次握手前在同一 UDP 五元组上发送 QUIC 风格 CPS 协议特征伪装包（`I1`）及随机垃圾包（`Jc=3, Jmin=64, Jmax=128`），直接复用现有 WARP 账号与扫描节点。
- **MASQUE**：基于 RFC 9484 CONNECT-IP（ECDSA P-256 客户端证书 + 边缘公钥校验），优先使用 **HTTP/3 over QUIC**，UDP/QUIC 受限时自动回落 **HTTP/2 over TCP/443**。

### 2. 四种连接模式
- **WARP 直连（WireGuard / AWG / MASQUE）**：自动注册 Cloudflare WARP 账号与密钥，按所选传输协议建立隧道。
- **链式代理（WARP → VPNGate）**：第 1 跳建立用户态 WARP（支持 WireGuard / AWG / MASQUE）+ `gVisor netstack`，第 2 跳在隧道内部拨号连接 VPNGate OpenVPN 节点。
- **链式代理（WARP → Proton VPN 游客免费）**：第 1 跳建立 WARP `netstack`（支持 WireGuard / AWG / MASQUE），第 2 跳在隧道内部运行 Proton VPN WireGuard 节点。
- **VPNGate 直连（OpenVPN）**：支持直接连接任意 VPNGate 公共中继节点。

### 3. Proton VPN 游客注册与嵌入式人机验证
- **免邮箱本地注册**：内置 Ed25519 → X25519 密钥派生、WireGuard 会话证书签发与到期自动续签，自动经由 WARP 通道向 Proton 官方接口注册游客账号并拉取免费节点。
- **嵌入式人机验证（Code 9001）**：遇到 Proton 要求人机验证时，自动启动本地 WARP HTTP/CONNECT 代理并结合 AndroidX WebKit `ProxyController` 在应用内弹出官方 `verify.proton.me` 验证弹窗，验证通过后自动续传令牌完成注册。

### 4. 统一的「出口连接」页（VPNGate + Proton VPN）
- **分区折叠设计**：VPNGate 与 Proton VPN 各自拥有独立操作大框，默认折叠保持界面整洁；点击 **「刷新」** 后自动展开节点列表，支持按国家/地区筛选，并在家庭宽带节点 IP 右侧标注 **`家宽`**。
- **HTTPS Google 204 并发测速**：VPNGate 支持 20 并发执行真实 OpenVPN 握手 + `https://www.google.com/generate_204` 探测，通过节点按 RTT 自动置顶。
- **一键链式使用**：点击任意 VPNGate 或 Proton 节点的 **「链式使用」** 即可自动跳转首页并立即启动/无缝切换链式隧道。

### 5. Cloudflare WARP 双栈优选扫描、即时切换与定时巡检
- 内置真实 WireGuard Noise `IKpsk2` 握手包探测扫描器（IPv4 + IPv6 双栈），自动对 Cloudflare WARP 边缘网段进行并发测速与单 IP 唯一可用端口去重，支持并发 `https://www.google.com/generate_204` 实测过滤与列表顺序持久化；已连接状态下点击其他 WARP 节点可直接切换，无需手动断开重连。
- 连接后每 5 秒在隧道内探测一次 `https://www.google.com/generate_204`，异常时在通知栏提醒一次并提供 **「刷新并切换」** 按钮一键刷新并切换至可用节点。

### 6. 局域网代理共享、分应用代理与应用内更新
- **局域网代理共享（HTTP / SOCKS5）**：通过 `TunnelMux` 活动隧道复用器在单一端口同时提供 HTTP / HTTPS `CONNECT` 与 SOCKS5 代理，支持自定义端口并在已连接时热启停。
- **分应用代理（Per-App VPN）**：支持全局代理、白名单、黑名单三种模式，自动排除自身防止回环。
- **应用内更新**：首页与关于页支持检查 GitHub Releases 最新版本，在应用内直接下载 APK 并调起系统安装器完成覆盖更新。

---

## 系统架构

```text
Android App (Kotlin / Material 3)
  ├── UI Layer (连接 / WARP节点 / 出口连接 / 分应用 / 设置 / Proton 人机验证弹窗)
  ├── VegshVpnService (Android VpnService + Foreground Service + 非阻塞取消/状态轮询)
  └── NativeVpnCore (JNI Bridge)
         │
         ▼
libvegshcore.so (Go CGO Shared Library: arm64-v8a / armeabi-v7a)
  ├── engine.go           # WireGuard / AWG / MASQUE / OpenVPN / Proton 链式核心引擎
  ├── tunnel_mux.go       # 活动隧道 L3 四元组复用器与隧道内实时 Google 204 探测
  ├── lan_proxy.go        # 局域网共享单端口混合 HTTP / SOCKS5 代理服务器
  ├── masque.go           # Cloudflare WARP MASQUE 两步注册、H3 QUIC / H2 TCP CONNECT-IP 隧道与 204 探测
  ├── reserved_bind.go    # WireGuard Reserved 字节注入 + AmneziaWG (AWG) CPS 伪装包与垃圾包混淆 Bind
  ├── proton.go           # Proton 游客注册、人机验证解析、本地 WARP 网页代理与双重 WG 链路
  ├── vpngate_204.go      # 基于 netstack 的 HTTPS Google 204 探测与 20 并发测试器
  ├── vpngate_fetch.go    # 通过 WARP / 直连拉取与解析 VPNGate CSV 节点
  ├── warp_scanner.go     # WireGuard 握手探测、并发 Google 204 过滤与 WARP 节点双栈优选扫描
  ├── ovpn_parser.go      # .ovpn 配置解析器
  └── third_party/minivpn # 定制版纯 Go OpenVPN 内核（支持 P_DATA_V1/V2 协商、快速超时控制等）
```

---

## 从源码构建

### 环境要求
- **JDK**：17
- **Go**：1.25+
- **Android SDK**：API 34（`compileSdk = 34`, `targetSdk = 34`, `minSdk = 24`）
- **Android NDK**：r26+（用于交叉编译 CGO `.so` 动态库）
- **Gradle**：8.7+

### 1. 运行 Go 内核单元测试
```bash
cd core
go test -v ./...
```

### 2. 编译 Android 原生内核库 (`libvegshcore.so`)
```bash
export ANDROID_NDK_HOME=/path/to/android-sdk/ndk/26.3.11579264
cd core
bash build_android_libs.sh
```
编译产物将自动输出到：
- `app/src/main/jniLibs/arm64-v8a/libvegshcore.so`
- `app/src/main/jniLibs/armeabi-v7a/libvegshcore.so`

### 3. 构建 Android APK
在项目根目录配置 `local.properties`（指定 `sdk.dir`）：
```bash
# Debug 包
gradle assembleDebug

# Release 包（需在项目根目录放置 vegsh-release.jks）
gradle assembleRelease
```
构建完成的 APK 位于 `app/build/outputs/apk/release/app-release.apk`。

---

## 开源组件与致谢

本项目集成或参考了以下优秀开源项目与公共服务：
- [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT License)
- [AmneziaWG (AWG)](https://github.com/amnezia-vpn/amneziawg-go) (MIT License)
- [quic-go](https://github.com/quic-go/quic-go) & [connect-ip-go](https://github.com/Diniboy1123/connect-ip-go) (MIT License)
- [ooni/minivpn](https://github.com/ooni/minivpn) (GPL-3.0 License)
- [gVisor netstack](https://github.com/google/gvisor) (Apache-2.0 License)
- [uTLS](https://github.com/refraction-networking/utls) (BSD-3-Clause License)
- [OkHttp](https://github.com/square/okhttp) & [Gson](https://github.com/google/gson) (Apache-2.0 License)
- [AndroidX / AndroidX WebKit](https://developer.android.com/jetpack/androidx) & [Material Components for Android](https://github.com/material-components/material-components-android) (Apache-2.0 License)
- [VPN Gate Academic Experiment Project (University of Tsukuba)](https://www.vpngate.net)
- [Cloudflare WARP](https://one.one.one.one)
- [Proton VPN](https://protonvpn.com)

---

## 免责声明

> ⚠️ **使用本项目前，请务必完整阅读并理解以下全部条款。下载、编译、安装或使用本项目（包括其源码、APK 及衍生版本），即视为您已阅读、理解并同意本免责声明的全部内容。若您不同意本声明的任何条款，请立即停止使用并删除本项目。**

### 1. 仅供学习与研究使用

本项目（Vegsh）仅供个人学习、研究、交流和技术验证使用，不构成任何形式的商业服务、产品保证或专业建议。项目作者不鼓励、不支持任何违法、违规或违反第三方服务条款的使用行为。

### 2. 合法合规使用

- 您必须确保在**您所在国家/地区法律法规、当地网络管理规定以及您所接入网络的运营商/组织政策允许**的前提下使用本项目。
- 在某些国家和地区，未经许可使用 VPN、代理或跨境网络工具可能受到法律限制或禁止。**使用本项目所产生的一切法律后果，由使用者自行承担，项目作者不承担任何责任。**
- 您不得利用本项目从事任何违法活动，包括但不限于：侵犯他人隐私、窃取数据、网络攻击、传播恶意软件、诈骗、侵权、绕过合法网络监管以从事违法活动等。
- 如您位于受限制地区或不确定自己的使用是否合法，请先咨询当地法律专业人士。

### 3. 第三方服务与商标声明

- 本项目集成了或调用了 Cloudflare WARP、VPNGate（University of Tsukuba）、Proton VPN、WireGuard、OpenVPN 等第三方服务与开源组件。**本项目与 Cloudflare、Proton、University of Tsukuba 及其他第三方服务提供方之间不存在任何隶属、授权、赞助、合作或背书关系。**
- 所有第三方名称、商标、服务标识均归其各自权利方所有。本项目仅以技术兼容方式调用其公开接口/协议，不拥有、不控制、不运营任何第三方服务器、节点或服务。
- 第三方服务的可用性、稳定性、政策、价格、免费额度、节点列表及接口均可能随时变更、限制或终止，项目作者对此不作任何保证。

### 4. 账号注册与服务条款风险

- 本项目包含自动注册 Cloudflare WARP 账号、自动注册 Proton VPN 游客账号等功能。此类自动化注册、密钥生成、节点优选及链式代理行为，**可能违反相关服务提供方的服务条款（ToS）、使用政策或反滥用规则**。
- 因此，使用过程中可能出现账号被封禁、服务被限制、IP 被屏蔽、接口被关闭、验证流程变更导致功能失效等情况，**相关风险由使用者自行承担**。
- 请勿使用本项目批量注册账号、滥用免费额度、绕过人机验证或进行任何自动化滥用行为。遇到人机验证时，请由您本人手动完成。

### 5. 网络、隐私与安全风险提示

- 使用 VPN/代理意味着您的网络流量将经由第三方节点（WARP 边缘节点、VPNGate 中继节点、Proton VPN 节点等）转发。**项目作者无法控制第三方节点的日志记录、流量处理、速度、稳定性与安全性**，也无法保证您的流量不被记录、分析或干扰。
- 免费公共节点（尤其 VPNGate 公共中继）的安全性、速度和隐私保护水平不可控，**切勿通过本项目传输密码、支付信息、个人身份信息等敏感数据**，或访问您不信任的网站/服务。
- 本项目不收集、不上传、不存储您的个人数据至作者服务器（除为实现功能所必需的、经您主动触发的第三方接口请求外），但**网络传输本身存在被监听、劫持、篡改的风险**，请使用者自行评估并采取额外安全措施（如 HTTPS、端到端加密、双重验证等）。
- 本项目不保证任何节点在任何时间、任何地区的可用性、速度或连通性。

### 6. 不提供保证与责任限制

- 本项目按「**现状（AS IS）**」提供，不附带任何明示或默示的保证，包括但不限于对适销性、特定用途适用性、不侵权性的保证。
- 在任何情况下，项目作者、贡献者、维护者均不对因使用或无法使用本项目（包括但不限于数据丢失、设备损坏、网络中断、账号封禁、法律纠纷、经济损失、间接或后果性损失）而产生的任何直接或间接损失承担责任。
- 您对自己的设备、数据、网络环境及使用行为负责，建议使用前自行备份重要数据。

### 7. 开源许可

- 本项目源代码遵循 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 开源协议发布（详见仓库根目录 `LICENSE` 文件），其中集成的第三方组件遵循其各自的开源许可（如 MIT、Apache-2.0、GPL-3.0、BSD 等，详见上文「开源组件与致谢」）。
- 您对本项目的修改、分发与使用应遵守 GPL-3.0 及相关开源许可的条款。

### 8. 其他

- 本免责声明可能随项目更新而修订，修订后将在 README 中同步更新。继续使用即视为接受修订后的版本。
- 本项目不对任何因第三方服务变更、政策调整或法律环境变化导致的功能失效承担责任。
- 如您是未成年人，请在监护人指导下使用，并遵守当地法律法规及学校/组织网络规定。

**再次提醒：请合法、合规、理性使用本项目。您对自己的使用行为负全部责任。**

---

### Disclaimer (English)

> This project is provided for educational and research purposes only. By downloading, building, installing, or using this project, you acknowledge that you have read and agree to this disclaimer. You are solely responsible for ensuring your use complies with all applicable local laws, regulations, and the Terms of Service of any third-party providers (Cloudflare, Proton VPN, VPNGate, etc.). This project is not affiliated with, endorsed by, or sponsored by any third-party service provider. Automated account registration and proxy chaining may violate third-party Terms of Service and may result in account suspension or service termination. Traffic routed through third-party nodes is subject to those providers' logging and privacy policies, which the author cannot control. This software is provided "AS IS" without warranty of any kind. The author shall not be liable for any damages arising from its use. Use at your own risk.

