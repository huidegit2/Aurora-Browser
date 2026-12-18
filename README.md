<div align="center">

<img src="ICON_256.PNG" alt="Aurora Browser Logo" width="96" height="96" />

# 极光浏览器 Aurora

**为飞牛 fnOS 打造的原生网页代理浏览器 FPK 应用**

无需 Docker、无需远程桌面，由 NAS 提供代理转发，在访问设备的浏览器中直接流畅渲染。

[![Release](https://img.shields.io/github/v/release/huidegit2/Aurora-Browser?style=flat-square&color=2563eb&label=最新版本)](https://github.com/huidegit2/Aurora-Browser/releases/latest)
[![Platform](https://img.shields.io/badge/fnOS-ARM64%20%7C%20x86__64-0ea5e9?style=flat-square)](#下载与安装)
[![Runtime](https://img.shields.io/badge/原生%20FPK-内置%20Node.js-10b981?style=flat-square)](#核心特性)
[![License](https://img.shields.io/github/license/huidegit2/Aurora-Browser?style=flat-square&color=64748b&label=许可证)](LICENSE)

[下载正式版本](https://github.com/huidegit2/Aurora-Browser/releases/latest) · [界面预览](#界面预览) · [更新日志](CHANGELOG.md) · [连接与排障](docs/TROUBLESHOOTING.md) · [开发与发布](docs/DEVELOPMENT.md) · [实施记录](IMPLEMENTATION-NOTES.md)

</div>

---

## 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/home-light.png" alt="极光浏览器 浅色主题新标签页" />
      <br />
      <sub><b>浅色主题新标签页</b> · Microsoft Edge (Fluent 2) 风格起始页、农历时钟与居中快捷瓷贴</sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/home-dark.png" alt="极光浏览器 深色主题与收藏夹侧边栏" />
      <br />
      <sub><b>深色主题与收藏夹侧边栏</b> · 支持实时搜索、分组归类、书签编辑与必应每日一图壁纸</sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <img src="assets/screenshots/browsing-scramjet.png" alt="Microsoft Edge 双栏设置与 ACME 证书中心" />
      <br />
      <sub><b>双栏设置与 ACME 证书中心</b> · 内置 Let's Encrypt DNS-01 自动申请续期、飞牛系统证书探测与 Scramjet内核热切换</sub>
    </td>
  </tr>
</table>

---

## 核心特性

| 维度 | 特性说明 |
| --- | --- |
| **双内核代理** | 默认启用 **Scramjet内核**（Service Worker + Wisp）提供高兼容性代理，并内置**轻量基础代理**作为回退与内网访问方案；全链路加固新窗口拦截，避免弹窗逃逸至宿主浏览器 |
| **原生轻量部署** | 内置独立 Node.js 运行时（约 49 MB），零 Docker 依赖，单包支持 **ARM64** 与 **x86_64** 架构；支持飞牛原生安装/配置向导自定义 HTTP / HTTPS 端口 |
| **Edge 风格现代体验** | 基于 **Microsoft Edge (Fluent 2)** 风格重构一体化顶栏、收藏夹/历史侧边栏、双栏设置中心与简洁起始页；支持**自定义首页与起始页模块开关**、标签页旋转加载动画、**固定标签页**、单标签切换内核、后台休眠与**会话持久化恢复**、书签在线编辑与 **HTML / JSON 导入导出**、一键复制链接与**手机扫码接力二维码**、手机端双行底栏适配、浅色 / 深色主题与**必应每日 8 天壁纸切换 / 纯色 / 图片壁纸** |
| **飞牛原生下载管理** | 深度适配 fnOS `data-share`（默认 `aurora/downloads`）与应用授权目录，隔离私密配置与用户文件；Edge 风格弹出式下载浮窗支持 SSE 实时进度、搜索过滤、取消/重试与取回本地，Scramjet内核与轻量代理均自动接管网页下载（含 GitHub Releases 大文件直存 NAS） |
| **搜索与标识** | 内置 4 大搜索引擎 + **一键添加热门引擎** + 粘贴搜索页网址自动识别添加，内置 `g / b / gh / bili / zh / yt / wiki` **快捷搜索词**；支持桌面 / 移动 **User-Agent 切换** |
| **强制访问鉴权** | 首次使用强制设置 ≥ 6 位访问密码，`scrypt` 随机盐哈希存储，支持防爆破限流、修改密码自动轮换会话与退出登录 |
| **完整 HTTPS 证书中心** | 内置 **ACME (DNS-01)** 自动申请与 30 天自动续期（支持 Cloudflare / 阿里云 DNS / 腾讯云 DNSPod）、**飞牛系统证书自动探测**、**网页热导入自定义证书**、SNI 多源热切换与本机根 CA，免装 CA 即可在局域网与 Android 飞牛 App 运行 Scramjet内核 |

> **边界说明**：网页仍由访问设备的浏览器渲染，部分站点的登录、视频、验证码、弹窗和存储能力可能受代理及客户端安全策略影响，不承诺与完整桌面浏览器完全等同的站点兼容性。

---

## 下载与安装

### 方式一：直接下载 FPK 安装包

正式安装包与发布说明见 [**GitHub Releases**](https://github.com/huidegit2/Aurora-Browser/releases/latest)：

| NAS 架构 | 下载地址（始终指向最新正式版） |
| --- | --- |
| **x86_64** | [com.aurora.app-x86_64.fpk](https://github.com/huidegit2/Aurora-Browser/releases/latest/download/com.aurora.app-x86_64.fpk) |
| **ARM64** | [com.aurora.app-arm64.fpk](https://github.com/huidegit2/Aurora-Browser/releases/latest/download/com.aurora.app-arm64.fpk) |

1. 按 NAS 的 CPU 架构下载对应 `.fpk` 安装包，在 **fnOS 应用中心 → 手动安装** 中完成安装（安装向导默认端口 HTTP `18920` / HTTPS `18921`，可按需自定义，安装后亦可随时在「应用中心 → 极光浏览器 → 配置」中修改并自动同步桌面图标）。
2. 启动应用后，通过 fnOS 桌面入口打开极光浏览器。
3. 首次打开时，按弹窗提示设置至少 6 位访问密码并确认解锁。
4. 若浏览器提示证书不受信任，请参考下方 [首次连接与证书](#首次连接与证书) 完成配置，并通过菜单中的 **连接自检** 确认内核状态。

### 方式二：通过 FnDepot V2 应用源订阅

仓库通过 [fnpack.json](fnpack.json) 提供 FnDepot V2 外部应用源，可在支持的客户端中添加以下任一地址：

```text
https://github.com/huidegit2/Aurora-Browser
```

```text
https://raw.githubusercontent.com/huidegit2/Aurora-Browser/main/fnpack.json
```

> 应用包名已统一为 `com.aurora.app`，显示名称为「极光浏览器」。若此前安装过旧包名 `fn-browser`，请先导出书签备份后安装新版。升级前建议备份应用数据与自定义证书。

---

## 两种代理模式

| 模式 | 主要用途 | 使用条件与边界 |
| --- | --- | --- |
| **Scramjet内核** | 访问需要完整脚本与现代特性的网站 | 依赖客户端浏览器支持 Service Worker 并处于受信任的 HTTPS 安全上下文；NAS 负责转发网络请求 |
| **轻量基础代理** | 管理员显式启用后访问局域网设备、简单网页及回退访问 | 内网目标默认关闭；能力较有限，安全沙箱会限制部分登录、存储、弹窗及父页面操作 |

- 局域网 IP 的普通 HTTP 页面仅用于确认应用可达，不能据此判断 Scramjet 已激活。
- 为保护 NAS 内部服务，**内网目标代理默认关闭**；需在「设置 → 安全与访问控制」中明确开启后，基础代理和 Wisp 才会放行局域网地址。详见 [连接与排障](docs/TROUBLESHOOTING.md)。

---

## 强制访问保护

从 **v1.0.35** 起，极光浏览器全面启用默认拒绝（Fail-Closed）的强制访问鉴权机制：

- **首次强制设密**：未设置密码前，所有业务 API（书签、历史、设置、状态）、`/lite-proxy/*` 与 `/wisp/` WebSocket 均返回 `401` / 断开连接；首次访问将弹出初始化弹窗要求设置 6–128 位访问密码。
- **不可关闭保护**：设置页禁止清空密码，确保暴露在局域网或公网的端口始终处于保护之下。
- **安全哈希与会话**：密码使用 Node.js `crypto.scrypt` + 16 字节随机盐哈希存储（兼容旧版明文密码自动迁移），通过 `HttpOnly` / `SameSite=Lax` Cookie 维持会话；修改密码会自动轮换会话密钥使旧设备失效，并支持随时点击「退出登录」。
- **防爆破限流**：同一来源 IP 连续输错 5 次密码将锁定 60 秒（返回 `429`）。
- **环境变量口令**：管理员也可通过 `AUTH_TOKEN` 环境变量指定优先口令。

> 将应用开放到外网前，请务必配合受信任的 HTTPS 入口与明确的访问范围。更多安全加固记录见 [实施与验证记录](IMPLEMENTATION-NOTES.md)。

---

## 首次连接与证书

推荐优先在「设置 → 安全与证书」中配置**正规域名证书**（支持 **SNI 热切换，无需重启**），局域网全平台设备与 **Android 飞牛 App** 均可免装 CA 直接启用 **Scramjet内核**：

- **内置 ACME (DNS-01) 自动证书（推荐）**：无需公网 IP、无需开放 80/443 端口。在 DNS 服务商将域名 A 记录指向当前 NAS 内网 IP（如 `192.168.1.10`），填入 **Cloudflare / 阿里云 DNS / 腾讯云 DNSPod** 密钥即可一键签发 Let's Encrypt 免费证书，并在到期前 30 天自动续期。
- **飞牛系统证书自动探测**：自动读取 `/usr/trim` 下飞牛 fnOS 已配置的有效域名证书，一键启用并周期性自动同步续期。
- **网页热导入自定义证书 / 反向代理**：支持在设置页直接上传或粘贴 PEM 证书链与私钥即时生效，也支持独立域名 HTTPS 反向代理到 `http://127.0.0.1:18920`（需启用 WebSocket）。

<details>
<summary><b>展开查看：局域网 IP 使用内置本地根 CA 的分平台配置步骤</b></summary>

<br />

在可信局域网内，先用系统浏览器下载本机根 CA（将 `192.168.1.10` 替换为你的 NAS 实际 IP）：

| 设备 | 证书下载与信任方式 |
| --- | --- |
| **Windows / Android** | 下载 `http://192.168.1.10:18920/aurora-ca.crt`<br>Windows 导入当前用户的「受信任的根证书颁发机构」；Android 在设置中搜索「安装证书」选择「CA 证书」 |
| **iPhone / iPad** | 用 Safari 下载 `http://192.168.1.10:18920/aurora-ca.mobileconfig`<br>在「通用 → VPN 与设备管理」安装描述文件后，再到「通用 → 关于本机 → 证书信任设置」开启完全信任 |

完成后重新打开 `https://192.168.1.10:18921`，并查看「连接自检」。仅忽略浏览器证书警告无法保证 Service Worker 可用。

> **关于飞牛手机 App 内网访问**：飞牛 App 内置 WebView 在局域网直连 IP 时受系统安全策略限制，不会信任用户手动安装的根证书，因此直连 IP 会回退轻量内核。如需在飞牛 App 内直接使用 **Scramjet内核**，推荐在「设置 → 安全与证书」启用 **ACME 自动证书 / 飞牛系统证书 / 自定义域名证书**（将公网域名 A 记录解析到内网 IP 即可），或改用手机系统浏览器 + 信任根证书 / FN Connect 域名访问。

> **两条 TLS 链路说明**：
> - **访问设备 → Aurora**：入口证书决定能否正常打开应用及启用 Service Worker。
> - **Aurora → 目标网站**：基础代理使用 Node 默认 TLS 校验；访问自签名 HTTPS 设备时请配置有效证书或显式信任对应 CA。

完整排障见 [证书与反向代理指南](docs/TROUBLESHOOTING.md#入口证书不受信任)。

</details>

---

## 飞牛原生文件下载

自 `v1.0.42` 起，极光浏览器基于飞牛 fnOS 官方文件权限规范全新推出**原生 NAS 下载管理**：

- **与飞牛文件夹无缝适配**：默认将文件保存至应用专属共享目录 `aurora/downloads`（`config/resource` 声明的 `data-share`），可直接通过飞牛「文件管理」访问；如需下载到「影视」「文档」等其他共享目录，只需在 **fnOS 应用中心 → 极光浏览器 → 文件夹授权** 中勾选目标目录，即可在「设置 → 下载与存储」一键切换。
- **私密配置与用户文件隔离**：访问密码哈希、ACME 证书密钥、书签和浏览历史严格存放在应用私有数据目录，与用户可见的下载目录完全隔离，不会暴露敏感配置。
- **Edge 风格下载浮窗与全链路拦截**：点击顶栏下载图标或使用菜单「下载（`Ctrl+J`）」即可展开独立下载浮窗，实时查看下载速率与进度，支持搜索筛选、取消/重试、一键下载到本地设备或清理记录；网页点击附件或 GitHub Releases 安装包时，Scramjet内核与轻量代理均会自动接管并直存 NAS。

---

## 自动构建与发布

代码推送或合并到 `main` 后，[发布工作流](.github/workflows/release.yml) 会自动执行：

1. 静态语法检查、Node 回归测试（121 项）与 Python 版本逻辑测试（11 项）。
2. 自动计算版本号并构建 **ARM64** 与 **x86_64** 双架构 `.fpk`。
3. 发布 GitHub Release 并同步更新 FnDepot `fnpack.json` 索引与 SHA-256 校验值。

仅修改 Markdown 或 `fnpack.json` 不会触发新版本发布。详细规范见 [开发与发布指南](docs/DEVELOPMENT.md)。

---

## 项目结构与开发

源码运行、回归测试与本地构建请查阅 [开发与发布指南](docs/DEVELOPMENT.md)，规划中的体验优化见 [UI 路线图](docs/UI-ROADMAP.md)。

| 目录 | 说明 |
| --- | --- |
| [app/server](app/server) | Node.js 服务端、鉴权与限流、轻量代理、NAS 原生下载管理、多源 TLS/SNI、ACME (DNS-01) 与存储模块 |
| [app/www](app/www) | 浏览器前端界面、Scramjet Service Worker 与交互逻辑 |
| [app/ui](app/ui) | fnOS 桌面入口配置与应用图标 |
| [cmd](cmd) / [config](config) / [wizard](wizard) | fnOS 应用生命周期脚本、权限与资源声明、安装/配置向导 |
| [scripts](scripts) | 图标生成、更新日志提取与发布版本脚本 |
| [tests](tests) | 前端、安全与版本逻辑自动化回归测试 |

---

## 许可证

本项目采用 **AGPL-3.0** 协议开源，详见 [LICENSE](LICENSE)。第三方组件的许可声明以其上游项目及分发包为准。
