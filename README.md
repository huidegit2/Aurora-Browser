<div align="center">

<br />

<img src="ICON_256.PNG" alt="极光浏览器 Aurora" width="104" height="104" />

# 极光浏览器 Aurora

### 为飞牛 fnOS 打造的 Rust 原生网页代理浏览器

Rust 静态编译 · **约 4 MB** 极简安装包 · **4–5 MB** 常驻内存 · 无需 Docker · 无需远程桌面 · 内置 MCP 智能体接口

<p><a href="https://github.com/huidegit2/Aurora-Browser/releases/latest"><img src="https://img.shields.io/github/v/release/huidegit2/Aurora-Browser?style=for-the-badge&color=2563eb&label=Release" alt="Release" /></a> <a href="#rust-原生引擎优势"><img src="https://img.shields.io/badge/Engine-Rust%20musl%20%7C%20~4MB-ea580c?style=for-the-badge" alt="Rust Engine" /></a> <a href="#快速安装"><img src="https://img.shields.io/badge/fnOS-ARM64%20%7C%20x86__64-0ea5e9?style=for-the-badge" alt="fnOS ARM64 x86_64" /></a> <a href="#核心亮点"><img src="https://img.shields.io/badge/Kernel-Scramjet%20%2B%20Lite-10b981?style=for-the-badge" alt="Kernel Scramjet + Lite" /></a> <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-475569?style=for-the-badge" alt="License AGPL-3.0" /></a></p>

<p>
  <a href="https://github.com/huidegit2/Aurora-Browser/releases/latest"><b>立即下载 FPK</b></a>
  &nbsp;·&nbsp;
  <a href="#rust-原生引擎优势">Rust 原生优势</a>
  &nbsp;·&nbsp;
  <a href="#界面预览">界面预览</a>
  &nbsp;·&nbsp;
  <a href="#核心亮点">核心亮点</a>
  &nbsp;·&nbsp;
  <a href="#mcp-智能体调用">MCP 智能体</a>
  &nbsp;·&nbsp;
  <a href="#https-与证书方案">HTTPS 证书</a>
  &nbsp;·&nbsp;
  <a href="CHANGELOG.md">更新日志</a>
  &nbsp;·&nbsp;
  <a href="docs/TROUBLESHOOTING.md">连接排障</a>
  &nbsp;·&nbsp;
  <a href="docs/DEVELOPMENT.md">开发指南</a>
</p>

</div>

---

## Rust 原生引擎优势

从 **v1.1.0** 起，极光浏览器服务端已由 Node.js **全面重写为 Rust 原生静态编译单二进制**（`tokio` + `axum` + `hyper` + `rustls` + `lol_html`，`musl` 零动态库依赖），同时 **100% 兼容旧版 `scrypt` 密码、书签、历史、设置与 TLS 证书**，可直接覆盖无缝升级：

| 对比维度 | v1.0.x（Node.js 运行时） | **v1.1.0（Rust 原生引擎）** | 提升幅度 |
| :--- | :--- | :--- | :--- |
| **FPK 安装包体积** | `~42 – 53 MB` | **`~3.9 MB`**（单架构） | **体积缩减 92%+** |
| **常驻运行内存（RSS）** | `80 – 120 MB`（V8 堆开销） | **`4 – 5 MB`** | **内存直降 95%** |
| **冷启动速度** | 秒级（加载 V8 + 模块树） | **毫秒级**（原生机器码直启） | **极速秒开** |
| **运行时与系统依赖** | 内置整套 Node.js + `node_modules` | **零运行时 / 零 libc 依赖**（纯静态 musl ELF） | 任意 fnOS 内核通吃 |
| **HTTPS 并发协议** | HTTP/1.1（每源 6 连接上限） | **原生 HTTP/2 多路复用 + HTTP/1.1 兼容** | 彻底告别连接池阻塞 |
| **代理重写与隧道** | JS 正则 + JS Wisp | **`lol_html` 流式重写 + 原生零拷贝 Wisp 隧道** | 更低 CPU、更稳长连接 |
| **海外书签图标超时** | 易拖慢首页与脚本加载 | **IPv4 优先并发建连 + 2.5s 快超时 + `<1ms` 正负缓存** | 首页与内核瞬时就绪 |

---

## 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/home-light.png" alt="浅色主题新标签页" />
      <br />
      <sub><b>浅色起始页</b> · Fluent 2 一体化顶栏、农历时钟、快捷瓷贴与自定义首页</sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/home-dark.png" alt="深色主题与收藏夹侧边栏" />
      <br />
      <sub><b>深色主题与侧边栏</b> · 收藏夹/历史实时搜索、在线编辑与必应 8 天壁纸</sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <img src="assets/screenshots/browsing-scramjet.png" alt="双栏设置与 ACME 证书中心" />
      <br />
      <sub><b>双栏设置与 HTTPS 证书中心</b> · ACME DNS-01 自动签发续期、飞牛系统证书探测与 SNI 实时热切换</sub>
    </td>
  </tr>
</table>

---

## 核心亮点

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>Rust 原生双内核 + HTTP/2</h3>
      <p>默认优先启用 <b>Scramjet内核</b>（Service Worker + 原生 Rust Wisp 隧道），配合 <b>HTTP/2 多路复用</b>与高上限流式回退通道（<code>/api/transport-fetch</code>），兼顾现代站点脚本与完整交互；内置 <code>lol_html</code> <b>轻量基础代理</b>，支持设置默认代理内核与单标签一键切核。</p>
    </td>
    <td width="50%" valign="top">
      <h3>左侧垂直标签栏 & 现代交互</h3>
      <p>支持顶栏与主菜单一键切换<b>左侧垂直标签页</b>（228px 展开 / 52px 图标窄轨折叠、置顶标签、拖拽排序与状态栏自动避让）；同步支持<b>自定义首页</b>、<b>必应 8 天壁纸</b>、后台标签休眠（<code>Zz</code>）、浏览器标签页图标与手机双行底栏。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>内置 MCP 智能体调用</h3>
      <p>原生提供标准 <b>Streamable HTTP MCP Server</b>（<code>POST /api/mcp</code>），默认关闭（Fail-Closed）并采用独立 Bearer Token 鉴权；支持 Antigravity / Claude / Cursor / Dify / OpenClaw 直接通过 NAS 抓取网页、读写书签、搜索历史并触发飞牛 NAS 文件下载。</p>
    </td>
    <td width="50%" valign="top">
      <h3>飞牛原生 NAS 下载</h3>
      <p>深度适配 fnOS <code>data-share</code>（默认 <code>aurora/downloads</code>）与应用授权文件夹，私密配置与用户文件严格隔离；独立弹出式下载浮窗支持 SSE 实时进度、GitHub Releases 大文件直存与一键取回本地。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>免装 CA 正规 HTTPS</h3>
      <p>内置零依赖 <b>ACME (DNS-01)</b> 自动申请与 30 天续期（Cloudflare / 阿里云 / 腾讯云），同步支持<b>飞牛系统证书自动探测</b>与网页 PEM 热导入；SNI 自动匹配，并提供清晰的 CA 证书安装引导与一键分平台下载。</p>
    </td>
    <td width="50%" valign="top">
      <h3>默认拒绝强制鉴权</h3>
      <p>首次访问强制设置 ≥ 6 位访问密码，<code>scrypt</code> 随机盐哈希与旧版二进制兼容，<code>HttpOnly</code> 会话 Cookie 完整支持 HTTP/2 多 Cookie 帧；内置防爆破限流、主动退出登录与默认关闭的内网代理保护。</p>
    </td>
  </tr>
</table>

> [!NOTE]
> 网页内容由访问设备的浏览器负责渲染，部分站点的登录态、音视频、验证码或特殊存储策略可能受代理与客户端安全限制影响，不承诺与本地完整桌面浏览器 100% 等同。

---

## MCP 智能体调用

极光浏览器内置标准 **MCP（Model Context Protocol）Streamable HTTP 服务端**（`POST /api/mcp`，JSON-RPC 2.0），让外部 AI 智能体（Antigravity、Claude Desktop、Cursor、Dify、OpenClaw 等）能够安全复用你的 NAS 网络环境与飞牛存储：

- **默认关闭（Fail-Closed）**：未手动开启前所有 MCP 请求一律拒绝；开启后使用独立 `aurora_mcp_...` Bearer Token 鉴权（与浏览器登录密码隔离，独立存储于 `mcp.json` 且仅 `0600` 权限）。
- **双入口快捷管理**：点击右上角 **「⋯」主菜单 → 「MCP 智能体调用」**（实时显示「已开启 / 未开启」），或前往 **「设置 → 安全与证书」**，支持一键开关、**一键复制标准 MCP 配置 JSON** 与随时重置密钥。
- **内置 8 个工具**：

| 工具名称 | 功能说明 |
| :--- | :--- |
| `aurora_status` | 查看极光浏览器版本、运行内核、内存占用与运行时长 |
| `aurora_fetch_page` | 通过 NAS 网络抓取目标网页正文、标题与链接（严格遵守内网代理安全开关） |
| `aurora_list_bookmarks` / `aurora_add_bookmark` | 查询或新增极光浏览器书签 |
| `aurora_search_history` | 按关键词检索浏览历史记录 |
| `aurora_list_download_targets` | 查看当前可用的飞牛共享与授权下载目录 |
| `aurora_download_url` / `aurora_list_downloads` | 提交直链下载文件到飞牛 NAS 共享文件夹，并查询下载进度与结果 |

---

## 快速安装

### 方式一：下载 FPK 手动安装

前往 [**GitHub Releases**](https://github.com/huidegit2/Aurora-Browser/releases/latest) 或点击下方直链下载对应架构安装包（**约 4 MB**）：

| NAS 架构 | 最新正式版直链 | 安装方式 |
| :--- | :--- | :--- |
| **x86_64** | [com.aurora.app-x86_64.fpk](https://github.com/huidegit2/Aurora-Browser/releases/latest/download/com.aurora.app-x86_64.fpk) | fnOS 应用中心 → 手动安装 |
| **ARM64** | [com.aurora.app-arm64.fpk](https://github.com/huidegit2/Aurora-Browser/releases/latest/download/com.aurora.app-arm64.fpk) | fnOS 应用中心 → 手动安装 |

1. 安装向导默认使用 HTTP `18920` / HTTPS `18921`，可按需修改；安装后亦可随时在 **应用中心 → 极光浏览器 → 配置** 更改端口并自动同步桌面入口。
2. 从 v1.0.x 升级时直接覆盖安装即可，原有访问密码、书签、历史、下载记录与 HTTPS 证书全部自动继承。
3. 首次安装请按弹窗提示设置至少 6 位访问密码；如需自动启用 **Scramjet内核**，参考下方 [HTTPS 与证书方案](#https-与证书方案) 安装 CA 证书或配置域名证书。

### 方式二：通过 FnDepot V2 应用源订阅

仓库根目录提供标准 FnDepot V2 索引 [fnpack.json](fnpack.json)，在支持的客户端中添加以下任一订阅地址即可自动获取更新：

```text
https://github.com/huidegit2/Aurora-Browser
```

```text
https://raw.githubusercontent.com/huidegit2/Aurora-Browser/main/fnpack.json
```

> [!TIP]
> 应用包名已统一为 `com.aurora.app`（显示名称「极光浏览器」）。若曾安装过早期 `fn-browser`，建议先导出书签备份再安装新版。

---

## 飞牛原生下载

极光浏览器基于飞牛 fnOS 官方文件权限模型，将下载文件直接写入 NAS 共享空间：

- **开箱即用的专属目录**：安装时自动声明 `aurora/downloads`（`data-share`），下载完成即可在飞牛「文件管理」直接查看、分享或挂载。
- **任意共享目录按需授权**：在 **fnOS 应用中心 → 极光浏览器 → 应用授权目录** 勾选「影视」「文档」等文件夹后，即可在「设置 → 下载」一键切换保存目标。
- **隐私数据严格隔离**：访问密码哈希、ACME 密钥、MCP 密钥、书签和历史记录仅存放于应用私有变量目录，与用户可见的下载目录完全隔离。
- **全链路自动接管**：点击网页附件或 GitHub Releases 大文件时，Scramjet内核与轻量代理自动拦截并推送至顶栏下载浮窗（支持 `Ctrl+J` 唤起），提供实时进度、搜索筛选、取消/重试与取回本地。

---

## HTTPS 与证书方案

推荐在「设置 → 安全与证书」启用**正规域名证书**（支持 **SNI 多源热切换，无需重启**），局域网全平台设备与 **飞牛手机 App** 均可免装根 CA 直接运行 **Scramjet内核**：

| 方案 | 适用场景 | 核心优势 |
| :--- | :--- | :--- |
| **内置 ACME (DNS-01)**（推荐） | 拥有任意公网域名，无公网 IP / 80 / 443 端口 | 将域名 A 记录指向 NAS 内网 IP，填入 **Cloudflare / 阿里云 DNS / 腾讯云 DNSPod** 密钥一键签发 Let's Encrypt 免费证书，到期前 30 天自动续期 |
| **飞牛系统证书自动探测** | 已在飞牛系统设置配置过有效域名证书 | 自动扫描 `/usr/trim` 有效证书，一键热启用并定时同步续期 |
| **自定义 PEM 热导入 / 反向代理** | 已有外部签发证书或独立反代网关 | 网页上传/粘贴 PEM 即时生效，或将独立域名 HTTPS 反代至 `http://127.0.0.1:18920`（启用 WebSocket） |

<details>
<summary><b>展开查看：暂不使用域名时，局域网 IP 信任本机根 CA 的分平台步骤</b></summary>

<br />

在可信局域网内先用系统浏览器下载本机根 CA（将 `192.168.1.10` 替换为你的 NAS 实际 IP）：

| 设备 | 证书下载与信任步骤 |
| :--- | :--- |
| **Windows / Android** | 下载 `http://192.168.1.10:18920/aurora-ca.crt`<br>Windows 导入当前用户的「受信任的根证书颁发机构」；Android 在系统设置搜索「安装证书 → CA 证书」导入 |
| **iPhone / iPad** | 使用 Safari 下载 `http://192.168.1.10:18920/aurora-ca.mobileconfig`<br>在「设置 → 通用 → VPN 与设备管理」安装描述文件，再到「通用 → 关于本机 → 证书信任设置」开启完全信任 |

配置完成后重新打开 `https://192.168.1.10:18921`，在主菜单打开「连接自检」确认状态。

> 飞牛手机 App 内置 WebView 在直连局域网 IP 时通常不信任手工导入的根 CA，建议在飞牛 App 中优先使用上方 **ACME / 飞牛系统证书 / FN Connect** 域名入口。更多排障见 [连接与证书排障指南](docs/TROUBLESHOOTING.md)。

</details>

---

## 代理模式与安全边界

| 代理内核 | 典型用途 | 运行条件与边界 |
| :--- | :--- | :--- |
| **Scramjet内核** | 现代交互网站、登录页、Web 应用与常规浏览 | 需要受信任的 HTTPS 安全上下文与 Service Worker；由 NAS 经原生 Rust Wisp 转发网络 |
| **轻量基础代理** | 回退浏览、简单网页与局域网设备访问 | 启用 CSP / iframe 沙箱；**内网目标代理默认关闭**，需在「设置 → 安全与证书」显式开启后方才放行局域网地址 |

> [!IMPORTANT]
> 将极光浏览器开放至公网前，请务必启用受信任的 HTTPS 入口、设置高强度访问密码（`scrypt` 哈希存储，连续输错 5 次锁定 60 秒），并按需控制「允许访问内网」与「MCP 智能体调用」开关。

---

## 文档导航与项目结构

| 文档 | 内容说明 |
| :--- | :--- |
| [CHANGELOG.md](CHANGELOG.md) | 完整版本发布记录与特性演进 |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | 入口连接、证书配置、飞牛下载目录权限与常见问题排障 |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Rust 跨平台 musl 编译、自动化回归测试、FPK 构建与自动发布规范 |

<details>
<summary><b>展开查看：仓库目录结构与 CI 自动发布流程</b></summary>

<br />

| 目录 | 说明 |
| :--- | :--- |
| [app/server-rs](app/server-rs) | **Rust 原生服务端**（HTTP/2 + TLS/SNI、原生 Wisp 隧道、`lol_html` 轻量代理、MCP Server、飞牛下载、ACME DNS-01、鉴权与存储） |
| [app/server](app/server) | 历史 Node.js 参考实现与前端 Scramjet/Epoxy 依赖声明（同步承载 121 项回归测试） |
| [app/www](app/www) | Fluent 2 前端界面、垂直标签栏、MCP 面板、应用图标与 Scramjet Service Worker |
| [app/ui](app/ui) | fnOS 桌面入口配置与应用图标 |
| [cmd](cmd) / [config](config) / [wizard](wizard) | fnOS 生命周期脚本、共享/权限声明与安装配置向导 |
| [scripts](scripts) | 图标生成、更新日志提取与版本管理脚本 |
| [tests](tests) | 前端、安全、下载管理、TLS/ACME 与版本逻辑自动化回归测试（121 项 Node + 11 项 Python） |

推送至 `main` 的代码变更会由 [发布工作流](.github/workflows/release.yml) 自动执行 Rust/JS 静态校验、全量回归测试、双架构 `musl` 静态 FPK 编译与 ELF 校验、GitHub Release 发布及 `fnpack.json` 索引同步；仅修改 Markdown 文档不会触发新版本发布。

</details>

---

<div align="center">

基于 [**AGPL-3.0**](LICENSE) 协议开源 · 欢迎提交 [Issue](https://github.com/huidegit2/Aurora-Browser/issues) 与反馈使用体验

</div>
