<div align="center">

<br />

<img src="ICON_256.PNG" alt="极光浏览器 Aurora" width="104" height="104" />

# 极光浏览器 Aurora

### 为飞牛 fnOS 打造的原生网页代理浏览器

无需 Docker · 无需远程桌面 · 零依赖内置 Node.js 运行时 · Microsoft Edge Fluent 2 现代体验

<p>
  <a href="https://github.com/huidegit2/Aurora-Browser/releases/latest">
    <img src="https://img.shields.io/github/v/release/huidegit2/Aurora-Browser?style=for-the-badge&color=2563eb&label=最新版本" alt="最新版本" />
  </a>
  <a href="#快速安装">
    <img src="https://img.shields.io/badge/fnOS-ARM64%20%7C%20x86__64-0ea5e9?style=for-the-badge" alt="支持架构" />
  </a>
  <a href="#核心亮点">
    <img src="https://img.shields.io/badge/内核-Scramjet%20%2B%20轻量代理-10b981?style=for-the-badge" alt="双内核代理" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/github/license/huidegit2/Aurora-Browser?style=for-the-badge&color=475569&label=许可证" alt="AGPL-3.0" />
  </a>
</p>

<p>
  <a href="https://github.com/huidegit2/Aurora-Browser/releases/latest"><b>立即下载 FPK</b></a>
  &nbsp;·&nbsp;
  <a href="#界面预览">界面预览</a>
  &nbsp;·&nbsp;
  <a href="#核心亮点">核心亮点</a>
  &nbsp;·&nbsp;
  <a href="#飞牛原生下载">飞牛原生下载</a>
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

## 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/home-light.png" alt="浅色主题新标签页" />
      <br />
      <sub><b>浅色起始页</b> · Edge Fluent 2 顶栏、农历时钟、快捷瓷贴与自定义首页</sub>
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
      <h3>双内核无缝代理</h3>
      <p>默认启用 <b>Scramjet内核</b>（Service Worker + Wisp），兼顾现代站点脚本与完整交互；内置<b>轻量基础代理</b>作为兜底与内网访问方案，支持单标签随时切内核与全链路弹窗拦截加固。</p>
    </td>
    <td width="50%" valign="top">
      <h3>飞牛原生 NAS 下载</h3>
      <p>深度适配 fnOS <code>data-share</code>（默认 <code>aurora/downloads</code>）与应用授权文件夹，私密配置与用户文件严格隔离；Edge 风格独立弹出式下载浮窗支持 SSE 实时进度、GitHub 大文件直存与一键取回本地。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>免装 CA 正规 HTTPS</h3>
      <p>内置零依赖 <b>ACME (DNS-01)</b> 自动申请与 30 天续期（支持 Cloudflare / 阿里云 / 腾讯云），同步支持<b>飞牛系统证书自动探测</b>与网页 PEM 热导入；SNI 自动匹配，局域网与飞牛 App 免装 CA 即可畅跑 Scramjet内核。</p>
    </td>
    <td width="50%" valign="top">
      <h3>Edge Fluent 2 现代体验</h3>
      <p>一体化桌面顶栏、标签页旋转加载动画、双栏设置中心与手机双行底栏；支持<b>自定义首页与起始页模块开关</b>、<b>必应每日 8 天壁纸</b>、固定标签页、后台休眠恢复、书签 HTML/JSON 导入导出及手机扫码接力。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>零 Docker 原生 FPK</h3>
      <p>内置独立 Node.js 运行时（约 50 MB），不依赖 Docker 或远程桌面，由 NAS 转发网络、本地浏览器流畅渲染；原生支持 <b>ARM64</b> 与 <b>x86_64</b>，安装与配置向导均可自定义 HTTP / HTTPS 端口。</p>
    </td>
    <td width="50%" valign="top">
      <h3>默认拒绝强制鉴权</h3>
      <p>首次访问强制设置 ≥ 6 位访问密码，采用 <code>scrypt</code> 随机盐哈希存储与 <code>HttpOnly</code> 会话 Cookie；支持防爆破限流、修改密码轮换会话与主动退出登录，内网目标代理默认关闭以保护 NAS 内部服务。</p>
    </td>
  </tr>
</table>

> [!NOTE]
> 网页内容由访问设备的浏览器负责渲染，部分站点的登录态、音视频、验证码或特殊存储策略可能受代理与客户端安全限制影响，不承诺与本地完整桌面浏览器 100% 等同。

---

## 快速安装

### 方式一：下载 FPK 手动安装

前往 [**GitHub Releases**](https://github.com/huidegit2/Aurora-Browser/releases/latest) 或点击下方直链下载对应架构安装包：

| NAS 架构 | 最新正式版直链 | 安装方式 |
| :--- | :--- | :--- |
| **x86_64** | [com.aurora.app-x86_64.fpk](https://github.com/huidegit2/Aurora-Browser/releases/latest/download/com.aurora.app-x86_64.fpk) | fnOS 应用中心 → 手动安装 |
| **ARM64** | [com.aurora.app-arm64.fpk](https://github.com/huidegit2/Aurora-Browser/releases/latest/download/com.aurora.app-arm64.fpk) | fnOS 应用中心 → 手动安装 |

1. 安装向导默认使用 HTTP `18920` / HTTPS `18921`，可按需修改；安装后亦可随时在 **应用中心 → 极光浏览器 → 配置** 更改端口并自动同步桌面入口。
2. 启动应用并从 fnOS 桌面入口打开，按弹窗提示设置至少 6 位访问密码完成初始化。
3. 如需在局域网启用 **Scramjet内核**，参考下方 [HTTPS 与证书方案](#https-与证书方案) 配置域名证书或本地 CA，并通过菜单「连接自检」确认就绪。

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
- **任意共享目录按需授权**：在 **fnOS 应用中心 → 极光浏览器 → 应用授权目录** 勾选「影视」「文档」等文件夹后，即可在「设置 → 下载与存储」一键切换保存目标。
- **隐私数据严格隔离**：访问密码哈希、ACME 密钥、书签和历史记录仅存放于应用私有变量目录，与用户可见的下载目录完全隔离。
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
| **Scramjet内核** | 现代交互网站、登录页、Web 应用与常规浏览 | 需要受信任的 HTTPS 安全上下文与 Service Worker；由 NAS 经 Wisp 转发网络 |
| **轻量基础代理** | 回退浏览、简单网页与局域网设备访问 | 启用 CSP / iframe 沙箱；**内网目标代理默认关闭**，需在「设置 → 安全与证书」显式开启后方才放行局域网地址 |

> [!IMPORTANT]
> 将极光浏览器开放至公网前，请务必启用受信任的 HTTPS 入口、设置高强度访问密码（`scrypt` 哈希存储，连续输错 5 次锁定 60 秒），并按需控制「允许访问内网」开关。

---

## 文档导航与项目结构

| 文档 | 内容说明 |
| :--- | :--- |
| [CHANGELOG.md](CHANGELOG.md) | 完整版本发布记录与特性演进 |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | 入口连接、证书配置、飞牛下载目录权限与常见问题排障 |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | 本地源码运行、132 项自动化回归测试、FPK 构建与自动发布规范 |

<details>
<summary><b>展开查看：仓库目录结构与 CI 自动发布流程</b></summary>

<br />

| 目录 | 说明 |
| :--- | :--- |
| [app/server](app/server) | Node.js 服务端、鉴权与限流、轻量代理、NAS 原生下载管理、多源 TLS/SNI、ACME (DNS-01) 与存储模块 |
| [app/www](app/www) | Edge Fluent 2 前端界面、Scramjet Service Worker 与交互逻辑 |
| [app/ui](app/ui) | fnOS 桌面入口配置与应用图标 |
| [cmd](cmd) / [config](config) / [wizard](wizard) | fnOS 生命周期脚本、共享/权限声明与安装配置向导 |
| [scripts](scripts) | 图标生成、更新日志提取与版本管理脚本 |
| [tests](tests) | 前端、安全、下载管理、TLS/ACME 与版本逻辑自动化回归测试（121 项 Node + 11 项 Python） |

推送至 `main` 的代码变更会由 [发布工作流](.github/workflows/release.yml) 自动执行语法校验、全量回归测试、双架构 FPK 构建、GitHub Release 发布及 `fnpack.json` 索引同步；仅修改 Markdown 文档不会触发新版本发布。

</details>

---

<div align="center">

基于 [**AGPL-3.0**](LICENSE) 协议开源 · 欢迎提交 [Issue](https://github.com/huidegit2/Aurora-Browser/issues) 与反馈使用体验

</div>
