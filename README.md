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
      <sub><b>浅色主题新标签页</b> · 极光渐变起始页、农历时钟与快捷书签</sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/home-dark.png" alt="极光浏览器 深色主题新标签页" />
      <br />
      <sub><b>深色主题新标签页</b> · 支持跟随系统或一键切换深浅色</sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <img src="assets/screenshots/browsing-scramjet.png" alt="Scramjet 满血内核浏览体验" />
      <br />
      <sub><b>Scramjet 满血内核浏览</b> · 多标签管理、后台休眠、地址栏状态锁与完整现代网页渲染</sub>
    </td>
  </tr>
</table>

---

## 核心特性

| 维度 | 特性说明 |
| --- | --- |
| **双内核代理** | 默认启用 **Scramjet**（Service Worker + Wisp）提供高兼容性代理，并内置**轻量基础代理**作为回退与内网访问方案；全链路加固新窗口拦截，避免弹窗逃逸至宿主浏览器 |
| **原生轻量部署** | 内置独立 Node.js 运行时（约 49 MB），零 Docker 依赖，单包支持 **ARM64** 与 **x86_64** 架构；支持飞牛原生安装/配置向导自定义 HTTP / HTTPS 端口 |
| **现代浏览体验** | 多标签页、标签休眠与**会话持久化恢复**、书签 **HTML / JSON 导入导出**、历史记录、页内查找、浅色 / 深色主题与**自定义启动页壁纸**（纯色 / 图片 + 模糊） |
| **搜索与标识** | 内置 4 大搜索引擎 + **一键添加热门引擎** + 粘贴搜索页网址自动识别添加，内置 `g / b / gh / bili / zh / yt / wiki` **快捷搜索词**；支持桌面 / 移动 **User-Agent 切换** |
| **强制访问鉴权** | 首次使用强制设置 ≥ 6 位访问密码，`scrypt` 随机盐哈希存储，支持防爆破限流、修改密码自动轮换会话与退出登录 |
| **HTTPS 与自检** | 内置 HTTPS（默认 `18921`）、自定义证书与本地根 CA 下载，提供一键「连接自检」与 4 分页清爽设置界面 |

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
| **Scramjet 满血内核** | 访问需要完整脚本与现代特性的网站 | 依赖客户端浏览器支持 Service Worker 并处于受信任的 HTTPS 安全上下文；NAS 负责转发网络请求 |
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

推荐优先使用**有效域名证书 + 反向代理（启用 WebSocket）或自定义证书**，免去每台设备单独导入根证书的步骤。

<details>
<summary><b>展开查看：局域网 IP 使用内置本地根 CA 的分平台配置步骤</b></summary>

<br />

在可信局域网内，先用系统浏览器下载本机根 CA（将 `192.168.1.10` 替换为你的 NAS 实际 IP）：

| 设备 | 证书下载与信任方式 |
| --- | --- |
| **Windows / Android** | 下载 `http://192.168.1.10:18920/aurora-ca.crt`<br>Windows 导入当前用户的「受信任的根证书颁发机构」；Android 在设置中搜索「安装证书」选择「CA 证书」 |
| **iPhone / iPad** | 用 Safari 下载 `http://192.168.1.10:18920/aurora-ca.mobileconfig`<br>在「通用 → VPN 与设备管理」安装描述文件后，再到「通用 → 关于本机 → 证书信任设置」开启完全信任 |

完成后重新打开 `https://192.168.1.10:18921`，并查看「连接自检」。仅忽略浏览器证书警告无法保证 Service Worker 可用。

> **关于飞牛手机 App 内网访问**：飞牛 App 内置 WebView 在局域网直连 IP 时受系统安全策略限制，不会信任用户手动安装的根证书，因此无法激活 Scramjet 满血内核（会自动回退轻量内核）。如需在手机上使用满血内核，建议改用**手机系统浏览器**（Chrome / Safari + 信任根证书），或通过 **FN Connect 域名** / **配置自有正式域名证书**打开。

> **两条 TLS 链路说明**：
> - **访问设备 → Aurora**：入口证书决定能否正常打开应用及启用 Service Worker。
> - **Aurora → 目标网站**：基础代理使用 Node 默认 TLS 校验；访问自签名 HTTPS 设备时请配置有效证书或显式信任对应 CA。

完整排障见 [证书与反向代理指南](docs/TROUBLESHOOTING.md#使用已有域名证书)。

</details>

---

## 文件下载与旧版数据

自 `v1.0.26` 起，应用移除了 NAS 下载管理、任务接口与目录选择功能，聚焦网页代理与日常浏览。网页中的下载链接交由访问设备的浏览器处理；根证书下载保留。升级不会主动删除旧版已保存的文件，可通过 fnOS 文件管理器访问原保存目录。

---

## 自动构建与发布

代码推送或合并到 `main` 后，[发布工作流](.github/workflows/release.yml) 会自动执行：

1. 静态语法检查、Node 回归测试（104 项）与 Python 版本逻辑测试（11 项）。
2. 自动计算版本号并构建 **ARM64** 与 **x86_64** 双架构 `.fpk`。
3. 发布 GitHub Release 并同步更新 FnDepot `fnpack.json` 索引与 SHA-256 校验值。

仅修改 Markdown 或 `fnpack.json` 不会触发新版本发布。详细规范见 [开发与发布指南](docs/DEVELOPMENT.md)。

---

## 项目结构与开发

源码运行、回归测试与本地构建请查阅 [开发与发布指南](docs/DEVELOPMENT.md)，规划中的体验优化见 [UI 路线图](docs/UI-ROADMAP.md)。

| 目录 | 说明 |
| --- | --- |
| [app/server](app/server) | Node.js 服务端、鉴权与限流、轻量代理、TLS 与存储模块 |
| [app/www](app/www) | 浏览器前端界面、Scramjet Service Worker 与交互逻辑 |
| [app/ui](app/ui) | fnOS 桌面入口配置与应用图标 |
| [cmd](cmd) / [config](config) / [wizard](wizard) | fnOS 应用生命周期脚本、权限与资源声明、安装/配置向导 |
| [scripts](scripts) | 图标生成、更新日志提取与发布版本脚本 |
| [tests](tests) | 前端、安全与版本逻辑自动化回归测试 |

---

## 许可证

本项目采用 **AGPL-3.0** 协议开源，详见 [LICENSE](LICENSE)。第三方组件的许可声明以其上游项目及分发包为准。
