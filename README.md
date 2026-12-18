# 截流 PacketSpy

本地全协议抓包、HTTPS 解密、拦截、查看与改包工具。基于 **Electron + Node.js（纯 JavaScript，非 Python）** 与少量 C 语言 Windows 驱动组件构建，全中文深色界面。

> 仅可用于你自己拥有或已获授权的设备与通信调试。请勿用于未经授权的抓包、篡改；不当使用后果由使用者自行承担。

## 功能特性

### 代理抓包（MITM 解密）

- **自动生成根证书**：首次启动在本机生成自签根 CA（RSA 4096，有效期 10 年），并按域名动态签发带 SAN 的站点证书。
- **证书安装与诊断**：启动检测当前用户/本机根存储信任状态；一键调用 `certutil` 安装，中文系统输出按 GBK 解码，失败时给出明确中文原因与可折叠诊断信息，也可通过系统导入向导手动安装。
- **HTTPS 中间人解密**：处理 CONNECT 隧道，客户端侧强制协商 HTTP/1.1，独立连接上游；自动解压 gzip/deflate，异常压缩数据保留原始字节。
- **拦截与改包**：请求/响应断点，可直接编辑请求行之外的请求头、报文体与响应头、响应体后放行，或丢弃请求。
- **会话详情**：方法、域名、路径、状态码、类型、上下行大小、耗时；支持文本 / JSON 美化 / 十六进制预览。
- **系统代理管理**：自动设置并在停止、退出时完整还原系统代理（原本不存在的注册表值会删除而非残留）；抓包期默认仅绕过本机与内网，可在设置中调整。

### 网卡抓包

- 网卡层解析 **Ethernet / IPv4 / IPv6 / TCP / UDP / ICMP / ARP**，展示四元组、协议、TCP 标志、长度与十六进制载荷。
- 报文列表采用节流批量渲染与行数上限，高流量下不再“等抓包结束才刷新”。
- 网卡层看到的 TLS/QUIC 仍是密文；**应用层明文以“代理抓包”视图为准**。

### 抓包引擎（独立页面）

三种方式可组合，也可只用证书 + 代理而不安装任何驱动：

1. **证书 + 代理（推荐入门/降级方案）**：无需驱动，解密经系统代理的 HTTP/HTTPS。
2. **Npcap 图形安装引导**：检测 Npcap 服务/安装目录；支持打开官网下载，或选择用户已下载的官方安装包并启动其图形向导。**本项目不内置、不解包、不静默分发 Npcap。**
3. **PacketSpyCap 自研驱动（高级）**：随安装包提供自有 NDIS 过滤驱动、`packetspy-reader.exe` 与安装/卸载脚本，用于全局网卡捕获。该测试签名驱动需要 Windows 测试模式（`testsigning`）并关闭 Secure Boot，详见下文。

### 设置页与首次向导

- 设置页集中管理代理端口、系统代理、绕过策略、代理还原、根证书安装/手动导入/移除、数据与驱动目录、版本信息。
- 首次启动可选择“证书 + 代理”或“驱动全局捕获”，选择会持久化，之后可随时在引擎页更改。

## 目录结构

```
PacketSpy/
├─ package.json                 # 版本、electron-builder 与 extraResources 配置
├─ src/
│  ├─ main/
│  │  ├─ main.js                # 主进程：窗口、IPC、引擎与驱动脚本编排
│  │  └─ preload.js             # contextBridge 安全桥接
│  ├─ core/
│  │  ├─ ca.js                  # 根 CA 生成、信任检测、安装与站点签发
│  │  ├─ proxy.js               # MITM 代理引擎
│  │  ├─ proxy-settings.js      # 系统代理备份/设置/还原
│  │  ├─ pcap.js                # PacketSpyCap / dumpcap 采集与 pcap 解析
│  │  ├─ settings-store.js      # settings.json 持久化
│  │  └─ win-bin.js             # System32 / PowerShell 绝对路径
│  └─ renderer/                 # 四页面界面（代理/网卡/引擎/设置）
├─ driver/
│  ├─ enable-testsigning.ps1    # 开启测试模式（不自动重启）
│  ├─ install-test-cert.ps1     # 导入测试代码签名证书
│  ├─ packetspy-test.cer        # 测试证书公钥
│  └─ cap/                      # PacketSpyCap 驱动源码、脚本与 package 产物
└─ resources/npcap/             # 仅本地调试占位，不提交、不打包 Npcap
```

## 开发运行

环境：Windows 10/11 x64、Node.js 22+。

```powershell
npm install
npm start
```

## 打包

```powershell
npm run build      # 生成 dist\截流 PacketSpy Setup <version>.exe
npm run build:dir  # 仅生成解包目录
```

安装包通过 electron-builder 的 `extraResources` 内置 `driver/` 下的自有驱动、读取器与脚本；**不包含 Npcap 安装器**。

## Npcap 许可说明

Npcap 免费版通常限制安装数量且**不允许随第三方产品再分发**，静默安装参数 `/S` 与再分发权属于 Npcap OEM（Redistribution / Internal-Use）授权。因此：

- 本仓库与安装包不提供 Npcap 二进制；
- 软件仅引导你从 <https://npcap.com/> 自行下载并运行官方图形安装器；
- 若要把 Npcap 静默捆绑进商业安装包对外分发，需向 Nmap Project 购买 Npcap OEM Redistribution 授权。

## PacketSpyCap 测试驱动说明

PacketSpyCap 是本项目自有的实验性 NDIS 过滤驱动，当前使用测试代码签名证书，**没有 WHQL/商业内核签名**，默认仅能在测试模式加载：

1. 在 UEFI/BIOS 中关闭 Secure Boot；
2. 在“抓包引擎”页依次：信任测试证书 → 开启测试模式 → **自行重启**；
3. 重启后运行“安装/更新驱动”（等价于管理员执行 `driver/cap/update-cap.ps1`，火绒等 HIPS 拦截时请放行）；
4. 卸载：引擎页“卸载驱动”，再以管理员执行 `bcdedit /set testsigning off` 并重启，然后可在 UEFI 中重新开启 Secure Boot。

驱动安装/卸载会短暂重置网卡绑定。日常退出软件不会关闭测试模式，以免影响驱动使用。

## 证书与隐私

根 CA 私钥仅保存在本机 `%APPDATA%\PacketSpy\certs\`，不会上传。卸载或不再使用时，可在“设置 → 根证书”中移除，或手动删除 `PacketSpy Root CA`。

## 已知限制

- 代理引擎聚焦 HTTP/1.1；HTTP/2 帧级复用、WebSocket 帧级拦截暂未完整支持。
- 证书固定（SSL Pinning）、QUIC 等不受系统 HTTP 代理管控的流量可能无法解密，属预期。
- 网卡视图为协议层解析与字节预览，不解密 TLS 应用数据。
- 未做商业代码签名，安装包与测试驱动可能触发 SmartScreen / 安全软件提示。

## 许可

源码以 MIT 许可发布（驱动目录中来自第三方样例的文件保留其原有许可声明）。Npcap 为 Nmap Project 版权所有，受其自身许可约束。
