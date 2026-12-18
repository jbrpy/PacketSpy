# PacketSpyCap —— NDIS 轻量过滤抓包驱动

本目录是 PacketSpy 自研网卡抓包驱动。基于微软官方 NDIS 6 LWF 示例（MIT，
原始源码保留在 `../cap-ref/`）改造，目标是替代 Npcap，捕获本机收发的全部
以太网帧（IPv4/IPv6/TCP/UDP/ICMP…）。

## 当前阶段：A —— 可编译/签名/安装的透传过滤器

- 组件 ID：`MS_PacketSpyCap`
- 服务/设备名：`PacketSpyCap`（控制设备 `\\.\PacketSpyCap`）
- 二进制：`packetspycap.sys`
- INF：`packetspycap.inf`，`FilterRunType=2`（**Optional**：驱动异常时不拖垮网络）
- 已验证：命令行 `cl/link` 编译通过、`Inf2Cat` 生成 catalog 零警告、
  `signtool` 用 `PacketSpy Test Code Signing` 签名 `.sys/.cat` 均 Valid。
- **尚未实现**：把帧复制到环形缓冲并送给用户态（阶段 B）。因此安装后
  `sc query` 能看到 RUNNING、网络正常，但应用还收不到包。

## 构建与签名（无需重启）

```powershell
cd D:\PacketSpy\driver\cap
powershell -ExecutionPolicy Bypass -File .\rebuild-package.ps1
```

产物在 `package\`：`packetspycap.sys`、`packetspycap.inf`、`packetspycap.cat`。

## 安装（必须先进入测试签名模式并重启）

```powershell
# 仅首次：在上一级开启 testsigning，然后手动重启
powershell -ExecutionPolicy Bypass -File ..\enable-testsigning.ps1

# 重启后，火绒若弹窗请放行：
powershell -ExecutionPolicy Bypass -File .\install-cap.ps1
sc query PacketSpyCap
```

INF 中 `StartType=1 (SERVICE_SYSTEM_START)` 且属于 NDIS 加载顺序组，
安装绑定后**以后开机会自动加载**，无需手动 `sc start`。

## 卸载 / 回滚

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall-cap.ps1
```

若异常导致无法正常卸载，可在安全模式执行：

```
netcfg -u MS_PacketSpyCap
```

彻底关闭测试模式：`bcdedit /set testsigning off` 后重启。

## 下一阶段（B/C）

1. 在 `filter.c` 的 `FilterSendNetBufferLists` /
   `FilterReceiveNetBufferLists` 中复制帧（不修改原 NET_BUFFER_LIST），
   写入非分页环形缓冲；
2. 利用 `device.c` 已有的控制设备与 IOCTL 分发，提供读帧 IOCTL
   （或共享内存 + 事件通知）；
3. 用户态 helper / N-API 读取帧并转成现有 `src/core/pcap.js` 可解析的格式，
   接入网卡嗅探界面；
4. HTTPS 明文仍由根证书 MITM 代理（`src/core/proxy.js`）提供——网卡层看到的
   TLS 载荷是密文，二者互补。

## 帧捕获与用户态读取（1.0.0.1）

- 内核：`ps_capture.c/.h` 非分页环形缓冲（1024 槽），在收发路径只读复制以太网帧；
  `device.c` 暴露 `\\.\PacketSpyCap` 与 IOCTL（START/STOP/READ/STATS）。
- 读取器：`reader\packetspy-reader.exe` 打开设备并输出标准 pcap 字节流（LINKTYPE_ETHERNET），
  日志走 stderr，可直接重定向为 `.pcap`。
- Electron：`src/core/pcap.js` 已接入；网卡页选择“PacketSpyCap 全局捕获”即可，
  解析/详情/hex 复用原有界面。读取器路径在开发态与打包态（resources/driver）均会探测。
- 权限：控制设备默认仅管理员可打开，开发态请用管理员身份启动 Electron；
  正式安装包将通过 requestedExecutionLevel=requireAdministrator 提权（阶段 D）。

### 重启后升级与验证（持久测试模式）

1. 正常重启，确认桌面右下角有“测试模式”水印；`bcdedit` 中 testsigning 为 Yes
   （一次性“禁用驱动强制签名”重启后会失效，必须用持久 testsigning）。
2. 如火绒拦截 netcfg/驱动加载，选择放行。
3. 管理员 PowerShell：
   `powershell -ExecutionPolicy Bypass -File D:\PacketSpy\driver\cap\update-cap.ps1`
   （自动卸载旧的 1.0.0.0 组件并安装 1.0.0.1）。
4. 验证出包：
   `powershell -ExecutionPolicy Bypass -File D:\PacketSpy\driver\cap\test-reader.ps1 -Seconds 6`
   或用管理员身份打开 PacketSpy，在网卡页选择“PacketSpyCap 全局捕获”。
5. 异常回滚：安全模式执行 `netcfg -u MS_PacketSpyCap`（INF 为 Optional，正常不会阻断联网）。
