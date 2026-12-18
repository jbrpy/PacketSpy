# PacketSpy 自研抓包驱动（本机测试签名路线）

本目录是 PacketSpy 自研内核驱动的实验工程，目标是在**不依赖 Npcap** 的前提下，
最终实现网卡层原始报文捕获。当前处于**第 0 阶段：打通「编译 → 签名 → 测试模式加载」链路**。
`PacketSpyMin.sys` 仅在加载/卸载时输出调试字符串，**尚不抓包**；链路验证通过后再加入
NDIS 过滤器 / WFP 抓包逻辑。

> 重要限制
> - 个人自签 + 测试签名模式**只能在本机使用**，默认不能在其他机器加载，无法随安装包分发。
> - 面向大众分发仍需 EV 代码签名证书 + 微软 WHQL/Attestation 签名（付费且需组织资质）。
> - 内核驱动有蓝屏风险，加载前请保存工作。当前驱动极小，仅 `DriverEntry`/`Unload`。

## 本机环境（已确认）

- Windows 11 23H2（22631）x64，管理员 PowerShell
- Secure Boot：**关闭**；C 盘 BitLocker：**完全解密 / 保护关闭**（改 BCD 无恢复密钥风险）
- WDK `10.0.26100.0`（内核头/库）、Windows SDK `10.0.26100.0`（signtool）
- MSVC `14.52`（VS 18 BuildTools）

> 注意：VS18 BuildTools **没有**集成 WDK 的 MSBuild 平台工具集
> （`WindowsKernelModeDriver10.0`），所以 `PacketSpyMin.vcxproj` 暂时无法直接用
> MSBuild 编译。`build-cli.bat` 改用 `vcvars64 + cl/link` 直接生成 `.sys`，已验证通过。

## 一键流程（管理员 PowerShell）

```powershell
cd D:\PacketSpy\driver

# 1) 编译并用测试证书签名（首次会自动找证书；若没有证书先执行第 2 步）
powershell -ExecutionPolicy Bypass -File .\make-cert.ps1   # 仅首次：生成并导入证书
powershell -ExecutionPolicy Bypass -File .\build.ps1       # 编译 + 签名

# 2) 开启测试签名，然后【手动重启】（仅首次；重启后桌面右下角有测试模式水印）
powershell -ExecutionPolicy Bypass -File .\enable-testsigning.ps1

# 3) 重启后，若火绒/安全软件弹窗，请选择放行，然后加载驱动
powershell -ExecutionPolicy Bypass -File .\load.ps1

# 卸载驱动服务
powershell -ExecutionPolicy Bypass -File .\unload.ps1
```

`load.ps1` 会先清理同名旧服务，再用 `sc create type= kernel start= demand` 注册并启动。
`sc query PacketSpyMin` 显示 `RUNNING` 即代表「签名链 + 测试模式 + 服务加载」全部通过。

## 当前验证状态

- [x] WDK / MSVC / signtool 就位
- [x] `build-cli.bat` 编译链接生成 `build\x64\PacketSpyMin.sys`（约 3 KB，零警告）
- [x] 自签代码签名证书 `PacketSpy Test Code Signing` 生成于 `LocalMachine\My`
      （指纹记录在 `cert-thumbprint.txt`），并导入 `LocalMachine\Root` 与
      `LocalMachine\TrustedPublisher`，公钥为 `packetspy-test.cer`
- [x] `signtool sign /sm /fd sha256` 签名成功，`Get-AuthenticodeSignature` = **Valid**
- [ ] **开启 testsigning 并重启（需手动，重启由你决定时机）**
- [ ] 重启后 `load.ps1` 加载，`sc query` = RUNNING

说明：`signtool verify /kp` 对自签证书会报
`Signing Cert does not chain to a Microsoft Root Cert`，这是**预期**的——`/kp` 强制
微软内核根链（WHQL）。在 testsigning 模式且本机已信任该测试根的前提下，驱动可正常加载。

## 查看内核调试输出

用 DebugView（Sysinternals）以管理员运行，勾选
`Capture → Capture Kernel`、`Enable Verbose Kernel Output`，
加载时可见 `[PacketSpy] driver loaded`，卸载时可见 unload 信息。

## 回滚

```powershell
powershell -ExecutionPolicy Bypass -File .\unload.ps1
bcdedit /set testsigning off   # 然后重启，桌面水印消失
```

测试证书可在 `certlm.msc` 的「受信任的根证书颁发机构」「受信任的发布者」中
删除 `PacketSpy Test Code Signing`。

## 后续阶段（最小驱动加载通过后）

1. 实现 NDIS 轻量过滤器（或 WFP callout）捕获以太网帧；
2. 环形缓冲 + IOCTL / 共享内存把报文送到用户态；
3. Node/Electron 侧通过独立原生 helper 或 N-API 桥接，替代 dumpcap；
4. 复用现有 `src/core/pcap.js` 协议解析与抓包界面。

NDIS/WFP 是较大的内核工程，将在加载链路验证通过后分轮迭代。
