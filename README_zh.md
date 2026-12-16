# LinkHelm-WFP

一个**实验性**的 Windows 分支，基于 [LinkHelm](https://github.com/jak21117-maker/LinkHelm) 与
[LinkHelm-exp](https://github.com/jak21117-maker/LinkHelm-exp) 迭代产生。它用一个**自研的小型 Windows
过滤平台（WFP）内核标注驱动**实现真正的连接级重定向，同时保留原有的 SOCKS5 / DNS / 文件传输用户态引擎
与 Android 手机端 Host。

> **⚠ 运行前请先读完这一段。** 本项目是研究原型，不是成品。WFP 模式会加载内核驱动，仍在开发中。
> **请只在可随时丢弃重建的虚拟机里、或一台不重要的备用系统上实验，不要在你的主力电脑上跑。**
> 完整风险说明见 [SECURITY.md](SECURITY.md)。`Web（无驱动）` 模式不加载任何内核驱动，普通机器上可放心试用。

## 稳定性——2026-12-16 在 Windows 11 虚拟机里的实测结论

v0.3.0 在隔离的 Windows 11 VM 里完成了一次端到端验收：

* **连续 30 次驱动加载/卸载压测——零失败**，无蓝屏、无异常关机、无崩溃转储。
  **整个测试过程中没有观察到任何蓝屏或系统崩溃风险。**
* 数据面用真实流量完整闭环验证：内核连接重定向 → 本机中继 → 手机 SOCKS5 → 外网
  （`TCP_VERIFIED`）；中继监听口全程在线，链路承载了真实 HTTP 流量。
* 手机端 SOCKS5（8080）与 Web 代理（8081）经链路真实拉取均返回 HTTP 200。
* 本稳定版**比上一版更稳定**——更早的版本在高负载下偶发崩溃。

WFP 模式仍是实验性质，本次验收也是有边界的实验室运行——"请用虚拟机或备用机"的建议依然有效。

## 仓库与 Release 的关系

* `master` 保存 v0.3.0 源码线（Windows 用户态引擎 + WFP 标注驱动 + Android App），
  包含 2026-12-16 验收运行所验证的全部加固。
* **v0.3.0** 的 Windows 运行包与对应源码快照以
  [GitHub Release](https://github.com/jak21117-maker/LinkHelm-WFP/releases) 附件形式发布
  （`LinkHelm-WFP-v0.3.0-win64.zip`、`LinkHelm-WFP-v0.3.0-source.zip`、`SHA256SUMS.txt`）。
  Release 说明里有详细的验收报告与运行机器要求。

## 本项目怎么用 WFP（简述）

[WFP（Windows Filtering Platform）](https://learn.microsoft.com/zh-cn/windows/win32/fwp/windows-filtering-platform-start-page)
是微软内置的内核网络过滤框架，并非第三方组件。本项目在 WFP 的 ALE 连接重定向层注册一个小型
**标注驱动（callout）**：符合条件的 IPv4 新连接在内核里被改道到本机用户态中继，中继再经带认证的既有
SOCKS5 链路送到手机端。整个过程不创建虚拟网卡、不改路由、不改系统 DNS——程序只操作自己创建的 WFP 对象。
内核侧只有这个标注驱动，SOCKS5、DNS 与界面都在用户态。

## v0.3.0 能做什么

* **真正的连接级重定向**——驱动在 ALE connect-redirect 层改写新的 IPv4 连接请求，并通过 WFP 重定向
  上下文把原始目的地交给本机中继，是持久的、按会话管理的重定向路径。
* **驱动服务全程自管**——不再需要手动 `sc create` / 安装脚本。点 Connect 时程序自动把 `.sys`
  暂存到自己目录、注册并启动内核服务；Disconnect 时停止、删除服务并清掉暂存副本，
  机器保持来时的样子。
* **DNS 回环转发**——DNS 由显式回环转发器（127.0.0.1:15353）服务，从不修改系统 DNS；
  普通 UDP/QUIC 本里程碑未验证。
* **Web（无驱动）**：静默经手机 HTTP 代理（8081 端口）验证 HTTPS；不加载内核驱动、不改系统代理。
* **v0.3.0 加固项**——兼容 HVCI 的不可执行内核内存池、干净机器首次运行的运行时目录创建、
  最小权限服务访问、显式驱动 ABI 握手、64 位计数器、可重试的清理流程、完整动态长度路径，
  以及自包含（静态链接）的可执行文件——不依赖外部运行时 DLL。
* 驱动是**测试签名**的（发布包里带自签证书）。见下方[自签名](#自签名每台机器一次)。

## 自签名（每台机器一次）

发布包里的 `.sys` 用自签测试证书签名，所以新机器需要一次性的配置（证书 `.cer` 就在包里）：

```powershell
# 管理员 PowerShell，每台机器一次（做完重启一次）：
bcdedit /set testsigning on

# 把包里的测试证书导入本机信任库：
Import-Certificate -FilePath .\LinkHelmTest.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath .\LinkHelmTest.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher

# 之后把 LinkHelm-WFP.exe 和 LinkHelmWfp.sys 放同一目录，以管理员身份运行 exe 即可。
```

如果开启了 **HVCI / 内存完整性**，即便是测试签名驱动也会被拒绝——请关闭该功能（或在关闭它的 VM 里运行）。
配置过一次的机器以后直接运行即可——不需要任何后续步骤、不需要再重启。
想做到"任何机器双击直接跑"，长期路径是走微软正式签名（WHQL attestation 免费，经硬件开发者计划提交）。

## 手机端

Windows 客户端与 **LinkHelm-exp 安卓 App** 配对（同一套 RFC 1929 认证的 SOCKS5 Host）：
从 [LinkHelm-exp releases](https://github.com/jak21117-maker/LinkHelm-exp/releases) 下载 APK，
在手机上启动 Host 服务，然后把 Windows 端指向手机的 IP 和它显示的 SOCKS5 账号密码即可。

## 目录结构

```
src/, driver/, shared/   v0.3.0 Windows 用户态引擎 + WFP 标注驱动 + 共享 ABI
android/                 Android 手机端（Wi-Fi Direct / 局域网 SOCKS5，RFC 1929）
tests/, docs/            协议 / 策略测试、迁移与验证记录
```

## 构建

用户态：C++17，MinGW-w64 或 MSVC；无需 WinDivert DLL/SYS，也无需 WDK 头文件：

```bat
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=<mingw64>/bin/g++.exe
cmake --build build --parallel
```

内核标注驱动：见 `driver/linkhelmwfp/README.md`（VS Build Tools + 对应 WDK 也可按 Release 说明里的
`cl`/`link` 直编命令行构建；`.sys` 加载前必须签名）。

## 验证

`exp_selftest.exe` 与 `relay_policy_test.exe` 无需管理员权限或网络；`wfp_probe.exe` /
`LinkHelmProbe.exe` 为只读诊断。Release 附件包含 SHA-256 校验和。

## 许可

MIT — 衍生自 LinkHelm-exp（MIT）。`simplewall`（GPLv3）仅作只读架构参考，未复制或链接其代码。
详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
