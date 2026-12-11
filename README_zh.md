# LinkHelm-WFP

一个**实验性**的 Windows 分支，基于 [LinkHelm](https://github.com/jak21117-maker/LinkHelm) 与
[LinkHelm-exp](https://github.com/jak21117-maker/LinkHelm-exp) 迭代产生。它用一个**自研的小型 Windows
过滤平台（WFP）内核标注驱动**替代第三方抓包 DLL/SYS，同时保留原有的 SOCKS5 / DNS / 文件传输用户态引擎
与 Android 手机端 Host。

> **⚠ 运行前请先读完这一段。** 本项目是研究原型，不是成品。内核驱动仍在开发中，稳定性尚无保证。
> **WFP 模式请只在可随时丢弃重建的虚拟机里、或一台不重要的备用系统上实验，不要在你的主力电脑上跑。**
> 完整风险说明见 [SECURITY.md](SECURITY.md)。`Web（无驱动）` 模式不加载任何内核驱动，普通机器上可放心试用。

## 仓库与 Release 的关系

* `master` 保留 **beta0.1.0** 源码树（Windows 用户态引擎 + WDK 标注驱动源码 + Android App）。
* 当前 **beta0.2.3** 的 Windows 二进制、ABI3 驱动与测试工具以
  [GitHub Release](https://github.com/jak21117-maker/LinkHelm-WFP/releases) 附件形式发布
  （`LinkHelm-wfp_beta0.2.3-win64.zip`）。它们来自 r1 源码线，**不是** `master` 源码的直接替换产物。
  请只用同一套源码树构建，不要混搭。

## 本项目怎么用 WFP（简述）

[WFP（Windows Filtering Platform）](https://learn.microsoft.com/zh-cn/windows/win32/fwp/windows-filtering-platform-start-page)
是微软内置的内核网络过滤框架，并非第三方组件。本项目在 WFP 的 ALE 层注册一个小型**标注驱动（callout）**，
把符合条件的 IPv4 连接与 DNS 引导到本机用户态中继，再走既有 SOCKS5 链路送到手机端。整个过程不创建虚拟网卡、
不改路由、不改系统 DNS——程序只操作自己创建的 WFP 对象。内核侧只有这个标注驱动，SOCKS5、DNS 与界面都在用户态。

## beta0.2.3 能做什么

* **显式连接（Explicit Connect）**：打开 WFP 设备、校验 ABI3 与 r1 能力位、SOCKS5 认证、验证上游 CONNECT，
  然后开启有限范围的 IPv4 抓包/回注实验会话。
* **Web（无驱动）**：静默经手机 HTTP 代理（8081 端口）验证 HTTPS；不加载内核驱动、不打开浏览器、不改系统代理。
* 驱动是**测试签名**的，必须在使用它的那台机器上**手动安装**——见下方[驱动安装](#驱动安装由你自行完成)与 Release 包内 README。
* WFP 目前仍是一个**IPv4、私网、120 秒范围的抓包/回注实验**，不是完整的 ALE 迁移，也不是经过验证的全系统隧道。
  DNS 走显式回环转发，从不修改系统 DNS；普通 UDP/QUIC 本里程碑未验证。

## 驱动安装（由你自行完成）

Release 里的 `.sys` 在注册为内核服务之前**只是一个文件**。内核驱动是**逐机器**的：在 VM 里装了，不会装到宿主机。

```powershell
# 在隔离实验 VM 内，管理员 PowerShell：
.\scripts\Install-WfpDriver.ps1 -DriverPath .\wfp\lh_wfp_lab.sys
.\LinkHelmProbe.exe driver        # 期望 [PASS] WFP ABI3 QUERY
```

当前机器若没有该服务，主程序会报 `error=1060` 并提示改用 Web 模式——这是预期行为，不是 bug。
`wfp/test021.cer` 请**只**导入隔离实验机。

## 目录结构

```
src/, driver/, shared/   beta0.1.0 Windows 用户态引擎 + WDK 标注驱动 + 共享 ABI
android/                 beta0.1.0 Android 手机端（Wi-Fi Direct SOCKS5）
tests/, docs/            协议 / 策略测试、迁移与验证记录
```

## 构建

用户态：C++17，MinGW-w64 或 MSVC；无需 WinDivert DLL/SYS，也无需 WDK 头文件：

```bat
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=<mingw64>/bin/g++.exe
cmake --build build --parallel
```

内核标注驱动：见 `driver/linkhelmwfp/README.md`（VS + 匹配版本 WDK，需签名 `.sys`）。
beta0.2.3 的 r1 构建请用 Release 附带的源码线。

## 验证

`exp_selftest.exe` 与 `relay_policy_test.exe` 无需管理员权限或网络；`wfp_probe.exe` /
`LinkHelmProbe.exe` 为只读诊断。Release 附件包含 SHA-256 校验和。

## 许可

MIT — 衍生自 LinkHelm-exp（MIT）。`simplewall`（GPLv3）仅作只读架构参考，未复制或链接其代码。
详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
