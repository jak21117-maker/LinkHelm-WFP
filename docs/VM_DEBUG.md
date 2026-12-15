# beta0.2.4 — VM 内调试 / 验收命令行

> **只在隔离虚拟机内执行。** 宿主机保持干净，不装 WDK、不加载驱动。
> 目标两条：**不蓝屏（内核稳定）** + **真正有网（数据面转发通）**。
> beta0.2.3 的 lab 是"抓包/回注实验"，本身就断网；beta0.2.4 这条 ABI1.1 线是
> **connect-redirect → 本机 relay(18108) → 手机 SOCKS5(8080) → 公网** 的真转发，
> 前提始终是**手机端 HostService 在监听 8080/8081**。手机没起服务 = 必然没网，先查这个。

## 0. 一次性环境准备（VM 内，管理员 PowerShell）

```powershell
# 允许测试签名驱动（VM 专用，需重启）
bcdedit /set testsigning on
bcdedit /set loadoptions DISABLE_INTEGRITY_CHECKS
bcdedit /set TESTSIGNING ON
bcdedit /deletevalue {current} nointegritychecks 2>$null   # 若报找不到可忽略

# 关闭 HVCI / 内存完整性（设置 → 设备安全性 → 核心隔离），或命令行：
#   reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 0 /f
# 改完重启 VM。
Restart-Computer
```

> 若驱动是正式 WHQL 签名，可跳过本节（不要开 testsigning）。

## 1. 编译并签名驱动（VM 内，VS + 匹配 WDK）

在 "VS2026 x64 Native Tools Command Prompt" 里：

```bat
cd driver\linkhelmwfp
msbuild linkhelmwfp.vcxproj /p:Configuration=Release /p:Platform=x64
signtool sign /f test.pfx /p <密码> /fd sha256 linkhelmwfp.sys
copy linkhelmwfp.sys ..\..\LinkHelmWfp.sys
```

> 没有证书可先自签（仅 VM 测试）：
> `makecert /r /n "CN=LinkHelmTest" /h 0 /sv test.pvk test.cer && pvk2pfx /pvk test.pvk /spc test.cer /pfx test.pfx`

## 2. 一键验收（推荐，全部自动）

把 `vm_verify.ps1` 和 `LinkHelm-WFP.exe`、`LinkHelmWfp.sys` 放同一目录，管理员 PowerShell：

```powershell
# 完整验收：驱动加载/卸载 30 次循环 + 蓝屏事件扫描 + 联网检查
# 宿主机模拟手机场景：PhoneIp 固定填 192.168.74.1（VMnet8 网关）
.\vm_verify.ps1 -Cycles 30 -PhoneIp 192.168.74.1

# 只想快速看网络通不通（不碰驱动）
.\vm_verify.ps1 -NetOnly -PhoneIp 192.168.74.1

# 真机 Wi-Fi Direct 场景再改成 192.168.49.1（或手机实际 IP）
# .\vm_verify.ps1 -Cycles 30 -PhoneIp 192.168.49.1

# 只压测驱动稳定性
.\vm_verify.ps1 -Cycles 100 -SkipNet
```

脚本判定标准见文末。

## 3. 手动分步命令（脚本出问题时逐条排查）

### 3.1 驱动生命周期 / 不蓝屏

```powershell
# 看驱动状态
sc.exe query LinkHelmWfp
sc.exe qc LinkHelmWfp
Get-WinEvent -FilterHashtable @{LogName='System';Id=7031,7000,7001} -MaxEvents 10 |
  Select-Object TimeCreated,Id,Message | Format-List

# 手动加载（程序会自动做，这里只做诊断）
sc.exe create LinkHelmWfp type= kernel start= demand binPath= "$PWD\LinkHelmWfp.sys"
sc.exe start LinkHelmWfp
sc.exe query LinkHelmWfp

# 卸载并清理（验证 Cleanup 是否干净）
sc.exe stop LinkHelmWfp
sc.exe delete LinkHelmWfp
Get-ChildItem LinkHelmRuntime -ErrorAction SilentlyContinue   # 应为空/不存在

# 蓝屏检查：最近是否有 bugcheck(1001) 或异常关机(6008)
Get-WinEvent -FilterHashtable @{LogName='System';Id=1001,6008} -MaxEvents 10 |
  Select-Object TimeCreated,Id,Message | Format-List
Get-ChildItem C:\Windows\Minidump\*.dmp -ErrorAction SilentlyContinue |
  Sort-Object LastWriteTime -Descending | Select-Object -First 5 Name,LastWriteTime
```

### 3.2 真正有网（关键）

```powershell
# A. 基线：不加载驱动时 VM 自身能不能上网（桥接/NAT 网卡先确认）
ping 223.5.5.5 -n 4
nslookup www.baidu.com

# B. 手机端服务是否可达 —— 最关键，移植后没网八成是这里
$phone = "192.168.74.1"      # 宿主机模拟手机 = VMnet8 网关；真机 P2P 通常是 192.168.49.1
Test-NetConnection $phone -Port 8080   # SOCKS5 (WFP 模式用)
Test-NetConnection $phone -Port 8081   # HTTP   (Web 模式用；模拟手机脚本已补上)
# 1081 是 SOCKS5 UDP ASSOCIATE 的 UDP 端口，不要用 Test-NetConnection 去测 TCP

# C. Web 模式（无驱动）实测：设系统代理指向手机，看能否取回网页
$orig = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings')
"orig ProxyEnable=$($orig.ProxyEnable) ProxyServer=$($orig.ProxyServer)"
Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ProxyEnable 1
Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ProxyServer "http=$phone`:8081;https=$phone`:8081"
curl.exe -x "http://$phone`:8081" -s -m 15 -o NUL -w "HTTP=%{http_code} ip=%{remote_ip}\n" https://www.baidu.com
# 测完务必恢复原代理：
Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ProxyEnable $orig.ProxyEnable
Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ProxyServer $orig.ProxyServer
```

> **B 步不通怎么办**：手机必须处于 Wi-Fi Direct（不是普通热点 AP），且 LinkHelm App 的
> `HostService` 在前台运行。普通热点只开 NAT，不会监听 8080/8081。IP 也会从 `10.33.37.x`
> 变成 `192.168.49.1`。先在手机上启用 P2P 再重测。

### 3.3 WFP 转发实测

```powershell
# 运行 LinkHelm-WFP.exe → 填手机 IP / 端口 8080 / 账号密码 → 点 Connect
# 看日志 linkhelm.log 是否出现：
#   "[wfp] redirect armed" / "relay listening ...18108" / "SOCKS5 auth ok"
# 另开一个 PowerShell，强制走 relay 测试 IPv4 TCP：
curl.exe -s -m 20 -o NUL -w "HTTP=%{http_code}\n" http://223.5.5.5   # 直连对照
netstat -ano | findstr 18108                                          # relay 是否在监听
```

> 注意：WFP 只转发 **IPv4 TCP**；DNS 走显式回环转发；UDP/QUIC 不在本里程碑内。
> 浏览器若优先走 QUIC，会在 Chrome 里 `chrome://flags` 关掉 "Experimental QUIC protocol" 再测。

## 4. 判定标准

| 检查项 | 通过 |
|---|---|
| 驱动加载/卸载 N 次 | 每次 `sc query` 回到 STOPPED，无 1001/6008 事件，无新 dump |
| 编译告警 | WDK `/W4` 无 error；静态分析（Code Analysis）0 critical |
| 手机服务 | 8080/8081 至少一个 Test-NetConnection = True |
| Web 模式 | curl 经 8081 取回 HTTP 200 |
| WFP 模式 | linkhelm.log 出现 redirect armed + SOCKS5 auth ok，浏览器 IPv4 TCP 可通 |
| 清理 | 退出后 `LinkHelmRuntime\*` 为空，服务 LinkHelmWfp 已删除 |

任何蓝屏：把 `C:\Windows\Minidump\*.dmp` 和 `linkhelm.log` 带回来，用 WinDbg `!analyze -v` 定位。
