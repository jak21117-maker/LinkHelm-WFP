# LinkHelm-WFP

基于 **LinkHelm-exp v0.6.0** 完整源码的私有分支（beta0.1.0）。仅退役
WinDivert 抓包/回注数据面，改用 **Windows 过滤平台（WFP）连接级重定向**；
其余核心功能按审计意见逐文件修复适配，手机端 SOCKS5 Host 保持不变。

> **能力声明（beta0.1.0）**：TCP 连接由 WFP 连接级重定向接管，首个重定向
> 会话成功后界面显示 TCP_VERIFIED。DNS 由引擎内置的**本机回环转发服务**
> （127.0.0.1，端口见日志）经手机 SOCKS5 UDP ASSOCIATE 提供——不修改系统
> DNS 配置。普通 UDP/QUIC **尚未验证**。

## 数据路径

```
授权应用 -> Windows TCP/IP -> WFP ALE_CONNECT_REDIRECT_V4 标注驱动
        -> 本机 127.0.0.1:18108 中继 -> SOCKS5 客户端（RFC 1928/1929）
        -> Android Host -> 互联网

DNS（显式服务，非透明接管）：
本机应用 -> 127.0.0.1:15353 UDP -> SOCKS5 UDP ASSOCIATE
        -> 公共解析器 -> 校验应答 -> 返回调用方
```

## 目录

```
src/      原六个用户态 C++ 单元 + WFP 后端/服务控制 + DNS 协议辅助
driver/   独立 WDK 连接重定向标注驱动（源码 + INF + 工程文件）
shared/   内核/用户态共用 GUID、IOCTL 与重定向上下文结构
android/  v0.6.0 手机端，仅产品级适配，协议未改写
tests/    协议、策略、只读驱动诊断
docs/     迁移设计、验证记录、依赖声明
```

## 构建

用户态：C++17，MinGW-w64 或 MSVC（命令见 `README.md`）。不依赖 WinDivert，
也不依赖 WDK 头文件。

内核驱动：见 `driver/linkhelmwfp/README.md`，需要匹配版本的 VS + WDK，并
将已签名的 `linkhelmwfp.sys` 放在 exe 同目录。测试签名仅限专用测试机；
启用 HVCI 的环境要求 WHQL 签名。

## 约束

* Windows 10/11 x64，加载驱动与 BFE 会话需要管理员权限。
* WFP 对象在动态会话中创建；程序退出（或崩溃）后只清理本产品对象。
* 不创建虚拟网卡，不修改路由、系统 DNS 与系统代理，不动其它产品的防火墙规则。
* DNS：使用日志中的回环转发端口（或保留原生 DNS，若当前网络可用）；
  透明接管系统 DNS 不在本期范围。
* 普通 UDP（非 DNS）与 QUIC：尚未迁移到 WFP，未验证。

## 验证

`exp_selftest.exe`、`relay_policy_test.exe` 无需管理员或网络；
`wfp_probe.exe` 只读。详见 `docs/TEST_EVIDENCE.md`。

## 许可

MIT。`simplewall`（GPLv3）仅作只读架构参考，未复制或链接其代码。
详见 `THIRD_PARTY_NOTICES.md`。
