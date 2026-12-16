# mihomo HarmonyOS Rust 内核子集

这个目录是面向 HarmonyOS 的 Rust 动态库实现，和现有 Go 内核并行，不替换仓库里的 Go 代码。

## 产物

- `mihomo-core`：配置子集、规则、direct / VMess / Hysteria2 出站、mixed 入站、TUN 与 fake-ip DNS
- `mihomo-ffi`：生成 `libmihomo_harmony.so`，C ABI 见 `include/mihomo_harmony.h`

当前阶段先在 Linux 上验证 `cdylib`。HarmonyOS 交叉编译目标是 `aarch64-unknown-linux-ohos`，需要 OHOS NDK，这台机器上还没有。

## 构建

```bash
cd rust
cargo test
cargo build -p mihomo-ffi
cc -I ../include tests/abi_smoke.c -L target/debug -lmihomo_harmony -Wl,-rpath,$PWD/target/debug -o /tmp/mihomo-abi-smoke
/tmp/mihomo-abi-smoke
```

动态库位于 `rust/target/debug/libmihomo_harmony.so`。

Linux 上还可以跑两类联调：

- `python3 tests/interop.py`：用本仓库编译出的 Go 内核做 VMess / Hysteria2 服务端，Rust 客户端经 mixed 端口访问本地 HTTP。
- `sudo python3 tests/tun_smoke.py`：创建 TUN，验证 fake-ip DNS 和 TCP 转发。

## C ABI

调用顺序：

1. `mihomo_init`
2. `mihomo_load_config`
3. `mihomo_start`
4. 可选 `mihomo_start_tun(fd, mtu)`。`fd` 必须是原始 IP 包的 TUN 描述符，HarmonyOS 侧来自 `VpnConnection.create`
5. 出站 socket 创建后、连接前，通过 `protect` 回调保护 fd，避免流量回到 TUN

返回的字符串用 `mihomo_string_free` 释放。

## 已实现范围

- 出站：`direct`、`reject`、`vmess`（TCP / WebSocket，可选 TLS）、`hysteria2`（含 Salamander）
- 规则：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`MATCH`
- 代理组：`select`
- 入站：本机 mixed（SOCKS5 CONNECT 与 HTTP CONNECT）
- TUN：IPv4 TCP 透明转发、UDP 转发、fake-ip DNS

VMess 的 UDP 暂不转发。Hysteria2 端口跳跃目前按时间片选择端口，会话中途不切换。
