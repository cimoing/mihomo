# HarmonyOS 动态库

这个目录把当前 mihomo 内核打成动态库，供 HarmonyOS VPN 应用加载。接口对齐 [ClashBox](https://github.com/aizhiguang/ClashBox) 的 `libflclash.so`：系统 `VpnConnection` 创建 TUN，把 fd 交给内核；内核每建立一个出站 socket，都先走 protect，避免流量回环。

`include/mihomo_harmony.h` 是稳定的 C ABI。带 `-tags ohos` 编译时，同一份库还会注册 ClashBox 已经在用的 NAPI 方法（`initClash`、`startTun`、`setFdMap`、`updateConfig`、`getProxies` 等）。

## Linux 上验证

```bash
./library/build-linux.sh
cc -I include library/tests/smoke.c -L library/dist -lmihomo -Wl,-rpath,"$PWD/library/dist" -o /tmp/mihomo-lib-smoke
/tmp/mihomo-lib-smoke
```

产物是 `library/dist/libmihomo.so`。

## HarmonyOS

手机用 `arm64`，模拟器用 `amd64`。本机装了 DevEco Studio 时，脚本会从安装目录里找 `sdk/default/openharmony/native`。Windows 默认目录是 `D:\App\DevEco Studio`，也可以用 `DEVECO_STUDIO_HOME` 改掉。

Windows 上的官方 Go 没有 `GOOS=openharmony`，所以 `build-ohos.ps1` 转到 WSL 编译。WSL 的 `PATH` 里需要 [go1.27.5-ohos](https://github.com/sysit/ohos-go/releases) 的 Linux 包。

```powershell
# 在仓库根目录
.\library\build-ohos.ps1
```

Linux 或 WSL 里也可以直接指定 SDK：

```bash
export OHOS_NATIVE_HOME=/path/to/openharmony/native
export OHOS_ARCH=arm64   # 或 amd64
./library/build-ohos.sh
```

产物：

- `library/dist/arm64-v8a/libmihomo.so`
- `library/dist/arm64-v8a/libflclash.so`（同一文件，给 ClashBox 的 `proxy_core/libs/arm64-v8a` 使用）

脚本会把 gVisor 的 `IsSocketFD` 改成直接返回 false。HarmonyOS 的 VPN fd 拒绝 `Fstat`，不改的话 gVisor 栈打不开 TUN。

需要把支持 `GOOS=openharmony` 的 Go 放在 `PATH` 上，例如 [go1.27.5-ohos](https://github.com/sysit/ohos-go/releases)。它负责把 Go 运行时的 TLS 编成鸿蒙 musl 能加载的通用动态模型；cgo 再加 `-ftls-model=global-dynamic`。不要打开 `tun.enable` 让内核自己创建网卡。

## VPN 调用顺序

1. `mihomo_init(homeDir, callbacks)`。`callbacks.protect` 里调用 `vpnConnection.protect(fd)`。
2. `mihomo_set_state` 写入和 `VpnConnection` 相同的地址，默认 `172.19.0.1/30`，DNS `172.19.0.2`。
3. `mihomo_load_config` 加载 YAML。内核会关掉 `tun.enable`、`auto-route` 和 iptables，由系统 VPN 管路由。
4. `vpnConnection.create` 拿到 fd 后调用 `mihomo_start_tun(fd, mtu)`。
5. 停止时先 `mihomo_stop_tun`，再让系统关掉 VPN。

ClashBox 的异步 protect 也保留着：`startTun` 回调给出 `(id, fd)`，应用 protect 成功后调用 `setFdMap(id)` 或 `mihomo_notify_protected(id)`。配置里的 `tun.stack` 建议用 `gvisor`。

NAPI 侧的 `updateConfig` 仍接受 ClashBox 的 JSON：`profile-id`、`config`、`params`。`profile-id` 为空时，`config` 就是完整配置。
