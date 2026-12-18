#pragma once

/* 本头文件是 HarmonyOS 动态库的 C ABI。
 * library/ 用 Go -buildmode=c-shared 实现这些符号，产物为 libmihomo.so。
 * 带 -tags ohos 时，同一份库还会注册 ClashBox 使用的 NAPI 方法。
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 0 表示成功，非 0 表示失败。失败原因可用 mihomo_last_error 读取。 */

typedef void (*mihomo_log_fn)(int level, const char *message, void *user);
typedef int (*mihomo_protect_fn)(int fd, void *user);

typedef struct mihomo_callbacks {
    mihomo_log_fn log;
    mihomo_protect_fn protect;
    void *user;
} mihomo_callbacks;

const char *mihomo_version(void);

int mihomo_init(const char *home_dir, const mihomo_callbacks *callbacks);
int mihomo_load_config(const char *yaml);
int mihomo_start(void);
int mihomo_stop(void);

int mihomo_start_tun(int fd, int mtu);
int mihomo_stop_tun(void);

int mihomo_set_mode(const char *mode);
int mihomo_select_proxy(const char *group, const char *name);

/* 返回堆上的 UTF-8 字符串，调用方必须用 mihomo_string_free 释放。失败时返回 NULL。 */
char *mihomo_proxies_json(void);
char *mihomo_last_error(void);
void mihomo_string_free(char *value);

/* ClashBox 状态与异步 protect。JSON 写入 tun 地址等字段；成功返回 0。 */
int mihomo_set_state(const char *json);
/* 返回 VpnOptions JSON，调用方必须用 mihomo_string_free 释放。 */
char *mihomo_vpn_options(void);
/* startFlTun 的 protect 回调完成后，用 id 通知核心该 fd 已保护。 */
void mihomo_notify_protected(int64_t id);

/* ClashBox C 入口：fd 为 VPN 设备描述符，callback 为 void (*)(int id, int fd)。 */
void startFlTun(int64_t fd, void *callback);

#ifdef __cplusplus
}
#endif
