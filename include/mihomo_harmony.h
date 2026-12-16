#pragma once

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

#ifdef __cplusplus
}
#endif
