#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mihomo_harmony.h"

static int g_logs = 0;

static void on_log(int level, const char *message, void *user) {
    (void)level;
    (void)user;
    if (message != NULL) {
        g_logs += 1;
    }
}

static int on_protect(int fd, void *user) {
    (void)fd;
    (void)user;
    return 0;
}

static int fail(const char *step) {
    char *err = mihomo_last_error();
    fprintf(stderr, "%s failed: %s\n", step, err ? err : "");
    mihomo_string_free(err);
    return 1;
}

int main(void) {
    const char *version = mihomo_version();
    if (version == NULL || strstr(version, "mihomo-harmony-rust") == NULL) {
        fprintf(stderr, "unexpected version\n");
        return 1;
    }

    mihomo_callbacks callbacks = {
        .log = on_log,
        .protect = on_protect,
        .user = NULL,
    };
    if (mihomo_init("/tmp/mihomo-harmony-smoke", &callbacks) != 0) {
        return fail("init");
    }

    const char *yaml =
        "mixed-port: 17890\n"
        "mode: rule\n"
        "proxies:\n"
        "  - name: hy2-node\n"
        "    type: hysteria2\n"
        "    server: 127.0.0.1\n"
        "    port: 443\n"
        "    password: secret\n"
        "proxy-groups:\n"
        "  - name: PROXY\n"
        "    type: select\n"
        "    proxies: [hy2-node, DIRECT]\n"
        "rules:\n"
        "  - MATCH,DIRECT\n";
    if (mihomo_load_config(yaml) != 0) {
        return fail("load");
    }
    if (mihomo_select_proxy("PROXY", "DIRECT") != 0) {
        return fail("select");
    }
    if (mihomo_set_mode("direct") != 0) {
        return fail("mode");
    }
    if (mihomo_start() != 0) {
        return fail("start");
    }

    char *json = mihomo_proxies_json();
    if (json == NULL || strstr(json, "PROXY") == NULL) {
        fprintf(stderr, "proxies json missing group\n");
        mihomo_string_free(json);
        mihomo_stop();
        return 1;
    }
    mihomo_string_free(json);

    if (mihomo_stop() != 0) {
        return fail("stop");
    }
    if (mihomo_load_config("proxies:\n  - name: bad\n    type: ss\n") == 0) {
        fprintf(stderr, "unsupported proxy should fail\n");
        return 1;
    }

    printf("abi smoke ok, logs=%d\n", g_logs);
    return 0;
}
