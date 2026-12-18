#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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

static int port_open(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    int result;
    if (fd < 0) {
        return 0;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    result = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    return result == 0;
}

int main(void) {
    const char *version = mihomo_version();
    if (version == NULL || strstr(version, "mihomo") == NULL) {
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
        "log-level: warning\n"
        "ipv6: false\n"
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
    if (!port_open(17890)) {
        fprintf(stderr, "mixed port 17890 is not accepting connections\n");
        mihomo_stop();
        return 1;
    }

    char *json = mihomo_proxies_json();
    if (json == NULL || strstr(json, "PROXY") == NULL) {
        fprintf(stderr, "proxies json missing group\n");
        mihomo_string_free(json);
        mihomo_stop();
        return 1;
    }
    mihomo_string_free(json);

    if (mihomo_set_state("{\"tunIp\":\"172.19.0.1/30\",\"ipv6\":false}") != 0) {
        return fail("state");
    }
    char *options = mihomo_vpn_options();
    if (options == NULL || strstr(options, "172.19.0.1/30") == NULL) {
        fprintf(stderr, "vpn options missing tun address\n");
        mihomo_string_free(options);
        return 1;
    }
    mihomo_string_free(options);

    if (mihomo_stop() != 0) {
        return fail("stop");
    }
    if (port_open(17890)) {
        fprintf(stderr, "mixed port still open after stop\n");
        return 1;
    }
    if (mihomo_load_config("proxies:\n  - name: bad\n    type: not-a-proxy\n") == 0) {
        fprintf(stderr, "invalid proxy should fail\n");
        return 1;
    }

    printf("abi smoke ok, logs=%d\n", g_logs);
    return 0;
}
