#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <process.h>

#ifndef __GNUC__
#define __attribute__(x)
#endif

#include "openconnect.h"

// Dynamic function pointers
typedef struct openconnect_info *(*fn_vpninfo_new)(const char *,
    openconnect_validate_peer_cert_vfn,
    openconnect_write_new_config_vfn,
    openconnect_process_auth_form_vfn,
    openconnect_progress_vfn,
    void *);
typedef void (*fn_vpninfo_free)(struct openconnect_info *);
typedef int (*fn_parse_url)(struct openconnect_info *, const char *);
typedef int (*fn_set_xmlpost)(struct openconnect_info *, int);
typedef int (*fn_set_loglevel)(struct openconnect_info *, int);
typedef int (*fn_disable_dtls)(struct openconnect_info *);
typedef int (*fn_set_option_value)(struct oc_form_opt *, const char *);
typedef int (*fn_obtain_cookie)(struct openconnect_info *);
typedef int (*fn_make_cstp_connection)(struct openconnect_info *);
typedef const char *(*fn_get_cookie)(struct openconnect_info *);
typedef const char *(*fn_get_version)(void);
typedef int (*fn_setup_tun_device)(struct openconnect_info *, const char *, const char *);
typedef int (*fn_mainloop)(struct openconnect_info *, int, int);
typedef SOCKET (*fn_setup_cmd_pipe)(struct openconnect_info *);
typedef int (*fn_get_ip_info)(struct openconnect_info *, const struct oc_ip_info **);
typedef void (*fn_set_stats_handler)(struct openconnect_info *, openconnect_stats_vfn);
typedef int (*fn_init_ssl)(void);

static fn_set_option_value p_set_option_value = NULL;
static SOCKET g_cmd_socket = INVALID_SOCKET;
static int g_cancelled = 0;

struct cli_options {
    char server[512];
    char user[256];
    char password[256];
    char mode[32]; // "system" or "tun"
    char vpnc_script[MAX_PATH];
    int no_dtls;
    int no_cert_check;
    int log_level;
};

static struct cli_options g_opts;

static void log_msg(const char *prefix, const char *fmt, va_list args) {
    printf("%s ", prefix);
    vprintf(fmt, args);
    printf("\n");
    fflush(stdout);
}

static int validate_peer_cert(void *privdata, const char *reason) {
    /* The library calls this only when normal validation has already
       failed, with a non-NULL reason. Returning anything non-zero aborts
       the connection. The old build returned 0 unconditionally, which
       silently accepted every certificate; --no-cert-check now has to be
       requested explicitly. */
    if (!reason) {
        return 0; // Certificate validated normally.
    }
    if (g_opts.no_cert_check) {
        printf("LOG: [CERT] WARNING: accepting unverified certificate (%s)\n", reason);
        fflush(stdout);
        return 0; // Explicitly allow insecure mode.
    }
    printf("ERROR: server certificate rejected: %s\n", reason);
    fflush(stdout);
    return -1;
}

static int write_new_config(void *privdata, const char *buf, int buflen) {
    return 0;
}

static void progress(void *privdata, int level, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    printf("LOG: ");
    vprintf(fmt, args);
    fflush(stdout);
    va_end(args);
}

static void stats_handler(void *privdata, const struct oc_stats *stats) {
    if (stats) {
        printf("STATS: TX_BYTES=%llu RX_BYTES=%llu TX_PKTS=%llu RX_PKTS=%llu\n",
               (unsigned long long)stats->tx_bytes,
               (unsigned long long)stats->rx_bytes,
               (unsigned long long)stats->tx_pkts,
               (unsigned long long)stats->rx_pkts);
        fflush(stdout);
    }
}

static int process_auth_form(void *privdata, struct oc_auth_form *form) {
    struct oc_form_opt *opt;
    printf("LOG: [AUTH] Auth form received: %s\n", form->message ? form->message : "");
    fflush(stdout);

    for (opt = form->opts; opt; opt = opt->next) {
        if (opt->type == OC_FORM_OPT_TEXT) {
            if (strlen(g_opts.user) > 0) {
                printf("LOG: [AUTH] Providing username '%s' for field '%s'\n", g_opts.user, opt->name ? opt->name : "");
                fflush(stdout);
                p_set_option_value(opt, g_opts.user);
            }
        } else if (opt->type == OC_FORM_OPT_PASSWORD) {
            if (strlen(g_opts.password) > 0) {
                printf("LOG: [AUTH] Providing password for field '%s'\n", opt->name ? opt->name : "");
                fflush(stdout);
                p_set_option_value(opt, g_opts.password);
            }
        }
    }
    return OC_FORM_RESULT_OK;
}

static void trigger_cancel(void) {
    if (g_cmd_socket != INVALID_SOCKET && !g_cancelled) {
        g_cancelled = 1;
        char cmd = OC_CMD_CANCEL;
        printf("LOG: Sending cancel signal to OpenConnect engine...\n");
        fflush(stdout);
        send(g_cmd_socket, &cmd, 1, 0);
    }
}

static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            printf("LOG: Termination signal caught, shutting down tunnel...\n");
            fflush(stdout);
            trigger_cancel();
            return TRUE;
        default:
            return FALSE;
    }
}

static unsigned __stdcall stats_ticker_thread(void *arg) {
    /* The library only invokes the stats handler when it receives
       OC_CMD_STATS on the command pipe, so poll once a second. */
    while (!g_cancelled) {
        Sleep(1000);
        if (g_cancelled || g_cmd_socket == INVALID_SOCKET) {
            break;
        }
        char cmd = OC_CMD_STATS;
        if (send(g_cmd_socket, &cmd, 1, 0) != 1) {
            break;
        }
    }
    return 0;
}

static unsigned __stdcall stdin_listener_thread(void *arg) {
    char line[256];
    while (fgets(line, sizeof(line), stdin)) {
        // Strip newline
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n')) {
            line[--len] = '\0';
        }
        if (_stricmp(line, "stop") == 0 || _stricmp(line, "quit") == 0 || _stricmp(line, "exit") == 0) {
            printf("LOG: Received '%s' command from client, cancelling tunnel...\n", line);
            fflush(stdout);
            trigger_cancel();
            break;
        }
    }
    // If stdin was closed
    if (!g_cancelled) {
        trigger_cancel();
    }
    return 0;
}

static void print_usage(const char *prog) {
    printf("OpenConnect Core Engine\n");
    printf("Usage: %s --server <url> [options]\n", prog);
    printf("Options:\n");
    printf("  --server <url>         VPN Server address (e.g. vpn.example.com or https://...)\n");
    printf("  --user <name>          VPN Username\n");
    printf("  --password <pass>      VPN Password\n");
    printf("  --mode <system|tun>    Routing mode: system (default gateway) or tun (split-route)\n");
    printf("  --no-dtls              Disable DTLS/UDP (forces CSTP/TCP; recommended)\n");
    printf("  --allow-dtls           Enable DTLS/UDP\n");
    printf("  --no-cert-check        Bypass server SSL certificate verification\n");
    printf("  --vpnc-script <path>   Path to vpnc-script.js\n");
    printf("  --log-level <0-3>      Logging verbosity (0=err, 1=info, 2=debug, 3=trace)\n");
}

int main(int argc, char **argv) {
    // Default options
    memset(&g_opts, 0, sizeof(g_opts));
    strcpy(g_opts.mode, "system");
    g_opts.no_dtls = 1;
    g_opts.no_cert_check = 0;
    g_opts.log_level = 1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) {
            strncpy(g_opts.server, argv[++i], sizeof(g_opts.server) - 1);
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            strncpy(g_opts.user, argv[++i], sizeof(g_opts.user) - 1);
        } else if (strcmp(argv[i], "--password") == 0 && i + 1 < argc) {
            strncpy(g_opts.password, argv[++i], sizeof(g_opts.password) - 1);
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            strncpy(g_opts.mode, argv[++i], sizeof(g_opts.mode) - 1);
        } else if (strcmp(argv[i], "--vpnc-script") == 0 && i + 1 < argc) {
            strncpy(g_opts.vpnc_script, argv[++i], sizeof(g_opts.vpnc_script) - 1);
        } else if (strcmp(argv[i], "--no-dtls") == 0) {
            g_opts.no_dtls = 1;
        } else if (strcmp(argv[i], "--allow-dtls") == 0) {
            g_opts.no_dtls = 0;
        } else if (strcmp(argv[i], "--no-cert-check") == 0) {
            g_opts.no_cert_check = 1;
        } else if (strcmp(argv[i], "--log-level") == 0 && i + 1 < argc) {
            g_opts.log_level = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

    if (strlen(g_opts.server) == 0) {
        fprintf(stderr, "Error: --server is required.\n");
        print_usage(argv[0]);
        return 1;
    }

    // Determine base directory of executable
    char exe_dir[MAX_PATH];
    GetModuleFileNameA(NULL, exe_dir, sizeof(exe_dir));
    char *last_slash = strrchr(exe_dir, '\\');
    if (last_slash) *last_slash = '\0';

    // Add executable dir to DLL search path
    SetDllDirectoryA(exe_dir);

    // If vpnc-script not specified, default to same directory
    if (strlen(g_opts.vpnc_script) == 0) {
        snprintf(g_opts.vpnc_script, sizeof(g_opts.vpnc_script), "%s\\vpnc-script.js", exe_dir);
    }

    // Check for wintun.dll and libopenconnect-5.dll
    char dll_path[MAX_PATH];
    snprintf(dll_path, sizeof(dll_path), "%s\\libopenconnect-5.dll", exe_dir);

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        printf("STATUS: ERROR\n");
        printf("LOG: Failed to initialize Winsock (WSAStartup)\n");
        return 1;
    }

    HMODULE hLib = LoadLibraryA(dll_path);
    if (!hLib) {
        // Try fallback to "bin\libopenconnect-5.dll"
        snprintf(dll_path, sizeof(dll_path), "%s\\bin\\libopenconnect-5.dll", exe_dir);
        hLib = LoadLibraryA(dll_path);
        if (!hLib) {
            printf("STATUS: ERROR\n");
            printf("LOG: Could not load libopenconnect-5.dll from '%s', error: %lu\n", dll_path, GetLastError());
            return 1;
        }
    }

    // Resolve symbols
    fn_get_version p_get_version = (fn_get_version)GetProcAddress(hLib, "openconnect_get_version");
    fn_vpninfo_new p_vpninfo_new = (fn_vpninfo_new)GetProcAddress(hLib, "openconnect_vpninfo_new");
    fn_vpninfo_free p_vpninfo_free = (fn_vpninfo_free)GetProcAddress(hLib, "openconnect_vpninfo_free");
    fn_parse_url p_parse_url = (fn_parse_url)GetProcAddress(hLib, "openconnect_parse_url");
    fn_set_xmlpost p_set_xmlpost = (fn_set_xmlpost)GetProcAddress(hLib, "openconnect_set_xmlpost");
    fn_set_loglevel p_set_loglevel = (fn_set_loglevel)GetProcAddress(hLib, "openconnect_set_loglevel");
    fn_disable_dtls p_disable_dtls = (fn_disable_dtls)GetProcAddress(hLib, "openconnect_disable_dtls");
    p_set_option_value = (fn_set_option_value)GetProcAddress(hLib, "openconnect_set_option_value");
    fn_obtain_cookie p_obtain_cookie = (fn_obtain_cookie)GetProcAddress(hLib, "openconnect_obtain_cookie");
    fn_make_cstp_connection p_make_cstp = (fn_make_cstp_connection)GetProcAddress(hLib, "openconnect_make_cstp_connection");
    fn_setup_tun_device p_setup_tun = (fn_setup_tun_device)GetProcAddress(hLib, "openconnect_setup_tun_device");
    fn_mainloop p_mainloop = (fn_mainloop)GetProcAddress(hLib, "openconnect_mainloop");
    fn_setup_cmd_pipe p_setup_cmd_pipe = (fn_setup_cmd_pipe)GetProcAddress(hLib, "openconnect_setup_cmd_pipe");
    fn_get_ip_info p_get_ip_info = (fn_get_ip_info)GetProcAddress(hLib, "openconnect_get_ip_info");
    fn_set_stats_handler p_set_stats = (fn_set_stats_handler)GetProcAddress(hLib, "openconnect_set_stats_handler");
    fn_init_ssl p_init_ssl = (fn_init_ssl)GetProcAddress(hLib, "openconnect_init_ssl");

    if (!p_vpninfo_new || !p_parse_url || !p_obtain_cookie || !p_make_cstp || !p_setup_tun || !p_mainloop) {
        printf("STATUS: ERROR\n");
        printf("LOG: Required symbols missing from libopenconnect-5.dll\n");
        return 1;
    }

    if (p_init_ssl) p_init_ssl();

    printf("LOG: Loaded OpenConnect engine %s\n", p_get_version ? p_get_version() : "(unknown)");
    printf("STATUS: CONNECTING\n");
    fflush(stdout);

    // Pass routing mode to vpnc-script via environment
    _putenv_s("VPN_MODE", g_opts.mode);
    _putenv_s("LOG_LEVEL", "1");

    struct openconnect_info *vpninfo = p_vpninfo_new(
        "OpenConnect Portable Windows Client",
        validate_peer_cert,
        write_new_config,
        process_auth_form,
        progress,
        NULL
    );

    if (!vpninfo) {
        printf("STATUS: ERROR\n");
        printf("LOG: Failed to create openconnect vpninfo instance\n");
        return 1;
    }

    p_set_loglevel(vpninfo, g_opts.log_level);
    p_set_xmlpost(vpninfo, 1);

    if (g_opts.no_dtls) {
        printf("LOG: Disabling DTLS (forcing CSTP over TLS/TCP for rock-solid reliability)\n");
        p_disable_dtls(vpninfo);
    }

    if (p_set_stats) {
        p_set_stats(vpninfo, stats_handler);
    }

    // Set up cancellation pipe
    if (p_setup_cmd_pipe) {
        g_cmd_socket = p_setup_cmd_pipe(vpninfo);
        if (g_cmd_socket != INVALID_SOCKET) {
            SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
            _beginthreadex(NULL, 0, stdin_listener_thread, NULL, 0, NULL);
            _beginthreadex(NULL, 0, stats_ticker_thread, NULL, 0, NULL);
        }
    }

    // Format server URL if missing protocol
    char full_url[600];
    if (strncmp(g_opts.server, "https://", 8) != 0 && strncmp(g_opts.server, "http://", 7) != 0) {
        snprintf(full_url, sizeof(full_url), "https://%s", g_opts.server);
    } else {
        strncpy(full_url, g_opts.server, sizeof(full_url) - 1);
    }

    printf("LOG: Target gateway URL: %s\n", full_url);
    if (p_parse_url(vpninfo, full_url) != 0) {
        printf("STATUS: ERROR\n");
        printf("LOG: Failed to parse server URL: %s\n", full_url);
        p_vpninfo_free(vpninfo);
        return 1;
    }

    printf("STATUS: AUTHENTICATING\n");
    fflush(stdout);

    int cookie_res = p_obtain_cookie(vpninfo);
    if (cookie_res != 0) {
        printf("STATUS: ERROR\n");
        printf("LOG: Authentication failed (code %d). Please check username, password, or server status.\n", cookie_res);
        p_vpninfo_free(vpninfo);
        return 1;
    }

    printf("LOG: Authentication succeeded. Establishing CSTP data tunnel...\n");
    int cstp_res = p_make_cstp(vpninfo);
    if (cstp_res != 0) {
        printf("STATUS: ERROR\n");
        printf("LOG: CSTP connection establishment failed (code %d)\n", cstp_res);
        p_vpninfo_free(vpninfo);
        return 1;
    }

    // Retrieve IP parameters
    const struct oc_ip_info *ip_info = NULL;
    if (p_get_ip_info && p_get_ip_info(vpninfo, &ip_info) == 0 && ip_info) {
        printf("INFO: IP=%s\n", ip_info->addr ? ip_info->addr : "");
        printf("INFO: NETMASK=%s\n", ip_info->netmask ? ip_info->netmask : "");
        printf("INFO: MTU=%d\n", ip_info->mtu);
        if (ip_info->dns[0]) {
            printf("INFO: DNS=%s%s%s\n",
                   ip_info->dns[0],
                   ip_info->dns[1] ? ", " : "",
                   ip_info->dns[1] ? ip_info->dns[1] : "");
        }
        fflush(stdout);
    }

    printf("STATUS: ESTABLISHING\n");
    printf("LOG: Creating virtual network adapter and setting up routing (Mode: %s)...\n", g_opts.mode);
    printf("LOG: Using VPNC script: %s\n", g_opts.vpnc_script);
    fflush(stdout);

    int tun_res = p_setup_tun(vpninfo, g_opts.vpnc_script, "OpenConnectTUN");
    if (tun_res != 0) {
        printf("STATUS: ERROR\n");
        printf("LOG: Failed to set up TUN adapter (code %d). Note: Administrator privileges are required to configure network devices.\n", tun_res);
        p_vpninfo_free(vpninfo);
        return 1;
    }

    printf("STATUS: CONNECTED\n");
    printf("LOG: VPN Tunnel is active and connected! Entering packet processing loop.\n");
    fflush(stdout);

    // Enter mainloop (pumps packets until cancel command or disconnection)
    int main_res = p_mainloop(vpninfo, 300, 10);
    printf("LOG: Main packet loop finished (code %d)\n", main_res);

    printf("STATUS: DISCONNECTED\n");
    printf("LOG: VPN session ended cleanly.\n");
    fflush(stdout);

    p_vpninfo_free(vpninfo);
    WSACleanup();
    return 0;
}

