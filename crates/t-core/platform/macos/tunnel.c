// Only the utun allocation and interface/route configuration require root.
// The controller and Mihomo run with the connecting application's credentials.
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <unistd.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

static int command(char *const args[]) {
    pid_t pid = fork();
    if (pid == 0) { execv(args[0], args); _exit(127); }
    int status = 0;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status);
}

int main(int argc, char **argv) {
    if (argc != 8 || geteuid() != 0) return 1;
    int control = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    if (strlcpy(addr.sun_path, argv[1], sizeof(addr.sun_path)) >= sizeof(addr.sun_path) ||
        connect(control, (void *)&addr, sizeof(addr)) < 0) return 2;
    uid_t uid; gid_t gid; pid_t peer;
    socklen_t size = sizeof(peer);
    if (getpeereid(control, &uid, &gid) || !uid ||
        getsockopt(control, SOL_LOCAL, LOCAL_PEERPID, &peer, &size) || peer != atoi(argv[2])) return 3;
    int tun = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    struct ctl_info ctl = {};
    strlcpy(ctl.ctl_name, UTUN_CONTROL_NAME, sizeof(ctl.ctl_name));
    if (ioctl(tun, CTLIOCGINFO, &ctl) < 0) return 4;
    struct sockaddr_ctl sa = {.sc_len = sizeof(sa), .sc_family = AF_SYSTEM,
        .ss_sysaddr = AF_SYS_CONTROL, .sc_id = ctl.ctl_id };
    if (connect(tun, (void *)&sa, sizeof(sa)) < 0) return 5;
    char name[IFNAMSIZ] = {}; size = sizeof(name);
    if (getsockopt(tun, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &size) < 0) return 6;
    if (!command((char *[]){"/sbin/ifconfig", name, "inet", "198.18.0.1", "198.18.0.1", "mtu", "1500", "up", NULL})) return 7;
    // Leave the physical default route in place for the core's outbound sockets.
    const char *v4[] = {"0.0.0.0/1", "128.0.0.0/1"};
    for (int i = 0; i < 2; ++i)
        if (!command((char *[]){"/sbin/route", "-qn", "add", "-net", (char *)v4[i], "-interface", name, NULL})) return 8;
    if (!strcmp(argv[7], "6")) {
        if (!command((char *[]){"/sbin/ifconfig", name, "inet6", "fdfe:dcba:9876::1", "prefixlen", "64", "alias", NULL})) return 9;
        const char *v6[] = {"::/1", "8000::/1"};
        for (int i = 0; i < 2; ++i)
            if (!command((char *[]){"/sbin/route", "-qn", "add", "-inet6", (char *)v6[i], "-interface", name, NULL})) return 10;
    }
    if (setgroups(1, &gid) || setgid(gid) || setuid(uid) || !seteuid(0)) return 11;
    // No paths supplied by the client are opened or executed with elevated privileges.
    if (chdir(argv[4]) < 0) return 12;
    int log = open(argv[6], O_WRONLY | O_APPEND | O_NOFOLLOW, 0600);
    if (log < 0) return 12;
    pid_t child = fork();
    if (!child) {
        close(control);
        if (dup2(tun, 3) < 0 || dup2(log, 1) < 0 || dup2(log, 2) < 0) _exit(126);
        if (tun != 3) close(tun);
        if (log > 3) close(log);
        execl(argv[3], argv[3], "-d", argv[4], "-f", argv[5], (char *)NULL);
        _exit(127);
    }
    close(tun); close(log);
    if (child < 0) return 13;
    // The owner's socket closes even if the GUI crashes. Never leave routes or an orphan core.
    struct pollfd watch = { .fd = control, .events = POLLIN };
    int status;
    if (write(control, "R", 1) == 1) {
        while (poll(&watch, 1, 200) == 0) {
            if (waitpid(child, &status, WNOHANG) == child) return 0;
        }
    }
    kill(child, SIGTERM);
    for (int i = 0; i < 20; ++i) {
        if (waitpid(child, &status, WNOHANG) == child) return 0;
        usleep(50000);
    }
    kill(child, SIGKILL); waitpid(child, &status, 0);
    return 0;
}
