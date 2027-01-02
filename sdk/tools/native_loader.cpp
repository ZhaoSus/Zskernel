/*
 * ZSLoaderDriver - self-contained native loader for the ZS kernel module.
 *
 * The six per-KMI module images are embedded at build time
 * (dfm_native_modules.h) as zlib-compressed, XOR-obfuscated blobs. They are
 * decoded and SHA-256 verified in memory and loaded with memfd_create() +
 * finit_module(), so no .ko file is ever written to the filesystem and no
 * shell or insmod is involved. The menu, banner and status flow mirror the old
 * shell loader.
 */
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/system_properties.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <termios.h>
#include <unistd.h>
#include <zlib.h>

#include "t3_client.h"

#if defined(ZSKERNEL_EMBEDDED_MODULES)
#include "dfm_native_modules.h"
#else
#error "dfm_native_modules.h is required"
#endif

#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#ifndef __NR_finit_module
#define __NR_finit_module 273
#endif
#ifndef __NR_syslog
#define __NR_syslog 116
#endif
#ifndef __NR_delete_module
#define __NR_delete_module 106
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

static constexpr long kO_NONBLOCK = 0x800;
static constexpr unsigned long kDfmInstallMagic1 = 0x44464D50UL;
static constexpr unsigned long kDfmInstallMagic2 = 0x504D4644UL;
static constexpr unsigned long kDfmModuleIocExposeUnload = _IO('D', 47);
struct DfmBatchProbeReq {
    int32_t pid;
    uint32_t count;
    uint64_t segs;
    uint64_t total;
    uint32_t flags;
    uint32_t reserved;
};
static constexpr unsigned long kDfmMemIocReadBatch =
    _IOWR('D', 43, DfmBatchProbeReq);
static constexpr const char* kDfmPrepareUnloadPath =
    "/sys/module/dfm/parameters/prepare_unload";
static constexpr const char* kVersion = DFM_EMBEDDED_MODULE_VERSION;
static constexpr const char* kTgUrl = "https://t.me/BAIFRE";
static constexpr unsigned int kMaxRawModuleBytes = 256u * 1024u * 1024u;

static constexpr int kExitOk = 0;
static constexpr int kExitFailure = 1;
static constexpr int kExitUsage = 2;
static constexpr int kExitNotRoot = 3;

struct KmiTarget {
    const char* kmi;
    const char* series;
    int android;
    int major;
    int minor;
};

static const KmiTarget kKmiTargets[] = {
    {"android12-5.10", "5.10", 12, 5, 10},
    {"android13-5.15", "5.15", 13, 5, 15},
    {"android14-6.1", "6.1", 14, 6, 1},
    {"android15-6.6", "6.6", 15, 6, 6},
    {"android16-6.12", "6.12", 16, 6, 12},
    {"android17-6.18", "6.18", 17, 6, 18},
};
static constexpr size_t kKmiTargetCount =
    sizeof(kKmiTargets) / sizeof(kKmiTargets[0]);
static_assert(kKmiTargetCount == 6, "exactly six KMI targets are supported");

/* ---- ANSI UI helpers (same layout as the old shell loader) ---- */

static const char* const kReset = "\033[0m";
static const char* const kCyan = "\033[1;36m";
static const char* const kGreen = "\033[1;32m";
static const char* const kYellow = "\033[1;33m";
static const char* const kRed = "\033[1;31m";
static const char* const kMagenta = "\033[1;35m";
static const char* const kTeal = "\033[38;2;110;195;198m";
static const char* const kWarnRed = "\033[38;2;210;120;112m";

static bool g_quiet = false;

static void info(const char* text) {
    if (!g_quiet)
        std::printf("%s[-] %s%s\n", kYellow, text, kReset);
}

static void ok(const char* text) {
    if (!g_quiet)
        std::printf("%s[√] %s%s\n", kGreen, text, kReset);
}

static void err(const char* text) {
    std::printf("%s[x] %s%s\n", kRed, text, kReset);
}

static void warn(const char* text) {
    if (!g_quiet)
        std::printf("%s[!] %s%s\n", kYellow, text, kReset);
}

static void banner() {
    std::printf("\033[2J\033[H");
    std::printf("%s<<<Welcome to ZSKernel %s Driver!>>>%s\n\n", kYellow,
                kVersion, kReset);
    std::printf("%s", kMagenta);
    std::puts(" ▀█▀ █░░ ▄▀▄ ▄▀▄ ▄▀▀ █░█ █▀");
    std::puts(" █▄▄ █▀█ █▀█ ▀▄▀ ▄██ ▀▄█ ▄█");
    std::printf("%s", kReset);
    std::printf("%s<<<欢迎使用 ZSKernel 驱动加载>>>%s\n\n", kYellow, kReset);
    std::printf("%s[!] 唯一官方 TG 地址如下，除以下地址外均为非官方：%s\n",
                kYellow, kReset);
    std::printf("%s    %s%s\n", kTeal, kTgUrl, kReset);
    std::printf("%s[!] 请仔细核对用户名，谨防相似名称的仿冒频道。%s\n\n",
                kWarnRed, kReset);
    std::printf("%s[!] 本人无任何收费项目，请不要轻易相信陌生人。%s\n\n",
                kWarnRed, kReset);
}

/* ---- accent line input (TTY raw mode, echoes typed digits in blue) ---- */

static volatile sig_atomic_t g_terminal_signal = 0;

static void handle_terminal_signal(int signo) {
    g_terminal_signal = signo;
}

class RawTerminalGuard {
public:
    ~RawTerminalGuard() { restore(); }

    bool enter() {
        if (tcgetattr(STDIN_FILENO, &saved_) != 0)
            return false;
        struct sigaction action{};
        action.sa_handler = handle_terminal_signal;
        sigemptyset(&action.sa_mask);
        g_terminal_signal = 0;
        if (sigaction(SIGINT, &action, &old_int_) != 0)
            return false;
        int_installed_ = true;
        if (sigaction(SIGTERM, &action, &old_term_) == 0)
            term_installed_ = true;
        struct termios raw = saved_;
        raw.c_lflag &= ~(ICANON | ECHO);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
            restore();
            return false;
        }
        raw_ = true;
        return true;
    }

    void restore() {
        if (raw_) {
            tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
            raw_ = false;
        }
        if (int_installed_) {
            sigaction(SIGINT, &old_int_, nullptr);
            int_installed_ = false;
        }
        if (term_installed_) {
            sigaction(SIGTERM, &old_term_, nullptr);
            term_installed_ = false;
        }
    }

private:
    struct termios saved_{};
    struct sigaction old_int_{};
    struct sigaction old_term_{};
    bool raw_ = false;
    bool int_installed_ = false;
    bool term_installed_ = false;
};

static bool read_choice(long* choice) {
    std::string line;
    std::printf("\n%s[-] 请输入选项数字并回车：", kMagenta);
    std::fflush(stdout);

    bool coloured = false;
    if (isatty(STDIN_FILENO)) {
        RawTerminalGuard guard;
        coloured = guard.enter();
        if (coloured) {
            while (g_terminal_signal == 0) {
                char ch = 0;
                const ssize_t n = read(STDIN_FILENO, &ch, 1);
                if (n <= 0)
                    break;
                if (ch == '\n' || ch == '\r')
                    break;
                if (ch == 127 || ch == 8) {
                    if (!line.empty()) {
                        line.pop_back();
                        std::fputs("\b \b", stdout);
                        std::fflush(stdout);
                    }
                    continue;
                }
                if (line.size() < 60) {
                    line.push_back(ch);
                    std::fputc(ch, stdout);
                    std::fflush(stdout);
                }
            }
            guard.restore();
            const int pending = g_terminal_signal;
            g_terminal_signal = 0;
            if (pending != 0) {
                raise(pending);
                return false;
            }
        }
    }
    if (!coloured) {
        char buf[64];
        if (!std::fgets(buf, sizeof(buf), stdin)) {
            std::printf("%s\n", kReset);
            return false;
        }
        line.assign(buf);
        while (!line.empty() &&
               (line.back() == '\n' || line.back() == '\r'))
            line.pop_back();
    }
    std::printf("%s\n", kReset);

    char* end = nullptr;
    *choice = std::strtol(line.c_str(), &end, 10);
    return end != line.c_str();
}

static int detect_android_major() {
    char value[PROP_VALUE_MAX] = {0};
    if (__system_property_get("ro.build.version.release", value) <= 0)
        return -1;
    return std::atoi(value);
}

/* ---- SHA-256 (FIPS 180-4, no third-party code) ---- */

static const uint32_t kSha256Initial[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

static const uint32_t kSha256Round[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

struct Sha256State {
    uint32_t hash[8];
    uint64_t bit_count;
    unsigned char buffer[64];
    size_t buffer_len;
};

static uint32_t rotate_right(uint32_t value, unsigned int bits) {
    return (value >> bits) | (value << (32u - bits));
}

static void sha256_compress(Sha256State* state, const unsigned char* block) {
    uint32_t words[64];
    for (int i = 0; i < 16; ++i) {
        words[i] = (uint32_t(block[4 * i]) << 24) |
                   (uint32_t(block[4 * i + 1]) << 16) |
                   (uint32_t(block[4 * i + 2]) << 8) |
                   uint32_t(block[4 * i + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = rotate_right(words[i - 15], 7) ^
                            rotate_right(words[i - 15], 18) ^
                            (words[i - 15] >> 3);
        const uint32_t s1 = rotate_right(words[i - 2], 17) ^
                            rotate_right(words[i - 2], 19) ^
                            (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }

    uint32_t a = state->hash[0];
    uint32_t b = state->hash[1];
    uint32_t c = state->hash[2];
    uint32_t d = state->hash[3];
    uint32_t e = state->hash[4];
    uint32_t f = state->hash[5];
    uint32_t g = state->hash[6];
    uint32_t h = state->hash[7];

    for (int i = 0; i < 64; ++i) {
        const uint32_t s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^
                            rotate_right(e, 25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t temp1 = h + s1 + ch + kSha256Round[i] + words[i];
        const uint32_t s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^
                            rotate_right(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state->hash[0] += a;
    state->hash[1] += b;
    state->hash[2] += c;
    state->hash[3] += d;
    state->hash[4] += e;
    state->hash[5] += f;
    state->hash[6] += g;
    state->hash[7] += h;
}

static void sha256_init(Sha256State* state) {
    for (int i = 0; i < 8; ++i)
        state->hash[i] = kSha256Initial[i];
    state->bit_count = 0;
    state->buffer_len = 0;
    std::memset(state->buffer, 0, sizeof(state->buffer));
}

static void sha256_update(Sha256State* state, const unsigned char* data,
                          size_t size) {
    for (size_t i = 0; i < size; ++i) {
        state->buffer[state->buffer_len++] = data[i];
        if (state->buffer_len == sizeof(state->buffer)) {
            sha256_compress(state, state->buffer);
            state->bit_count += 512;
            state->buffer_len = 0;
        }
    }
}

static void sha256_final(Sha256State* state, unsigned char digest[32]) {
    size_t used = state->buffer_len;
    if (used < 56) {
        state->buffer[used++] = 0x80;
        while (used < 56)
            state->buffer[used++] = 0;
    } else {
        state->buffer[used++] = 0x80;
        while (used < 64)
            state->buffer[used++] = 0;
        sha256_compress(state, state->buffer);
        std::memset(state->buffer, 0, 56);
    }

    state->bit_count += uint64_t(state->buffer_len) * 8u;
    for (int i = 0; i < 8; ++i)
        state->buffer[63 - i] =
            static_cast<unsigned char>(state->bit_count >> (8 * i));
    sha256_compress(state, state->buffer);

    for (int i = 0; i < 8; ++i) {
        digest[4 * i] = static_cast<unsigned char>(state->hash[i] >> 24);
        digest[4 * i + 1] = static_cast<unsigned char>(state->hash[i] >> 16);
        digest[4 * i + 2] = static_cast<unsigned char>(state->hash[i] >> 8);
        digest[4 * i + 3] = static_cast<unsigned char>(state->hash[i]);
    }
}

static void sha256_digest(const unsigned char* data, size_t size,
                          unsigned char digest[32]) {
    Sha256State state;
    sha256_init(&state);
    sha256_update(&state, data, size);
    sha256_final(&state, digest);
}

/* ---- embedded module helpers ---- */

static const embedded_module* find_module(const char* kmi) {
    if (!kmi || !*kmi)
        return nullptr;
    for (unsigned int i = 0; i < embedded_module_count; ++i) {
        const embedded_module& entry = embedded_modules[i];
        if (entry.kmi && std::strcmp(entry.kmi, kmi) == 0)
            return &entry;
    }
    return nullptr;
}

static bool digest_matches(const unsigned char digest[32],
                           const char* expected_hex) {
    static const char kHex[] = "0123456789abcdef";
    if (!expected_hex || std::strlen(expected_hex) != 64)
        return false;
    for (int i = 0; i < 32; ++i) {
        const unsigned char value = digest[i];
        const char high = kHex[value >> 4];
        const char low = kHex[value & 0x0f];
        char expected_high = expected_hex[2 * i];
        char expected_low = expected_hex[2 * i + 1];
        if (expected_high >= 'A' && expected_high <= 'F')
            expected_high = char(expected_high - 'A' + 'a');
        if (expected_low >= 'A' && expected_low <= 'F')
            expected_low = char(expected_low - 'A' + 'a');
        if (high != expected_high || low != expected_low)
            return false;
    }
    return true;
}

static bool decode_module(const embedded_module& module,
                          std::vector<unsigned char>& raw) {
    raw.clear();
    if (!module.data || module.size == 0 || module.raw_size == 0 ||
        module.raw_size > kMaxRawModuleBytes)
        return false;

    std::vector<unsigned char> compressed(module.size);
    for (unsigned int i = 0; i < module.size; ++i)
        compressed[i] =
            static_cast<unsigned char>(module.data[i] ^ module.xor_key);

    raw.resize(module.raw_size);
    uLongf produced = static_cast<uLongf>(module.raw_size);
    const int result = uncompress(raw.data(), &produced, compressed.data(),
                                  static_cast<uLong>(compressed.size()));
    if (result != Z_OK || produced != static_cast<uLongf>(module.raw_size)) {
        raw.clear();
        return false;
    }
    return true;
}

static bool verify_module(const embedded_module& module,
                          const std::vector<unsigned char>& raw) {
    if (!module.sha256)
        return false;
    unsigned char digest[32];
    sha256_digest(raw.data(), raw.size(), digest);
    return digest_matches(digest, module.sha256);
}

static bool decode_and_verify(const embedded_module& module,
                              std::vector<unsigned char>& raw) {
    return decode_module(module, raw) && verify_module(module, raw);
}

/* ---- verification announcement and version check ---- */

/* Keep in sync with the verification console version and bump on every release. */
static constexpr const char* kT3ClientVersion = "4.5";

/* Strict "major[.minor[.patch]]" parse: digits only, max 9 digits per part. */
static bool parse_version(const std::string& text, int out[3]) {
    if (text.empty() || text.size() > 32)
        return false;
    out[0] = out[1] = out[2] = 0;
    size_t pos = 0;
    for (int index = 0; index < 3; ++index) {
        if (pos >= text.size())
            return false;
        size_t end = text.find('.', pos);
        const bool last = end == std::string::npos;
        if (last)
            end = text.size();
        if (end == pos || end - pos > 9)
            return false;
        for (size_t i = pos; i < end; ++i) {
            if (text[i] < '0' || text[i] > '9')
                return false;
        }
        out[index] = int(std::strtol(text.substr(pos, end - pos).c_str(),
                                     nullptr, 10));
        if (last)
            return true;
        pos = end + 1;
    }
    return false;
}

static bool valid_version(const std::string& text) {
    int parsed[3];
    return parse_version(text, parsed);
}

/* Positive when right is newer than left; zero for equal or invalid input. */
static int compare_version(const std::string& left, const std::string& right) {
    int l[3] = {0, 0, 0};
    int r[3] = {0, 0, 0};
    if (!parse_version(left, l) || !parse_version(right, r))
        return 0;
    for (int i = 0; i < 3; ++i) {
        if (r[i] != l[i])
            return r[i] - l[i];
    }
    return 0;
}

static bool check_version(const T3Content& content) {
    if (!content.version_ok) {
        warn("无法连接服务器");
        if (!g_quiet && !content.version_error.empty()) {
            std::printf("%s[x] %s%s\n", kRed,
                        content.version_error.c_str(), kReset);
        }
        err("驱动版本验证失败,请检查网络后重试!");
        return false;
    }
    if (!valid_version(content.latest_version)) {
        err("驱动版本验证失败,版本号格式无效!");
        return false;
    }
    if (compare_version(kT3ClientVersion, content.latest_version) > 0) {
        if (!g_quiet) {
            std::printf("%s[-] 当前版本: %s  最新版本: %s%s\n",
                        kYellow, kT3ClientVersion,
                        content.latest_version.c_str(), kReset);
        }
        err("发现新版本,请更新后重试!");
        return false;
    }
    if (!g_quiet) {
        std::printf("%s[√] 驱动版本验证通过,当前已是最新版本!%s\n",
                    kGreen, kReset);
        if (content.notice_ok) {
            if (!content.notice.empty()) {
                std::printf("\n%s[!]公告：%s\n\n%s%s%s\n", kCyan, kReset,
                            kYellow, content.notice.c_str(), kReset);
            } else {
                info("暂无公告");
            }
        } else {
            warn("公告获取失败,不影响版本检查");
        }
    }
    return true;
}

/* ---- single-file loader update ---- */

static constexpr const char* kLoaderAsset = "ZSDriverLoader-x.sh";
static constexpr const char* kLoaderDigestAsset = "ZSDriverLoader-x.sh.sha256";
static constexpr size_t kMaxLoaderUpdateBytes = 16u * 1024u * 1024u;

static long long update_monotonic_ms() {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<long long>(now.tv_sec) * 1000 +
           static_cast<long long>(now.tv_nsec) / 1000000;
}

static bool parse_loader_digest(const std::vector<unsigned char>& bytes,
                                unsigned char digest[32]) {
    if (bytes.size() < 64 || bytes.size() > 4096)
        return false;
    auto hex = [](unsigned char ch, unsigned char* value) {
        if (ch >= '0' && ch <= '9')
            *value = ch - '0';
        else if (ch >= 'a' && ch <= 'f')
            *value = ch - 'a' + 10;
        else if (ch >= 'A' && ch <= 'F')
            *value = ch - 'A' + 10;
        else
            return false;
        return true;
    };
    for (int i = 0; i < 32; ++i) {
        unsigned char high = 0, low = 0;
        if (!hex(bytes[size_t(i * 2)], &high) ||
            !hex(bytes[size_t(i * 2 + 1)], &low))
            return false;
        digest[i] = static_cast<unsigned char>((high << 4) | low);
    }
    size_t pos = 64;
    if (pos >= bytes.size() || (bytes[pos] != ' ' && bytes[pos] != '\t'))
        return false;
    while (pos < bytes.size() &&
           (bytes[pos] == ' ' || bytes[pos] == '\t'))
        ++pos;
    if (pos < bytes.size() && bytes[pos] == '*')
        ++pos;
    size_t end = pos;
    while (end < bytes.size() && bytes[end] != '\r' && bytes[end] != '\n')
        ++end;
    if (end - pos != std::strlen(kLoaderAsset) ||
        std::memcmp(bytes.data() + pos, kLoaderAsset, end - pos) != 0)
        return false;
    while (end < bytes.size() &&
           (bytes[end] == '\r' || bytes[end] == '\n'))
        ++end;
    return end == bytes.size();
}

static bool read_candidate_version(const std::string& path,
                                   const std::string& expected_version) {
    int pipe_fds[2];
    if (pipe(pipe_fds) != 0)
        return false;
    const pid_t child = fork();
    if (child < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return false;
    }
    if (child == 0) {
        close(pipe_fds[0]);
        if (dup2(pipe_fds[1], STDOUT_FILENO) < 0)
            _exit(127);
        close(pipe_fds[1]);
        execl(path.c_str(), path.c_str(), "--version",
              static_cast<char*>(nullptr));
        _exit(127);
    }
    close(pipe_fds[1]);
    const int flags = fcntl(pipe_fds[0], F_GETFL, 0);
    if (flags < 0 || fcntl(pipe_fds[0], F_SETFL, flags | O_NONBLOCK) < 0) {
        close(pipe_fds[0]);
        kill(child, SIGKILL);
        while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
        return false;
    }
    std::string output;
    bool overflow = false;
    bool exited = false;
    int status = 0;
    const long long deadline = update_monotonic_ms() + 5000;
    for (;;) {
        for (;;) {
            char buffer[256];
            const ssize_t got = read(pipe_fds[0], buffer, sizeof(buffer));
            if (got > 0) {
                if (output.size() + size_t(got) > 2048)
                    overflow = true;
                else
                    output.append(buffer, size_t(got));
                continue;
            }
            if (got < 0 && errno == EINTR)
                continue;
            break;
        }
        const pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) {
            exited = true;
            break;
        }
        if (waited < 0 && errno != EINTR)
            break;
        if (update_monotonic_ms() > deadline) {
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            break;
        }
        usleep(10000);
    }
    for (;;) {
        char buffer[256];
        const ssize_t got = read(pipe_fds[0], buffer, sizeof(buffer));
        if (got > 0) {
            if (output.size() + size_t(got) > 2048)
                overflow = true;
            else
                output.append(buffer, size_t(got));
            continue;
        }
        if (got < 0 && errno == EINTR)
            continue;
        break;
    }
    close(pipe_fds[0]);
    if (!exited || overflow || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return false;
    const std::string expected =
        std::string("ZSKernel ") + expected_version + " (T3 client " +
        expected_version + ")";
    return output.find(expected) != std::string::npos;
}

static constexpr int kDownloadBarWidth = 20;
static int g_update_percent = -1;
static int g_update_unknown_tenths = -1;
static size_t g_update_received = 0;
static size_t g_update_total = 0;
static bool g_update_line_open = false;
static bool g_update_tty = false;

/* Redraw one line in place; stderr/stdout redirection never receives a
 * carriage-return stream. A final newline closes the line at 100%. */
static void render_update_progress(size_t received, size_t total) {
    if (g_quiet)
        return;
    g_update_received = received;
    g_update_total = total;
    if (!g_update_tty) {
        /* Captured/piped output gets one finalized row, never carriage returns. */
        if (total == 0)
            return;
        const int percent = received >= total ? 100 : int((received * 100u) / total);
        if (percent < 100 || g_update_percent == 100)
            return;
        g_update_percent = 100;
        std::printf("%s[-] Downloading [%s####################%s] 100%%%s\n",
                    kYellow, kGreen, kYellow, kReset);
        std::fflush(stdout);
        return;
    }
    if (total == 0) {
        const int tenths = int((received * 10u) / 1024u);
        if (tenths == g_update_unknown_tenths)
            return;
        g_update_unknown_tenths = tenths;
        std::printf("\r%s[-] Downloading %s%zu.%zu KiB%s", kYellow, kCyan,
                    received / 1024u, size_t(tenths % 10), kReset);
        g_update_line_open = true;
        std::fflush(stdout);
        return;
    }
    int percent = received >= total ? 100 : int((received * 100u) / total);
    if (percent < 0)
        percent = 0;
    if (percent > 100)
        percent = 100;
    if (percent == g_update_percent)
        return;
    g_update_percent = percent;
    const size_t filled = size_t(percent) * kDownloadBarWidth / 100u;
    std::string bar(size_t(kDownloadBarWidth) - filled, '-');
    bar.insert(0, filled, '#');
    std::printf("\r%s[-] Downloading [%s%s%s] %d%%%s", kYellow, kGreen,
                bar.c_str(), kYellow, percent, kReset);
    g_update_line_open = true;
    std::fflush(stdout);
    if (percent == 100) {
        std::putchar('\n');
        std::fflush(stdout);
        g_update_line_open = false;
    }
}

static void update_progress_callback(size_t received, size_t total, void*) {
    if (g_quiet)
        return;
    /* A provisional total is used only to paint the initial 0% row. */
    if (g_update_total == 1u && received > 0 && total == 0)
        g_update_unknown_tenths = -1;
    render_update_progress(received, total);
}

static void finish_update_progress() {
    if (g_quiet)
        return;
    if (g_update_line_open) {
        if (g_update_total != 0) {
            render_update_progress(g_update_total, g_update_total);
        } else {
            /* Chunked response without a declared size: the transfer has now
             * completed, so finish the row at 100%. */
            g_update_percent = -1;
            render_update_progress(1, 1);
        }
    } else if (g_update_percent < 100) {
        g_update_percent = -1;
        render_update_progress(1, 1);
    }
}

static void abandon_update_progress() {
    if (g_quiet || !g_update_line_open)
        return;
    std::putchar('\n');
    std::fflush(stdout);
    g_update_line_open = false;
}

static bool update_loader(const std::string& latest_version) {
    if (!g_quiet) {
        std::printf("%s[-] New version %s found, downloading update...%s\n",
                    kMagenta, latest_version.c_str(), kReset);
        g_update_percent = -1;
        g_update_unknown_tenths = -1;
        g_update_tty = isatty(STDOUT_FILENO) != 0;
        /* The provisional denominator only paints the starting 0% row. */
        render_update_progress(0, 1);
    }
    T3Download checksum;
    std::thread checksum_thread;
    try {
        checksum_thread = std::thread([&checksum] {
            checksum = t3_download_loader_asset(kLoaderDigestAsset, 4096);
        });
    } catch (const std::system_error&) {
        /* Fall back to the original serial transfer if no worker is available. */
    }
    const T3Download binary = t3_download_loader_asset(
        kLoaderAsset, kMaxLoaderUpdateBytes, update_progress_callback, nullptr);
    if (checksum_thread.joinable())
        checksum_thread.join();
    else
        checksum = t3_download_loader_asset(kLoaderDigestAsset, 4096);
    if (!checksum.ok) {
        abandon_update_progress();
        std::string message = "加载器更新失败: " + checksum.error;
        err(message.c_str());
        return false;
    }
    unsigned char expected_digest[32];
    if (!parse_loader_digest(checksum.data, expected_digest)) {
        abandon_update_progress();
        err("加载器更新失败: SHA-256 文件格式无效!");
        return false;
    }
    if (!binary.ok) {
        abandon_update_progress();
        std::string message = "加载器更新下载失败: " + binary.error;
        err(message.c_str());
        return false;
    }
    /* The transfer is complete: close the progress row before validating the
     * payload, so malformed packages cannot leave a TTY line unterminated. */
    finish_update_progress();
    if (binary.data.size() < 4096 || binary.data[0] != 0x7f ||
        binary.data[1] != 'E' || binary.data[2] != 'L' || binary.data[3] != 'F') {
        err("加载器更新包不是有效的 ELF 文件!");
        return false;
    }
    unsigned char actual_digest[32];
    sha256_digest(binary.data.data(), binary.data.size(), actual_digest);
    if (std::memcmp(actual_digest, expected_digest, 32) != 0) {
        err("加载器更新包 SHA-256 校验失败,已保留原文件!");
        return false;
    }

    char self_buffer[PATH_MAX];
    const ssize_t self_length =
        readlink("/proc/self/exe", self_buffer, sizeof(self_buffer) - 1);
    if (self_length <= 0 || size_t(self_length) >= sizeof(self_buffer)) {
        err("加载器更新失败: 无法定位当前可执行文件!");
        return false;
    }
    self_buffer[self_length] = '\0';
    const std::string self_path(self_buffer);
    struct stat original;
    if (lstat(self_path.c_str(), &original) != 0 ||
        !S_ISREG(original.st_mode)) {
        err("加载器更新失败: 当前加载器不是普通文件!");
        return false;
    }
    mode_t mode = original.st_mode & 0777u;
    mode |= S_IRUSR | S_IWUSR | S_IXUSR;
    if (self_path.size() + 48 >= sizeof(self_buffer)) {
        err("加载器更新失败: 当前路径过长!");
        return false;
    }
    std::string temporary;
    int fd = -1;
    for (int attempt = 0; attempt < 10 && fd < 0; ++attempt) {
        temporary = self_path + ".update." + std::to_string(getpid()) + "." +
                    std::to_string(attempt);
        fd = open(temporary.c_str(),
                  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    }
    if (fd < 0) {
        err("加载器更新失败: 无法在加载器所在目录创建更新文件!");
        return false;
    }
    bool write_ok = true;
    size_t written_total = 0;
    while (written_total < binary.data.size()) {
        const ssize_t written =
            write(fd, binary.data.data() + written_total,
                  binary.data.size() - written_total);
        if (written > 0) {
            written_total += size_t(written);
            continue;
        }
        if (written < 0 && errno == EINTR)
            continue;
        write_ok = false;
        break;
    }
    (void)fchown(fd, original.st_uid, original.st_gid);
    if (write_ok && fchmod(fd, mode) != 0)
        write_ok = false;
    if (write_ok && fsync(fd) != 0)
        write_ok = false;
    if (close(fd) != 0)
        write_ok = false;
    if (!write_ok) {
        unlink(temporary.c_str());
        err("加载器更新失败: 写入更新文件失败,已保留原文件!");
        return false;
    }
    if (!read_candidate_version(temporary, latest_version)) {
        unlink(temporary.c_str());
        err("加载器更新包版本与云端不一致或无法启动,已保留原文件!");
        return false;
    }
    if (rename(temporary.c_str(), self_path.c_str()) != 0) {
        unlink(temporary.c_str());
        err("加载器更新失败: 无法替换原文件,已保留原版本!");
        return false;
    }
    const size_t slash = self_path.find_last_of('/');
    if (slash != std::string::npos) {
        const std::string directory =
            slash == 0 ? std::string("/") : self_path.substr(0, slash);
        const int dir_fd =
            open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir_fd >= 0) {
            (void)fsync(dir_fd);
            close(dir_fd);
        }
    }
    finish_update_progress();
    ok("Update complete. Please restart the loader.");
    std::fflush(stdout);
    return true;
}

/* ---- module state / KMI detection ---- */

static const char* errno_name(int error) {
    switch (error) {
    case EPERM: return "-EPERM";
    case ENOENT: return "-ENOENT";
    case EEXIST: return "-EEXIST";
    case EINVAL: return "-EINVAL";
    case EACCES: return "-EACCES";
    case EBADF: return "-EBADF";
    case EBUSY: return "-EBUSY";
    case EAGAIN: return "-EAGAIN";
    case ENOMEM: return "-ENOMEM";
    case ENOSYS: return "-ENOSYS";
    case ENOEXEC: return "-ENOEXEC";
    case EOVERFLOW: return "-EOVERFLOW";
    case ENODEV: return "-ENODEV";
#ifdef EKEYREJECTED
    case EKEYREJECTED: return "-EKEYREJECTED";
#endif
    default: return "-errno";
    }
}

static bool proc_module_present(const char* name) {
    std::FILE* file = std::fopen("/proc/modules", "r");
    if (!file)
        return false;
    const size_t len = std::strlen(name);
    char line[256];
    bool found = false;
    while (std::fgets(line, sizeof(line), file)) {
        if (std::strncmp(line, name, len) == 0 && line[len] == ' ') {
            found = true;
            break;
        }
    }
    std::fclose(file);
    return found;
}

static int open_install_fd();

/* A loaded driver hides its /proc/modules record, so absence there no longer
 * proves absence of the module.  The private install syscall is authoritative:
 * it creates a normal driver handle if and only if this driver is live. */
static bool is_module_loaded() {
    if (proc_module_present("dfm"))
        return true;
    const int fd = open_install_fd();
    if (fd >= 0) {
        close(fd);
        return true;
    }
    return false;
}

static bool write_text_file(const char* path, const char* text) {
    const int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    const ssize_t written = write(fd, text, std::strlen(text));
    const int saved = errno;
    close(fd);
    errno = saved;
    return written == ssize_t(std::strlen(text));
}

/* The module pins itself and detaches its sysfs kobject for safe unloading.
 * Ask it to restore the loader controls, then close the last driver handle and
 * let prepare_unload drain the hooks before delete_module can succeed. */
static int open_install_fd() {
    auto try_nr = [](long nr) -> int {
        int fd = -1;
        const long result = syscall(nr, kDfmInstallMagic1, kDfmInstallMagic2,
                                    0UL, &fd);
        if (result == 0 && fd >= 0)
            return fd;
        return -1;
    };
    for (long nr : {18L, 38L, 42L, 163L, 164L}) {
        const int fd = try_nr(nr);
        if (fd >= 0)
            return fd;
    }
    for (long nr = 244; nr <= 259; ++nr) {
        const int fd = try_nr(nr);
        if (fd >= 0)
            return fd;
    }
    for (long nr = 295; nr <= 423; ++nr) {
        const int fd = try_nr(nr);
        if (fd >= 0)
            return fd;
    }
    return -1;
}

enum LoadedDfmOwner {
    kLoadedUnknown,
    kLoadedNfk,
    kLoadedForeign,
};

/* D43 is private to zskernel: enenkernel leaves the command number unused, so
 * the kernel returns ENOTTY there. Any other answer (including EINVAL from an
 * empty batch) proves the command was recognised by our module. */
static LoadedDfmOwner detect_loaded_dfm_owner() {
    if (!is_module_loaded())
        return kLoadedUnknown;
    const int fd = open_install_fd();
    if (fd < 0)
        return kLoadedUnknown;
    DfmBatchProbeReq req{};
    req.pid = int32_t(getpid());
    errno = 0;
    const int result = ioctl(fd, kDfmMemIocReadBatch, &req);
    const int saved = errno;
    close(fd);
    if (saved == ENOTTY)
        return kLoadedForeign;
    if (result == 0 || saved == EINVAL || saved == EFAULT)
        return kLoadedNfk;
    return kLoadedUnknown;
}

static bool prepare_module_for_unload() {
    const int fd = open_install_fd();
    if (fd < 0)
        return false;
    const int exposed = ioctl(fd, kDfmModuleIocExposeUnload, 0);
    close(fd);
    if (exposed != 0)
        return false;
    for (int i = 0; i < 50; ++i) {
        if (access(kDfmPrepareUnloadPath, F_OK) == 0)
            break;
        usleep(20000);
    }
    return write_text_file(kDfmPrepareUnloadPath, "1");
}

static bool unload_loaded_module() {
    /*
     * Once unload has been prepared the driver closes admission and removes
     * its private syscall hook. is_module_loaded() therefore cannot prove
     * absence any more: its fd probe fails even while the module still exists.
     * The return value of delete_module is the authoritative result here.
     * Do not turn a failed final delete_module into a reported success.
     */
    if (syscall(__NR_delete_module, "dfm", kO_NONBLOCK) == 0) {
        return true;
    }
    const int first_error = errno;
    if (first_error == ENOENT)
        return true;
    if (!prepare_module_for_unload()) {
        errno = first_error;
        return false;
    }
    if (syscall(__NR_delete_module, "dfm", kO_NONBLOCK) == 0)
        return true;
    const int final_error = errno;
    /* A concurrent remover may have finished between our prepare and delete. */
    if (final_error == ENOENT)
        return true;
    errno = final_error;
    return false;
}

/* Legacy compatibility: very old builds loaded a kernel module whose literal
 * name was "bs". That module name is intentionally preserved for detection;
 * two copies would install the same kprobes/text hooks, so refuse to stack them. */
static bool legacy_module_loaded() {
    return proc_module_present("bs");
}

/* An old "bs" module must be gone before "dfm" is loaded, otherwise duplicate
 * hooks would be installed. The literal name is historical protocol. */
static bool unload_legacy_modules() {
    if (proc_module_present("bs"))
        (void)syscall(__NR_delete_module, "bs", kO_NONBLOCK);
    return !proc_module_present("bs");
}

static int detect_kmi_index(std::string* release) {
    struct utsname info;
    if (uname(&info) != 0) {
        if (release)
            release->clear();
        return -1;
    }
    if (release)
        release->assign(info.release);

    int major = 0;
    int minor = 0;
    if (std::sscanf(info.release, "%d.%d", &major, &minor) != 2)
        return -1;
    for (size_t i = 0; i < kKmiTargetCount; ++i) {
        if (kKmiTargets[i].major == major && kKmiTargets[i].minor == minor)
            return int(i);
    }
    return -1;
}

/* A module may only be flashed when its kernel series matches the running
 * kernel. Android sub-schemes share the same series; the six KMI names below
 * cover 5.10/5.15/6.1/6.6/6.12/6.18. */
static bool kmi_version_matches_current(const char* kmi) {
    std::string release;
    const int current = detect_kmi_index(&release);
    if (current < 0)
        return true;
    for (size_t i = 0; i < kKmiTargetCount; ++i) {
        if (std::strcmp(kKmiTargets[i].kmi, kmi) == 0)
            return std::strcmp(kKmiTargets[i].series,
                               kKmiTargets[size_t(current)].series) == 0;
    }
    return true;
}

static void print_supported() {
    std::printf("%ssupported KMI:%s", kYellow, kReset);
    for (size_t i = 0; i < kKmiTargetCount; ++i)
        std::printf(" %s", kKmiTargets[i].kmi);
    std::putchar('\n');
}

/* ---- load / unload ---- */

static bool write_all(int fd, const unsigned char* data, size_t size) {
    size_t written = 0;
    while (written < size) {
        const ssize_t result = ::write(fd, data + written, size - written);
        if (result < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (result == 0) {
            errno = EIO;
            return false;
        }
        written += size_t(result);
    }
    return true;
}

/* Stage tells which step failed; only stage 3 is a kernel-side rejection. */
enum {
    kLoadMemfd = 0,
    kLoadWrite = 1,
    kLoadSeek = 2,
    kLoadFinit = 3,
};

static int load_module_bytes(const unsigned char* data, size_t size,
                             const std::string& params, int* out_stage) {
    *out_stage = kLoadMemfd;
    const long raw_fd = syscall(__NR_memfd_create, "",
                                static_cast<long>(MFD_CLOEXEC));
    if (raw_fd < 0)
        return errno;
    const int fd = static_cast<int>(raw_fd);

    int error = 0;
    errno = 0;
    *out_stage = kLoadWrite;
    if (!write_all(fd, data, size)) {
        error = errno != 0 ? errno : EIO;
    } else {
        *out_stage = kLoadSeek;
        if (::lseek(fd, 0, SEEK_SET) < 0) {
            error = errno;
        } else {
            *out_stage = kLoadFinit;
            if (syscall(__NR_finit_module, static_cast<long>(fd),
                        params.c_str(), 0L) != 0)
                error = errno;
        }
    }

    (void)::close(fd);
    return error;
}

/* ---- failure diagnostics: /sdcard/dmesg.zip (config.log + dmesg.log) ---- */

static bool read_whole_file(const char* path, std::vector<unsigned char>* out,
                            size_t limit) {
    out->clear();
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    unsigned char buffer[16384];
    for (;;) {
        const ssize_t got = ::read(fd, buffer, sizeof(buffer));
        if (got < 0) {
            if (errno == EINTR)
                continue;
            ::close(fd);
            return false;
        }
        if (got == 0)
            break;
        if (out->size() + size_t(got) > limit) {
            const size_t room = limit - out->size();
            out->insert(out->end(), buffer, buffer + room);
            break;
        }
        out->insert(out->end(), buffer, buffer + size_t(got));
    }
    ::close(fd);
    return true;
}

static bool inflate_gzip_buffer(const std::vector<unsigned char>& in,
                                std::vector<unsigned char>* out) {
    out->clear();
    z_stream stream;
    std::memset(&stream, 0, sizeof(stream));
    if (inflateInit2(&stream, 15 + 16) != Z_OK)
        return false;
    stream.next_in = const_cast<Bytef*>(in.data());
    stream.avail_in = uInt(in.size());
    unsigned char buffer[16384];
    bool ok = false;
    for (;;) {
        stream.next_out = buffer;
        stream.avail_out = sizeof(buffer);
        const int result = inflate(&stream, Z_NO_FLUSH);
        out->insert(out->end(), buffer, buffer + (sizeof(buffer) - stream.avail_out));
        if (result == Z_STREAM_END) {
            ok = true;
            break;
        }
        if (result != Z_OK && result != Z_BUF_ERROR)
            break;
        if (stream.avail_in == 0 && stream.avail_out != 0)
            break;
    }
    inflateEnd(&stream);
    return ok;
}

static std::vector<unsigned char> read_kernel_config() {
    std::vector<unsigned char> raw;
    if (!read_whole_file("/proc/config.gz", &raw, 8u * 1024u * 1024u))
        return std::vector<unsigned char>();
    std::vector<unsigned char> text;
    if (!inflate_gzip_buffer(raw, &text))
        return std::vector<unsigned char>();
    return text;
}

static std::vector<unsigned char> read_kernel_log() {
    long size = syscall(__NR_syslog, 10 /* SYSLOG_ACTION_SIZE_BUFFER */,
                        static_cast<char*>(nullptr), 0L);
    if (size <= 0)
        size = 1024 * 1024;
    if (size > 4 * 1024 * 1024)
        size = 4 * 1024 * 1024;
    std::vector<unsigned char> log(static_cast<size_t>(size));
    const long got = syscall(__NR_syslog, 3 /* SYSLOG_ACTION_READ_ALL */,
                             reinterpret_cast<char*>(log.data()),
                             static_cast<long>(log.size()));
    if (got <= 0)
        return std::vector<unsigned char>();
    log.resize(size_t(got));
    return log;
}

static void zip_put16(std::FILE* file, unsigned int value) {
    const unsigned char bytes[2] = {static_cast<unsigned char>(value),
                                    static_cast<unsigned char>(value >> 8)};
    std::fwrite(bytes, 1, 2, file);
}

static void zip_put32(std::FILE* file, uint32_t value) {
    const unsigned char bytes[4] = {static_cast<unsigned char>(value),
                                    static_cast<unsigned char>(value >> 8),
                                    static_cast<unsigned char>(value >> 16),
                                    static_cast<unsigned char>(value >> 24)};
    std::fwrite(bytes, 1, 4, file);
}

struct ZipEntry {
    const char* name;
    const std::vector<unsigned char>* data;
    uint32_t crc;
    uint32_t offset;
};

static bool write_store_zip(const char* path, ZipEntry* entries,
                            size_t count) {
    std::FILE* file = std::fopen(path, "wb");
    if (!file)
        return false;
    uint32_t offset = 0;
    for (size_t i = 0; i < count; ++i) {
        entries[i].crc = crc32(0L, Z_NULL, 0);
        entries[i].crc = crc32(entries[i].crc, entries[i].data->data(),
                               uInt(entries[i].data->size()));
        entries[i].offset = offset;
        const size_t name_len = std::strlen(entries[i].name);

        zip_put32(file, 0x04034b50u);
        zip_put16(file, 20);
        zip_put16(file, 0);
        zip_put16(file, 0);
        zip_put16(file, 0x6000); /* 12:00:00 */
        zip_put16(file, 0x5a9e); /* 2026-11-14 */
        zip_put32(file, entries[i].crc);
        zip_put32(file, uint32_t(entries[i].data->size()));
        zip_put32(file, uint32_t(entries[i].data->size()));
        zip_put16(file, unsigned(name_len));
        zip_put16(file, 0);
        std::fwrite(entries[i].name, 1, name_len, file);
        if (!entries[i].data->empty())
            std::fwrite(entries[i].data->data(), 1, entries[i].data->size(),
                        file);
        offset += uint32_t(30 + name_len + entries[i].data->size());
    }
    const uint32_t central_start = offset;
    for (size_t i = 0; i < count; ++i) {
        const size_t name_len = std::strlen(entries[i].name);
        zip_put32(file, 0x02014b50u);
        zip_put16(file, 20);
        zip_put16(file, 20);
        zip_put16(file, 0);
        zip_put16(file, 0);
        zip_put16(file, 0x6000);
        zip_put16(file, 0x5a9e);
        zip_put32(file, entries[i].crc);
        zip_put32(file, uint32_t(entries[i].data->size()));
        zip_put32(file, uint32_t(entries[i].data->size()));
        zip_put16(file, unsigned(name_len));
        zip_put16(file, 0);
        zip_put16(file, 0);
        zip_put16(file, 0);
        zip_put16(file, 0);
        zip_put32(file, 0);
        zip_put32(file, entries[i].offset);
        std::fwrite(entries[i].name, 1, name_len, file);
        offset += uint32_t(46 + name_len);
    }
    zip_put32(file, 0x06054b50u);
    zip_put16(file, 0);
    zip_put16(file, 0);
    zip_put16(file, unsigned(count));
    zip_put16(file, unsigned(count));
    zip_put32(file, offset - central_start);
    zip_put32(file, central_start);
    zip_put16(file, 0);
    const bool ok = std::ferror(file) == 0;
    std::fclose(file);
    return ok;
}

static bool capture_failure_logs() {
    std::vector<unsigned char> config = read_kernel_config();
    std::vector<unsigned char> log = read_kernel_log();
    if (config.empty() && log.empty())
        return false;
    ZipEntry entries[2];
    entries[0].name = "config.log";
    entries[0].data = &config;
    entries[1].name = "dmesg.log";
    entries[1].data = &log;
    if (!write_store_zip("/sdcard/dmesg.zip", entries, 2)) {
        if (!write_store_zip("/data/local/tmp/dmesg.zip", entries, 2))
            return false;
    }
    return true;
}

static int load_kmi(const char* kmi, const std::string& params,
                    bool verify) {
    const embedded_module* entry = find_module(kmi);
    if (!entry) {
        err("内置驱动中没有该内核版本");
        print_supported();
        return kExitFailure;
    }
    if (!kmi_version_matches_current(kmi)) {
        err("当前内核与所选驱动版本不匹配");
        return kExitFailure;
    }
    if (!is_module_loaded() && legacy_module_loaded()) {
        info("检测到旧版驱动模块（历史名 bs），先尝试卸载...");
        if (!unload_legacy_modules()) {
            err("旧版驱动模块（历史名 bs）仍在运行，请先重启设备再加载新版本");
            err("否则新旧两个模块会重复安装钩子，可能不稳定");
            return kExitFailure;
        }
    }
    if (is_module_loaded()) {
        /* Never auto-unload here: on devices where enen's Magisk module or a
         * previous boot already loaded a dfm, unloading it can tear down the
         * running SurfaceFlinger payload and reboot the phone. */
        const LoadedDfmOwner owner = detect_loaded_dfm_owner();
        if (owner == kLoadedNfk) {
            ok("刷入成功");
            return kExitOk;
        }
        if (owner == kLoadedForeign) {
            err("检测到非本驱动的 dfm 模块，已停止安装");
            err("请先重启设备并移除对方的 dfm 模块，再刷入本驱动");
            return kExitFailure;
        }
        err("检测到已加载的 dfm 模块，但无法确认来源");
        err("为避免卸载正在运行的模块导致重启，请先重启设备再刷入");
        return kExitFailure;
    }

    std::vector<unsigned char> ko;
    if (!decode_module(*entry, ko) ||
        (verify && !verify_module(*entry, ko))) {
        if (verify) {
            err("驱动完整性验证失败!");
        } else {
            err("驱动解码失败!");
        }
        return kExitFailure;
    }

    int stage = kLoadMemfd;
    const int error = load_module_bytes(ko.data(), ko.size(), params, &stage);
    if (error != 0) {
        if (stage == kLoadFinit && error == EEXIST && is_module_loaded()) {
            ok("内核模块加载成功!");
            return kExitOk;
        }
        std::printf("%s[x] 内核模块加载失败!%s\n", kRed, kReset);
        if (stage == kLoadFinit && capture_failure_logs())
            std::printf("%s[-] 已打印dmesg日志!%s\n", kMagenta, kReset);
        return kExitFailure;
    }
    if (!is_module_loaded()) {
        err("内核模块加载后校验失败!");
        return kExitFailure;
    }
    ok("内核模块加载成功!");
    return kExitOk;
}

static int unload_module() {
    info("正在卸载内核模块...");
    if (!is_module_loaded()) {
        if (!legacy_module_loaded()) {
            err("内核模块未加载");
            return kExitFailure;
        }
        if (!unload_legacy_modules()) {
            err("旧版模块卸载失败");
            return kExitFailure;
        }
        ok("旧版模块已卸载");
        return kExitOk;
    }
    if (is_module_loaded()) {
        const LoadedDfmOwner owner = detect_loaded_dfm_owner();
        if (owner == kLoadedForeign) {
            err("检测到非本驱动的 dfm 模块，拒绝卸载；请先重启设备并移除对方的 dfm 模块");
            return kExitFailure;
        }
    }
    if (!unload_loaded_module()) {
        const int error = errno;
        std::printf("%s[x] 卸载失败%s %s (%d)\n", kRed, kReset,
                    errno_name(error), error);
        if (error == EBUSY)
            err("提示: 仍有进程持有控制 fd 或 hwb 待还原；关闭相关进程/执行 CLEAR 后重试，或重启设备");
        else if (error == EPERM)
            err("提示: 需要 root 权限执行卸载");
        return kExitFailure;
    }
    ok("内核模块已卸载");
    return kExitOk;
}

/* ---- commands ---- */

static void list_modules() {
    std::string release;
    const int detected = detect_kmi_index(&release);
    std::printf("内置驱动模块：\n");
    for (size_t i = 0; i < kKmiTargetCount; ++i) {
        const embedded_module* entry = find_module(kKmiTargets[i].kmi);
        std::printf("  - %s", kKmiTargets[i].kmi);
        if (entry)
            std::printf("  (%u bytes)", entry->raw_size);
        std::printf("%s\n",
                    int(i) == detected ? "  <- 当前内核" : "");
    }
    std::printf("\n当前内核：%s\n",
                release.empty() ? "unknown" : release.c_str());
}

struct SeriesGroup {
    const char* series;
    size_t first;
    size_t count;
};

static size_t build_groups(SeriesGroup* groups, size_t capacity) {
    size_t count = 0;
    for (size_t i = 0; i < kKmiTargetCount; ++i) {
        if (count > 0 &&
            std::strcmp(groups[count - 1].series, kKmiTargets[i].series) == 0) {
            groups[count - 1].count++;
            continue;
        }
        if (count >= capacity)
            break;
        groups[count].series = kKmiTargets[i].series;
        groups[count].first = i;
        groups[count].count = 1;
        count++;
    }
    return count;
}

static void show_menu(const SeriesGroup* groups, size_t group_count,
                      int detected) {
    (void)detected;
    for (size_t i = 0; i < group_count; ++i) {
        const char* count_text =
            groups[i].count == 1 ? "一" : groups[i].count == 2 ? "二" : "多";
        std::printf("%s[%zu] 内核版本：%-6s        （%s个子方案）%s\n",
                    kMagenta, i + 1, groups[i].series, count_text, kReset);
    }
    std::printf("%s[%zu] 退出程序%s\n", kMagenta, group_count + 1, kReset);
}

static int run_menu(const std::string& /*release*/, int detected,
                    const std::string& params, bool verify) {
    (void)verify;
    SeriesGroup groups[16];
    const size_t group_count = build_groups(groups, 16);
    for (;;) {
        std::printf("\n%s请根据当前内核版本，从列表中选择最接近的驱动方案安装：%s\n",
                    kYellow, kReset);
        show_menu(groups, group_count, detected);
        long choice = 0;
        if (!read_choice(&choice)) {
            err("输入已结束，程序退出");
            return kExitFailure;
        }
        if (choice == long(group_count) + 1)
            return kExitOk;
        if (choice < 1 || choice > long(group_count)) {
            std::printf("%s[x] 无效选项%s\n", kRed, kReset);
            continue;
        }
        const SeriesGroup& group = groups[size_t(choice - 1)];
        if (group.count == 1)
            return load_kmi(kKmiTargets[group.first].kmi, params, true);

        std::printf("\n%s[-] 请选择%s内核的子方案：%s\n", kMagenta,
                    group.series, kReset);
        for (size_t j = 0; j < group.count; ++j)
            std::printf("%s[%zu] 安卓%d方案%s\n", kMagenta, j + 1,
                        kKmiTargets[group.first + j].android, kReset);
        long sub = 0;
        if (!read_choice(&sub)) {
            err("输入已结束，程序退出");
            return kExitFailure;
        }
        if (sub < 1 || sub > long(group.count)) {
            std::printf("%s[×] 错误: 无效的子方案选择%s\n", kRed, kReset);
            return kExitFailure;
        }
        return load_kmi(kKmiTargets[group.first + size_t(sub - 1)].kmi,
                        params, true);
    }
}

static int run_auto(const std::string& release, int detected,
                    const std::string& params, bool verify) {
    (void)verify;
    if (detected < 0) {
        std::printf("%s[x] 自动模式：当前内核 %s 不在支持列表"
                    "（5.10/5.15/6.1/6.6/6.12/6.18）%s\n",
                    kRed, release.empty() ? "unknown" : release.c_str(),
                    kReset);
        return kExitFailure;
    }
    const KmiTarget& base = kKmiTargets[detected];
    size_t chosen = size_t(detected);
    const int android = detect_android_major();
    if (android > 0) {
        for (size_t i = 0; i < kKmiTargetCount; ++i) {
            if (std::strcmp(kKmiTargets[i].series, base.series) == 0 &&
                kKmiTargets[i].android == android) {
                chosen = i;
                break;
            }
        }
    }
    const embedded_module* entry = find_module(kKmiTargets[chosen].kmi);
    if (!entry) {
        std::printf("%s[x] 自动模式：未找到 %s 的驱动模块%s\n", kRed,
                    kKmiTargets[chosen].kmi, kReset);
        return kExitFailure;
    }
    return load_kmi(kKmiTargets[chosen].kmi, params, true);
}

/* ---- entry point ---- */

static void usage(std::FILE* stream, const char* program) {
    std::fprintf(
        stream,
        "ZSKernel %s 驱动加载\n\n"
        "用法:\n"
        "  %s                     交互式选择内核版本并加载\n"
        "  %s --auto              自动按当前内核选择最接近的方案并加载\n"
        "  %s --list              列出内置的驱动模块\n"
        "  %s --kmi NAME          直接加载指定 KMI（如 android15-6.6）\n"
        "  %s --unload            卸载已加载的模块\n"
        "  %s --help              显示本帮助\n"
        "\n"
        "启动时从验证服务获取公告并检查版本。有新版本时下载官方\n"
        "加载器，验证SHA-256与版本后原位更新并重启继续；更新失败则\n"
        "保留原文件并停止。同一版本或本地版本较新时直接继续。\n"
        "\n"
        "说明: 6 个内核版本的驱动已内嵌在本可执行文件里，加载时直接以\n"
        "memfd + finit_module 注入内核，不会在磁盘上释放任何 .ko 文件。\n"
        "需要 root 权限；本程序是 ELF 可执行文件，直接运行（不要用 sh）。\n"
        "例如: su -c /data/local/tmp/ZSDriverLoader-x.sh --auto\n"
        "退出码: 0 成功, 1 加载失败, 2 用法错误, 3 非 root\n",
        kVersion, program, program, program, program, program, program);
}

static int require_root() {
    if (geteuid() == 0)
        return kExitOk;
    err("需要 root 权限，请用 su -c 运行");
    return kExitNotRoot;
}

int main(int argc, char** argv) {
    /* mbedTLS uses send(2) without MSG_NOSIGNAL. A peer disconnect must become
     * a failed update request, not terminate the loader with SIGPIPE. */
    signal(SIGPIPE, SIG_IGN);
    bool auto_mode = false;
    bool list_only = false;
    bool unload = false;

    std::string kmi;

    for (int i = 1; i < argc; ++i) {
        const char* argument = argv[i];
        if (std::strcmp(argument, "--help") == 0 ||
            std::strcmp(argument, "-h") == 0) {
            usage(stdout, argv[0]);
            return kExitOk;
        }
        if (std::strcmp(argument, "--version") == 0) {
            std::printf("ZSKernel %s (T3 client %s)\n", kVersion, kT3ClientVersion);
            return kExitOk;
        }
        if (std::strcmp(argument, "-q") == 0) {
            g_quiet = true;
            continue;
        }
        if (std::strcmp(argument, "--auto") == 0 ||
            std::strcmp(argument, "-a") == 0) {
            auto_mode = true;
            continue;
        }
        if (std::strcmp(argument, "--list") == 0) {
            list_only = true;
            continue;
        }
        if (std::strcmp(argument, "--unload") == 0) {
            unload = true;
            continue;
        }

        if (std::strcmp(argument, "--kmi") == 0) {
            if (i + 1 >= argc) {
                err("--kmi 需要指定名称");
                return kExitUsage;
            }
            kmi = argv[++i];
            continue;
        }
        std::printf("%s[x] 未知参数：%s%s\n", kRed, kReset, argument);
        usage(stderr, argv[0]);
        return kExitUsage;
    }

    if (!kmi.empty() && (auto_mode || list_only))
        auto_mode = false;
    if (unload && (!kmi.empty() || auto_mode || list_only)) {
        err("--unload 不能与加载或列表参数同时使用");
        return kExitUsage;
    }

    if (list_only) {
        list_modules();
        return kExitOk;
    }

    const int root = require_root();
    if (root != kExitOk)
        return root;

    if (unload)
        return unload_module();

    std::string params;


    std::string release;
    const int detected = detect_kmi_index(&release);

    if (!g_quiet && isatty(STDOUT_FILENO))
        banner();

    {
        std::vector<unsigned char> probe;
        unsigned int verified = 0;
        for (unsigned int i = 0; i < embedded_module_count; ++i) {
            if (!decode_and_verify(embedded_modules[i], probe))
                break;
            ++verified;
        }
        if (verified != embedded_module_count) {
            err("驱动完整性验证失败!");
            return kExitFailure;
        }
    }

    if (!g_quiet)
        std::printf("%s[-] 正在向服务器验证驱动版本请稍后...%s\n",
                    kMagenta, kReset);
    const T3Content t3_content = t3_fetch_content();
    if (t3_content.version_ok && valid_version(t3_content.latest_version) &&
        compare_version(kT3ClientVersion, t3_content.latest_version) > 0) {
        return update_loader(t3_content.latest_version) ? kExitOk
                                                        : kExitFailure;
    }
    if (!check_version(t3_content))
        return kExitFailure;

    std::printf("\n%s[-] 你的当前内核版本是：%s%s\n\n", kTeal, kReset,
                release.empty() ? "unknown" : release.c_str());

    if (!kmi.empty())
        return load_kmi(kmi.c_str(), params, true);
    if (auto_mode || detected < 0 || !isatty(STDIN_FILENO) ||
        !isatty(STDOUT_FILENO)) {
        return run_auto(release, detected, params, true);
    }
    return run_menu(release, detected, params, true);
}
