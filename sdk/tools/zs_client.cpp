/*
 * Minimal verification client for the native loader.
 *
 * The console is configured for RSA/PKCS#1 v1.5 request encryption and
 * Base64 transport encoding. Each request value is encrypted independently;
 * the request signature is the lowercase MD5 hex digest of
 * "t=<encrypted t>&<APPKEY>", then encrypted like any other value.
 * Responses are Base64 encoded and decrypted with the public exponent.
 */
#include "zs_client.h"

#if !defined(ZSKERNEL_HTTPS)
#error "mbedTLS support (ZSKERNEL_HTTPS) is required for the verification client"
#endif

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md5.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <new>
#include <string>
#include <vector>

#include <dirent.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace {

/* Program credentials for ZhaoSus/Zskernel. The APPKEY is shared with the
 * console and is necessarily extractable from any client that verifies itself. */
static const char* const kServerPool[] = {
    "w.t3yanzheng.com",
    "w2.t3yanzheng.com",
    "w3.t3yanzheng.com",
    "w4.t3yanzheng.com",
    "w5.t3yanzheng.com",
    "w.t3data.net",
};
static constexpr size_t kServerCount =
    sizeof(kServerPool) / sizeof(kServerPool[0]);
static const char* const kNoticeCode = "53E1012C57C118A9";
static const char* const kVersionCode = "57E839A848292FED";
static const char* const kAppKey = "08cc7c5f5de13b2400ce4ad1a6e6e8ec";
static const char* const kPublicKeyPem =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCYUFjIcWLZNnfKxLvfzQv3YhGV\n"
    "SmgOsXu3aMHgxBXolOiHFEZBCp229RYIos4FDwhPU/f6xBNo80FLMwGmlSnPXxLk\n"
    "svssT/wDosQw5HBVmp+bIyTCRziCnooQHOgTWlA8LESn5t+RtbbiOnaT2RnFuBCi\n"
    "+CfwBJY4Qo+vM5+07wIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

static long long monotonic_ms() {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<long long>(now.tv_sec) * 1000 +
           static_cast<long long>(now.tv_nsec) / 1000000;
}

struct ResolveJob {
    /* The job outlives the caller after a DNS timeout, so it must own the
     * lookup strings instead of borrowing std::string::c_str() pointers. */
    std::string host;
    std::string port;
    struct addrinfo* result;
    std::atomic<int> done;
};

static void* resolve_thread(void* argument) {
    ResolveJob* job = static_cast<ResolveJob*>(argument);
    struct addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    job->result = nullptr;
    if (getaddrinfo(job->host.c_str(), job->port.c_str(), &hints, &job->result) != 0)
        job->result = nullptr;
    job->done.store(1);
    return nullptr;
}

/* getaddrinfo() cannot be cancelled; leak the detached job on timeout. */
static struct addrinfo* resolve_with_timeout(const char* host,
                                             const char* port,
                                             int timeout_ms) {
    ResolveJob* job = new (std::nothrow) ResolveJob{
        std::string(host), std::string(port), nullptr, 0};
    if (job == nullptr)
        return nullptr;
    pthread_t thread;
    if (pthread_create(&thread, nullptr, resolve_thread, job) != 0) {
        delete job;
        return nullptr;
    }
    pthread_detach(thread);
    const long long deadline = monotonic_ms() + timeout_ms;
    while (!job->done.load() && monotonic_ms() < deadline)
        usleep(5000);
    if (!job->done.load())
        return nullptr;
    struct addrinfo* result = job->result;
    delete job;
    return result;
}

static int tcp_connect_timeout(const char* host, const char* port,
                               int timeout_ms) {
    struct addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* addresses = resolve_with_timeout(host, port, timeout_ms);
    if (addresses == nullptr)
        return -1;
    int connected_fd = -1;
    for (struct addrinfo* entry = addresses; entry && connected_fd < 0;
         entry = entry->ai_next) {
        const int fd = socket(entry->ai_family, entry->ai_socktype, 0);
        if (fd < 0)
            continue;
        const int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(fd);
            continue;
        }
        int result = connect(fd, entry->ai_addr, entry->ai_addrlen);
        if (result != 0 && errno == EINPROGRESS) {
            struct pollfd poller;
            poller.fd = fd;
            poller.events = POLLOUT;
            poller.revents = 0;
            int poll_result;
            do {
                poll_result = poll(&poller, 1, timeout_ms);
            } while (poll_result < 0 && errno == EINTR);
            if (poll_result > 0) {
                int socket_error = 0;
                socklen_t length = sizeof(socket_error);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error,
                               &length) == 0 &&
                    socket_error == 0)
                    result = 0;
            }
        }
        if (result == 0) {
            (void)fcntl(fd, F_SETFL, flags);
            connected_fd = fd;
        } else {
            close(fd);
        }
    }
    freeaddrinfo(addresses);
    return connected_fd;
}

static unsigned int load_system_ca(mbedtls_x509_crt* chain) {
    unsigned int loaded = 0;
    DIR* dir = opendir("/system/etc/security/cacerts");
    if (!dir)
        return 0;
    while (struct dirent* entry = readdir(dir)) {
        if (entry->d_name[0] == '.')
            continue;
        char path[512];
        std::snprintf(path, sizeof(path), "/system/etc/security/cacerts/%s",
                      entry->d_name);
        if (mbedtls_x509_crt_parse_file(chain, path) == 0)
            ++loaded;
    }
    closedir(dir);
    return loaded;
}

static bool dechunk(const std::string& in, std::string* out) {
    size_t pos = 0;
    out->clear();
    while (pos < in.size()) {
        const size_t eol = in.find("\r\n", pos);
        if (eol == std::string::npos)
            return false;
        const std::string line = in.substr(pos, eol - pos);
        char* endptr = nullptr;
        errno = 0;
        const unsigned long length = std::strtoul(line.c_str(), &endptr, 16);
        if (errno != 0 || endptr == line.c_str() ||
            (*endptr != '\0' && *endptr != ';'))
            return false;
        pos = eol + 2;
        if (length == 0)
            return true;
        if (length > in.size() - pos)
            return false;
        out->append(in, pos, length);
        pos += length;
        if (in.size() - pos < 2 || in[pos] != '\r' || in[pos + 1] != '\n')
            return false;
        pos += 2;
    }
    return true;
}

static bool has_header_value(const std::string& header, const char* name,
                             const char* value) {
    std::string lower;
    lower.reserve(header.size());
    for (const unsigned char ch : header)
        lower.push_back(static_cast<char>(std::tolower(ch)));
    std::string needle = std::string(name) + ": " + std::string(value);
    for (char& ch : needle)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return lower.find(needle) != std::string::npos;
}

static bool https_post(const char* host, const std::string& path,
                       const std::string& form, std::string* body) {
    mbedtls_net_context server;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_net_init(&server);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);

    bool ok_result = false;
    bool handshake_done = false;
    const unsigned char personal[] = "zskernel-zs";

    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                              personal, sizeof(personal) - 1) != 0)
        goto out;
    if (load_system_ca(&ca) == 0 || ca.version == 0)
        goto out;
    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0)
        goto out;
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    mbedtls_ssl_conf_ca_chain(&conf, &ca, nullptr);
    if (mbedtls_ssl_setup(&ssl, &conf) != 0)
        goto out;
    if (mbedtls_ssl_set_hostname(&ssl, host) != 0)
        goto out;
    {
        const int fd = tcp_connect_timeout(host, "443", 3000);
        if (fd < 0)
            goto out;
        server.fd = fd;
    }
    {
        struct timeval timeout;
        timeout.tv_sec = 4;
        timeout.tv_usec = 0;
        (void)setsockopt(server.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         sizeof(timeout));
        (void)setsockopt(server.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                         sizeof(timeout));
    }
    mbedtls_ssl_set_bio(&ssl, &server, mbedtls_net_send, mbedtls_net_recv,
                        nullptr);
    {
        const long long deadline = monotonic_ms() + 5000;
        for (;;) {
            const int result = mbedtls_ssl_handshake(&ssl);
            if (result == 0) {
                handshake_done = true;
                break;
            }
            if (result != MBEDTLS_ERR_SSL_WANT_READ &&
                result != MBEDTLS_ERR_SSL_WANT_WRITE)
                break;
            if (monotonic_ms() > deadline)
                break;
        }
        if (!handshake_done)
            goto out;
    }

    {
        char header[640];
        const int length =
            std::snprintf(header, sizeof(header),
                          "POST %s HTTP/1.1\r\nHost: %s\r\n"
                          "User-Agent: Dalvik/2.1.0 (Linux; U; Android 15)\r\n"
                          "Accept: */*\r\nAccept-Encoding: identity\r\n"
                          "Content-Type: application/x-www-form-urlencoded\r\n"
                          "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                          path.c_str(), host, form.size());
        if (length <= 0 || length >= int(sizeof(header)))
            goto out;
        std::string request(header, size_t(length));
        request.append(form);
        size_t sent = 0;
        const long long deadline = monotonic_ms() + 6000;
        while (sent < request.size()) {
            const int written = mbedtls_ssl_write(
                &ssl, reinterpret_cast<const unsigned char*>(request.data()) +
                          sent,
                request.size() - sent);
            if (written > 0) {
                sent += size_t(written);
                continue;
            }
            if (written == MBEDTLS_ERR_SSL_WANT_READ ||
                written == MBEDTLS_ERR_SSL_WANT_WRITE) {
                if (monotonic_ms() > deadline)
                    break;
                continue;
            }
            break;
        }
        if (sent != request.size())
            goto out;
    }

    {
        std::string response;
        unsigned char buffer[2048];
        const long long deadline = monotonic_ms() + 8000;
        for (;;) {
            const int got = mbedtls_ssl_read(&ssl, buffer, sizeof(buffer));
            if (got == MBEDTLS_ERR_SSL_WANT_READ ||
                got == MBEDTLS_ERR_SSL_WANT_WRITE) {
                if (monotonic_ms() > deadline)
                    break;
                continue;
            }
            if (got <= 0)
                break;
            response.append(reinterpret_cast<const char*>(buffer),
                            size_t(got));
            if (response.size() > 512u * 1024u)
                goto out;
        }
        if (response.empty())
            goto out;
        if (response.compare(0, 12, "HTTP/1.1 200") != 0 &&
            response.compare(0, 12, "HTTP/1.0 200") != 0)
            goto out;
        const size_t header_end = response.find("\r\n\r\n");
        if (header_end == std::string::npos)
            goto out;
        const std::string headers = response.substr(0, header_end);
        const std::string payload = response.substr(header_end + 4);
        if (has_header_value(headers, "Transfer-Encoding", "chunked")) {
            if (!dechunk(payload, body))
                goto out;
        } else {
            *body = payload;
        }
        ok_result = true;
    }

out:
    if (handshake_done)
        mbedtls_ssl_close_notify(&ssl);
    mbedtls_net_free(&server);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return ok_result;
}

struct HttpResult {
    int status = 0;
    std::string headers;
    std::string body;
};

static std::string http_header_value(const std::string& headers,
                                     const char* name) {
    std::string wanted;
    for (const unsigned char ch : std::string(name))
        wanted.push_back(static_cast<char>(std::tolower(ch)));
    wanted.push_back(':');
    size_t pos = 0;
    while (pos < headers.size()) {
        size_t end = headers.find("\r\n", pos);
        if (end == std::string::npos)
            end = headers.size();
        if (end - pos > wanted.size()) {
            bool match = true;
            for (size_t i = 0; i < wanted.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(headers[pos + i])) !=
                    wanted[i]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                size_t start = pos + wanted.size();
                while (start < end &&
                       (headers[start] == ' ' || headers[start] == '\t'))
                    ++start;
                while (end > start &&
                       (headers[end - 1] == ' ' || headers[end - 1] == '\t'))
                    --end;
                return headers.substr(start, end - start);
            }
        }
        if (end == headers.size())
            break;
        pos = end + 2;
    }
    return {};
}

/* Incremental HTTP/1.1 chunked-body decoder. Sizes and boundaries may be
 * split across TLS reads; payload bytes are released as soon as they arrive. */
class ChunkedDecoder {
  public:
    bool feed(const char* data, size_t size, std::string* out) {
        size_t pos = 0;
        while (pos < size && state_ != State::kDone) {
            if (state_ == State::kData) {
                const size_t available = size - pos;
                const size_t take = remaining_ < available ? remaining_ : available;
                out->append(data + pos, take);
                pos += take;
                remaining_ -= take;
                if (remaining_ == 0)
                    state_ = State::kDataEnd;
                continue;
            }
            if (state_ == State::kDataEnd) {
                const char wanted = crlf_pos_ == 0 ? '\r' : '\n';
                if (data[pos++] != wanted)
                    return false;
                if (++crlf_pos_ == 2) {
                    crlf_pos_ = 0;
                    line_.clear();
                    state_ = State::kSize;
                }
                continue;
            }
            const char ch = data[pos++];
            line_.push_back(ch);
            if (line_.size() > 1024)
                return false;
            if (line_.size() == 1 && ch == '\n')
                return false;
            if (line_.size() < 2 || line_[line_.size() - 2] != '\r' ||
                ch != '\n')
                continue;
            line_.resize(line_.size() - 2);
            if (state_ == State::kTrailer) {
                if (line_.empty())
                    state_ = State::kDone;
                line_.clear();
                continue;
            }
            size_t digits = 0;
            size_t length = 0;
            while (digits < line_.size()) {
                const unsigned char digit = static_cast<unsigned char>(line_[digits]);
                size_t value = 0;
                if (digit >= '0' && digit <= '9')
                    value = size_t(digit - '0');
                else if (digit >= 'a' && digit <= 'f')
                    value = size_t(digit - 'a' + 10);
                else if (digit >= 'A' && digit <= 'F')
                    value = size_t(digit - 'A' + 10);
                else
                    break;
                if (value > max_chunk_ ||
                    length > (max_chunk_ - value) / 16)
                    return false;
                length = length * 16 + value;
                ++digits;
            }
            if (digits == 0 ||
                (digits < line_.size() && line_[digits] != ';'))
                return false;
            line_.clear();
            if (length == 0) {
                state_ = State::kTrailer;
            } else {
                remaining_ = length;
                state_ = State::kData;
            }
        }
        return true;
    }
    void set_max_chunk(size_t limit) { max_chunk_ = limit; }
    bool done() const { return state_ == State::kDone; }

  private:
    enum class State { kSize, kData, kDataEnd, kTrailer, kDone };
    State state_ = State::kSize;
    std::string line_;
    size_t remaining_ = 0;
    size_t max_chunk_ = 0;
    unsigned int crlf_pos_ = 0;
};

/* GET used by the loader's release updater. Unlike the small verification API replies,
 * release assets have a larger cap and a longer deadline, and must finish
 * cleanly according to HTTP framing. TLS verification is always mandatory. */
static bool https_get_once(const char* host, const std::string& path,
                           size_t max_bytes, int timeout_ms,
                           HttpResult* result, ZsDownloadProgress progress,
                           void* progress_context) {
    mbedtls_net_context server;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_net_init(&server);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);

    bool ok_result = false;
    bool handshake_done = false;
    const unsigned char personal[] = "zskernel-zs";
    const long long overall_deadline = monotonic_ms() + timeout_ms;

    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                              personal, sizeof(personal) - 1) != 0)
        goto out;
    if (load_system_ca(&ca) == 0 || ca.version == 0)
        goto out;
    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0)
        goto out;
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    mbedtls_ssl_conf_ca_chain(&conf, &ca, nullptr);
    if (mbedtls_ssl_setup(&ssl, &conf) != 0)
        goto out;
    if (mbedtls_ssl_set_hostname(&ssl, host) != 0)
        goto out;
    {
        const int fd = tcp_connect_timeout(host, "443", 4000);
        if (fd < 0)
            goto out;
        server.fd = fd;
    }
    {
        /* Trim TLS read overhead and give the kernel more queued data. */
        const int receive_buffer = 512 * 1024;
        (void)setsockopt(server.fd, SOL_SOCKET, SO_RCVBUF,
                         &receive_buffer, sizeof(receive_buffer));
        struct timeval timeout;
        timeout.tv_sec = 5;
        timeout.tv_usec = 0;
        (void)setsockopt(server.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         sizeof(timeout));
        (void)setsockopt(server.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                         sizeof(timeout));
    }
    mbedtls_ssl_set_bio(&ssl, &server, mbedtls_net_send, mbedtls_net_recv,
                        nullptr);
    {
        const long long deadline = monotonic_ms() + 12000;
        for (;;) {
            const int status = mbedtls_ssl_handshake(&ssl);
            if (status == 0) {
                handshake_done = true;
                break;
            }
            if (status != MBEDTLS_ERR_SSL_WANT_READ &&
                status != MBEDTLS_ERR_SSL_WANT_WRITE)
                break;
            if (monotonic_ms() > deadline ||
                monotonic_ms() > overall_deadline)
                break;
        }
        if (!handshake_done)
            goto out;
    }
    {
        // GitHub redirects release downloads to a signed URL (~900 bytes).
        // parse_update_location accepts up to 2048 bytes, so leave room for
        // the request line and headers.
        char header[4096];
        const int length =
            std::snprintf(header, sizeof(header),
                          "GET %s HTTP/1.1\r\nHost: %s\r\n"
                          "User-Agent: Dalvik/2.1.0 (Linux; U; Android 15)\r\n"
                          "Accept: application/octet-stream\r\n"
                          "Accept-Encoding: identity\r\n"
                          "Connection: close\r\n\r\n",
                          path.c_str(), host);
        if (length <= 0 || length >= int(sizeof(header)))
            goto out;
        const unsigned char* ptr =
            reinterpret_cast<const unsigned char*>(header);
        size_t sent = 0;
        const size_t total = size_t(length);
        const long long deadline = monotonic_ms() + 10000;
        while (sent < total) {
            const int written = mbedtls_ssl_write(&ssl, ptr + sent,
                                                  total - sent);
            if (written > 0) {
                sent += size_t(written);
                continue;
            }
            if (written == MBEDTLS_ERR_SSL_WANT_READ ||
                written == MBEDTLS_ERR_SSL_WANT_WRITE) {
                if (monotonic_ms() > deadline ||
                    monotonic_ms() > overall_deadline)
                    break;
                continue;
            }
            break;
        }
        if (sent != total)
            goto out;
    }
    {
        std::string header_buffer;
        std::string payload;
        bool header_parsed = false;
        bool chunked = false;
        bool has_content_length = false;
        unsigned long long content_length = 0;
        bool protocol_failed = false;
        bool transfer_done = false;
        bool clean_eof = false;
        ChunkedDecoder decoder;
        decoder.set_max_chunk(max_bytes);
        size_t last_reported = 0;
        bool reported_any = false;
        auto report = [&](bool force) {
            if (progress == nullptr)
                return;
            if (reported_any && payload.size() == last_reported)
                return;
            if (!force && !reported_any && payload.empty())
                return;
            last_reported = payload.size();
            reported_any = true;
            const size_t total = (has_content_length && !chunked)
                                     ? static_cast<size_t>(content_length)
                                     : 0u;
            progress(payload.size(), total, progress_context);
        };
        auto append_payload = [&](const char* bytes, size_t length) {
            if (length == 0)
                return true;
            if (payload.size() > max_bytes ||
                length > max_bytes - payload.size())
                return false;
            payload.append(bytes, length);
            report(false);
            return true;
        };
        unsigned char buffer[32768];
        while (!transfer_done) {
            if (monotonic_ms() > overall_deadline) {
                protocol_failed = true;
                break;
            }
            const int got = mbedtls_ssl_read(&ssl, buffer, sizeof(buffer));
            if (got == MBEDTLS_ERR_SSL_WANT_READ ||
                got == MBEDTLS_ERR_SSL_WANT_WRITE)
                continue;
            if (got == 0 || got == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                clean_eof = true;
                break;
            }
            if (got < 0) {
                protocol_failed = true;
                break;
            }
            const char* piece = reinterpret_cast<const char*>(buffer);
            size_t piece_size = size_t(got);
            if (!header_parsed) {
                header_buffer.append(piece, piece_size);
                const size_t header_end = header_buffer.find("\r\n\r\n");
                if (header_end == std::string::npos) {
                    if (header_buffer.size() > 65536u) {
                        protocol_failed = true;
                        break;
                    }
                    continue;
                }
                result->headers = header_buffer.substr(0, header_end);
                if (std::sscanf(result->headers.c_str(),
                                "HTTP/%*d.%*d %d", &result->status) != 1) {
                    protocol_failed = true;
                    break;
                }
                if (result->status != 200) {
                    /* Redirect and error bodies are not needed; framing is
                     * checked for the successful download only. */
                    ok_result = true;
                    goto out;
                }
                chunked = has_header_value(result->headers,
                                           "Transfer-Encoding", "chunked");
                if (!chunked) {
                    const std::string declared =
                        http_header_value(result->headers, "Content-Length");
                    if (!declared.empty()) {
                        if (declared.size() > 20) {
                            protocol_failed = true;
                            break;
                        }
                        unsigned long long expected = 0;
                        for (const unsigned char digit : declared) {
                            if (digit < '0' || digit > '9') {
                                protocol_failed = true;
                                break;
                            }
                            expected = expected * 10 + (digit - '0');
                            if (expected > max_bytes) {
                                protocol_failed = true;
                                break;
                            }
                        }
                        if (protocol_failed)
                            break;
                        has_content_length = true;
                        content_length = expected;
                    }
                }
                header_parsed = true;
                piece = header_buffer.data() + header_end + 4;
                piece_size = header_buffer.size() - header_end - 4;
            }
            if (piece_size == 0)
                continue;
            if (chunked) {
                if (!decoder.feed(piece, piece_size, &payload) ||
                    payload.size() > max_bytes) {
                    protocol_failed = true;
                    break;
                }
                report(false);
                if (decoder.done())
                    transfer_done = true;
            } else {
                size_t usable = piece_size;
                if (has_content_length) {
                    const size_t expected = size_t(content_length);
                    if (payload.size() >= expected) {
                        transfer_done = true;
                        continue;
                    }
                    const size_t remaining = expected - payload.size();
                    if (usable > remaining)
                        usable = remaining;
                }
                if (!append_payload(piece, usable)) {
                    protocol_failed = true;
                    break;
                }
                if (has_content_length &&
                    payload.size() == size_t(content_length))
                    transfer_done = true;
            }
        }
        if (!header_parsed || protocol_failed)
            goto out;
        if (chunked) {
            if (!decoder.done())
                goto out;
        } else if (has_content_length) {
            if (payload.size() != size_t(content_length))
                goto out;
        } else if (!clean_eof) {
            goto out;
        }
        report(true);
        result->body.swap(payload);
        ok_result = true;
    }

out:
    if (handshake_done)
        mbedtls_ssl_close_notify(&ssl);
    mbedtls_net_free(&server);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return ok_result;
}

static bool trusted_update_host(const std::string& host) {
    return host == "github.com" ||
           host == "objects.githubusercontent.com" ||
           host == "release-assets.githubusercontent.com" ||
           host == "github-releases.githubusercontent.com";
}

static bool parse_update_location(const std::string& location,
                                  std::string* host, std::string* path) {
    static const std::string prefix = "https://";
    if (location.size() > 2048 || location.compare(0, prefix.size(), prefix) != 0)
        return false;
    const size_t start = prefix.size();
    const size_t slash = location.find('/', start);
    if (slash == std::string::npos || slash == start)
        return false;
    std::string parsed_host = location.substr(start, slash - start);
    for (char& ch : parsed_host)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (!trusted_update_host(parsed_host))
        return false;
    std::string parsed_path = location.substr(slash);
    for (const unsigned char ch : parsed_path) {
        if (ch <= 0x20 || ch >= 0x7f)
            return false;
    }
    *host = std::move(parsed_host);
    *path = std::move(parsed_path);
    return true;
}

static std::string base64_encode(const unsigned char* input, size_t length) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((length + 2) / 3) * 4);
    for (size_t i = 0; i < length; i += 3) {
        const unsigned int a = input[i];
        const unsigned int b = i + 1 < length ? input[i + 1] : 0;
        const unsigned int c = i + 2 < length ? input[i + 2] : 0;
        const unsigned int value = (a << 16) | (b << 8) | c;
        out.push_back(alphabet[(value >> 18) & 63]);
        out.push_back(alphabet[(value >> 12) & 63]);
        out.push_back(i + 1 < length ? alphabet[(value >> 6) & 63] : '=');
        out.push_back(i + 2 < length ? alphabet[value & 63] : '=');
    }
    return out;
}

static int base64_digit(char ch) {
    if (ch >= 'A' && ch <= 'Z')
        return ch - 'A';
    if (ch >= 'a' && ch <= 'z')
        return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9')
        return ch - '0' + 52;
    if (ch == '+')
        return 62;
    if (ch == '/')
        return 63;
    return -1;
}

static bool base64_decode(const std::string& text,
                          std::vector<unsigned char>* out) {
    out->clear();
    std::string clean;
    clean.reserve(text.size());
    for (const unsigned char ch : text) {
        if (!std::isspace(ch))
            clean.push_back(static_cast<char>(ch));
    }
    if (clean.empty() || clean.size() % 4 != 0)
        return false;
    out->reserve(clean.size() / 4 * 3);
    for (size_t i = 0; i < clean.size(); i += 4) {
        const bool pad2 = clean[i + 2] == '=';
        const bool pad3 = clean[i + 3] == '=';
        if ((pad2 || pad3) && i + 4 != clean.size())
            return false;
        if (pad2 && !pad3)
            return false;
        const int a = base64_digit(clean[i]);
        const int b = base64_digit(clean[i + 1]);
        const int c = pad2 ? 0 : base64_digit(clean[i + 2]);
        const int d = pad3 ? 0 : base64_digit(clean[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0)
            return false;
        const unsigned int value =
            (unsigned(a) << 18) | (unsigned(b) << 12) |
            (unsigned(c) << 6) | unsigned(d);
        out->push_back(static_cast<unsigned char>((value >> 16) & 255));
        if (!pad2)
            out->push_back(static_cast<unsigned char>((value >> 8) & 255));
        if (!pad3)
            out->push_back(static_cast<unsigned char>(value & 255));
    }
    return true;
}

static std::string url_encode(const std::string& value) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size() * 2);
    for (const unsigned char ch : value) {
        if (std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.' || ch == '~')
            out.push_back(static_cast<char>(ch));
        else {
            out.push_back('%');
            out.push_back(hex[(ch >> 4) & 15]);
            out.push_back(hex[ch & 15]);
        }
    }
    return out;
}

static bool rsa_encrypt_base64(mbedtls_pk_context* pk,
                               mbedtls_ctr_drbg_context* drbg,
                               const std::string& plain,
                               std::string* encoded) {
    unsigned char encrypted[512];
    size_t encrypted_length = 0;
    if (mbedtls_pk_encrypt(pk,
                           reinterpret_cast<const unsigned char*>(plain.data()),
                           plain.size(), encrypted, &encrypted_length,
                           sizeof(encrypted), mbedtls_ctr_drbg_random,
                           drbg) != 0)
        return false;
    *encoded = base64_encode(encrypted, encrypted_length);
    return true;
}

static bool rsa_decrypt_base64(mbedtls_pk_context* pk,
                               const std::string& encoded,
                               std::string* plain) {
    std::vector<unsigned char> cipher;
    if (!base64_decode(encoded, &cipher))
        return false;
    mbedtls_rsa_context* rsa = mbedtls_pk_rsa(*pk);
    if (rsa == nullptr)
        return false;
    const size_t block_size = mbedtls_pk_get_len(pk);
    if (block_size < 64 || block_size > 512 || cipher.empty() ||
        cipher.size() % block_size != 0)
        return false;
    plain->clear();
    for (size_t offset = 0; offset < cipher.size(); offset += block_size) {
        unsigned char decrypted[512];
        if (mbedtls_rsa_public(rsa, cipher.data() + offset, decrypted) != 0)
            return false;
        /* The console encrypts responses with its private key; opening them
         * with the public exponent yields a PKCS#1 v1.5 block. */
        if (decrypted[0] != 0 || (decrypted[1] != 1 && decrypted[1] != 2))
            return false;
        size_t end = 2;
        while (end < block_size && decrypted[end] != 0)
            ++end;
        if (end >= block_size)
            return false;
        plain->append(reinterpret_cast<const char*>(decrypted) + end + 1,
                      block_size - end - 1);
    }
    return true;
}

static bool append_utf8(unsigned int codepoint, std::string* out) {
    if (codepoint <= 0x7f) {
        out->push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7ff) {
        out->push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
        out->push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    } else if (codepoint <= 0xffff) {
        if (codepoint >= 0xd800 && codepoint <= 0xdfff)
            return false;
        out->push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
        out->push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
        out->push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    } else if (codepoint <= 0x10ffff) {
        out->push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
        out->push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
        out->push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
        out->push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    } else {
        return false;
    }
    return true;
}

static int hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

struct JsonParser {
    const char* pos;
    const char* end;

    void whitespace() {
        while (pos < end &&
               (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n'))
            ++pos;
    }

    bool string(std::string* out) {
        whitespace();
        if (pos >= end || *pos != '"')
            return false;
        ++pos;
        out->clear();
        while (pos < end) {
            const unsigned char ch = static_cast<unsigned char>(*pos++);
            if (ch == '"')
                return true;
            if (ch < 0x20)
                return false;
            if (ch != '\\') {
                out->push_back(static_cast<char>(ch));
                continue;
            }
            if (pos >= end)
                return false;
            const char escape = *pos++;
            switch (escape) {
            case '"': case '\\': case '/': out->push_back(escape); break;
            case 'b': out->push_back('\b'); break;
            case 'f': out->push_back('\f'); break;
            case 'n': out->push_back('\n'); break;
            case 'r': out->push_back('\r'); break;
            case 't': out->push_back('\t'); break;
            case 'u': {
                if (end - pos < 4)
                    return false;
                unsigned int codepoint = 0;
                for (int i = 0; i < 4; ++i) {
                    const int digit = hex_nibble(pos[i]);
                    if (digit < 0)
                        return false;
                    codepoint = (codepoint << 4) | unsigned(digit);
                }
                pos += 4;
                if (codepoint >= 0xd800 && codepoint <= 0xdbff) {
                    if (end - pos < 6 || pos[0] != '\\' || pos[1] != 'u')
                        return false;
                    pos += 2;
                    unsigned int low = 0;
                    for (int i = 0; i < 4; ++i) {
                        const int digit = hex_nibble(pos[i]);
                        if (digit < 0)
                            return false;
                        low = (low << 4) | unsigned(digit);
                    }
                    pos += 4;
                    if (low < 0xdc00 || low > 0xdfff)
                        return false;
                    codepoint =
                        0x10000 + ((codepoint - 0xd800) << 10) + (low - 0xdc00);
                }
                if (!append_utf8(codepoint, out))
                    return false;
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    bool value(int depth = 0) {
        if (depth > 12)
            return false;
        whitespace();
        if (pos >= end)
            return false;
        if (*pos == '"') {
            std::string ignored;
            return string(&ignored);
        }
        if (*pos == '{') {
            ++pos;
            whitespace();
            if (pos < end && *pos == '}') {
                ++pos;
                return true;
            }
            for (;;) {
                std::string ignored;
                if (!string(&ignored))
                    return false;
                whitespace();
                if (pos >= end || *pos != ':')
                    return false;
                ++pos;
                if (!value(depth + 1))
                    return false;
                whitespace();
                if (pos < end && *pos == ',') {
                    ++pos;
                    continue;
                }
                if (pos < end && *pos == '}') {
                    ++pos;
                    return true;
                }
                return false;
            }
        }
        if (*pos == '[') {
            ++pos;
            whitespace();
            if (pos < end && *pos == ']') {
                ++pos;
                return true;
            }
            for (;;) {
                if (!value(depth + 1))
                    return false;
                whitespace();
                if (pos < end && *pos == ',') {
                    ++pos;
                    continue;
                }
                if (pos < end && *pos == ']') {
                    ++pos;
                    return true;
                }
                return false;
            }
        }
        if (end - pos >= 4 && std::memcmp(pos, "true", 4) == 0) {
            pos += 4;
            return true;
        }
        if (end - pos >= 5 && std::memcmp(pos, "false", 5) == 0) {
            pos += 5;
            return true;
        }
        if (end - pos >= 4 && std::memcmp(pos, "null", 4) == 0) {
            pos += 4;
            return true;
        }
        if (*pos == '-')
            ++pos;
        const char* start = pos;
        while (pos < end &&
               ((*pos >= '0' && *pos <= '9') || *pos == '.' || *pos == 'e' ||
                *pos == 'E' || *pos == '+' || *pos == '-'))
            ++pos;
        return pos != start;
    }
};

struct ZsReply {
    int code = 0;
    std::string msg;
};

static bool parse_reply(const std::string& text, ZsReply* reply) {
    JsonParser parser{text.data(), text.data() + text.size()};
    parser.whitespace();
    if (parser.pos >= parser.end || *parser.pos != '{')
        return false;
    ++parser.pos;
    bool have_code = false;
    bool have_msg = false;
    parser.whitespace();
    if (parser.pos < parser.end && *parser.pos == '}') {
        ++parser.pos;
    } else {
        for (;;) {
            std::string key;
            if (!parser.string(&key))
                return false;
            parser.whitespace();
            if (parser.pos >= parser.end || *parser.pos != ':')
                return false;
            ++parser.pos;
            parser.whitespace();
            if (key == "code") {
                if (parser.pos >= parser.end ||
                    !std::isdigit(static_cast<unsigned char>(*parser.pos)))
                    return false;
                int value = 0;
                while (parser.pos < parser.end &&
                       std::isdigit(static_cast<unsigned char>(*parser.pos))) {
                    value = value * 10 + (*parser.pos++ - '0');
                    if (value > 1000000)
                        return false;
                }
                reply->code = value;
                have_code = true;
            } else if (key == "msg") {
                if (!parser.string(&reply->msg))
                    return false;
                have_msg = true;
            } else if (!parser.value()) {
                return false;
            }
            parser.whitespace();
            if (parser.pos < parser.end && *parser.pos == ',') {
                ++parser.pos;
                continue;
            }
            if (parser.pos < parser.end && *parser.pos == '}') {
                ++parser.pos;
                break;
            }
            return false;
        }
    }
    parser.whitespace();
    return have_code && have_msg && parser.pos == parser.end;
}

static bool zs_request(const char* code, int* preferred_server,
                       std::string* value, std::string* error) {
    mbedtls_pk_context pk;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_init(&pk);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    bool ok = false;
    bool crypto_ready = false;
    if (mbedtls_pk_parse_public_key(
            &pk, reinterpret_cast<const unsigned char*>(kPublicKeyPem),
            std::strlen(kPublicKeyPem) + 1) != 0)
        goto out;
    {
        const unsigned char personal[] = "zskernel-zs-encrypt";
        if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                                  personal, sizeof(personal) - 1) != 0)
            goto out;
    }
    crypto_ready = true;
    {
        const std::string timestamp = std::to_string(std::time(nullptr));
        std::string encrypted_time;
        if (!rsa_encrypt_base64(&pk, &drbg, timestamp, &encrypted_time))
            goto out;
        const std::string canonical =
            "t=" + encrypted_time + "&" + std::string(kAppKey);
        unsigned char digest[16];
        if (mbedtls_md5(
                reinterpret_cast<const unsigned char*>(canonical.data()),
                canonical.size(), digest) != 0)
            goto out;
        static const char hex[] = "0123456789abcdef";
        std::string digest_hex;
        digest_hex.reserve(32);
        for (const unsigned char byte : digest) {
            digest_hex.push_back(hex[byte >> 4]);
            digest_hex.push_back(hex[byte & 15]);
        }
        std::string encrypted_signature;
        if (!rsa_encrypt_base64(&pk, &drbg, digest_hex,
                                &encrypted_signature))
            goto out;
        const std::string form = "t=" + url_encode(encrypted_time) +
                                 "&s=" + url_encode(encrypted_signature);

        for (size_t attempt = 0; attempt < kServerCount; ++attempt) {
            const size_t index =
                (size_t(*preferred_server) + attempt) % kServerCount;
            const std::string path = std::string("/") + code;
            std::string response;
            if (!https_post(kServerPool[index], path, form, &response))
                continue;
            std::string decoded;
            if (!rsa_decrypt_base64(&pk, response, &decoded))
                continue;
            ZsReply reply;
            if (!parse_reply(decoded, &reply))
                continue;
            if (reply.code != 200) {
                *error = reply.msg.empty() ? "服务器拒绝请求" : reply.msg;
                goto out;
            }
            *preferred_server = int(index);
            *value = reply.msg;
            ok = true;
            goto out;
        }
        *error = "无法连接验证服务器";
    }

out:
    if (crypto_ready)
        mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_pk_free(&pk);
    return ok;
}

}  // namespace

ZsContent zs_fetch_content() {
    ZsContent content;
    int preferred_server = 0;
    content.version_ok = zs_request(kVersionCode, &preferred_server,
                                    &content.latest_version,
                                    &content.version_error);
    /* Do not make a failing check wait through a second full pool scan. */
    if (!content.version_ok)
        return content;
    content.notice_ok = zs_request(kNoticeCode, &preferred_server,
                                   &content.notice, &content.notice_error);
    return content;
}

ZsDownload zs_download_loader_asset(const std::string& asset_name,
                                    size_t max_bytes,
                                    ZsDownloadProgress progress,
                                    void* progress_context) {
    ZsDownload download;
    if (asset_name.empty() || asset_name.size() > 64 || max_bytes == 0 ||
        max_bytes > 16u * 1024u * 1024u) {
        download.error = "无效的更新请求";
        return download;
    }
    for (const unsigned char ch : asset_name) {
        if (!std::isalnum(ch) && ch != '.' && ch != '_' && ch != '-') {
            download.error = "无效的更新文件名";
            return download;
        }
    }
    std::string host = "github.com";
    std::string path = "/ZhaoSus/Zskernel/releases/latest/download/" +
                       asset_name;
    for (int hop = 0; hop < 6; ++hop) {
        HttpResult response;
        if (!https_get_once(host.c_str(), path, max_bytes, 90000,
                            &response, progress, progress_context)) {
            download.error = "无法连接更新服务器";
            return download;
        }
        if (response.status == 200) {
            download.data.assign(response.body.begin(), response.body.end());
            download.ok = true;
            return download;
        }
        if (response.status == 301 || response.status == 302 ||
            response.status == 303 || response.status == 307 ||
            response.status == 308) {
            const std::string location =
                http_header_value(response.headers, "Location");
            if (!parse_update_location(location, &host, &path)) {
                download.error = "更新地址不受信任";
                return download;
            }
            continue;
        }
        download.error = "更新服务器返回异常(" +
                         std::to_string(response.status) + ")";
        return download;
    }
    download.error = "更新重定向次数过多";
    return download;
}
