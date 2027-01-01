#ifndef ZSKERNEL_LOG_H
#define ZSKERNEL_LOG_H

#include <android/log.h>
#include <cstdarg>
#include <cstdio>

namespace zskernel::detail {
inline void log(int priority, const char* format, ...) {
    va_list args, android_args;
    va_start(args, format);
    va_copy(android_args, args);
    std::fputs("[dfm] ", stderr);
    std::vfprintf(stderr, format, args);
    std::fputc('\n', stderr);
    __android_log_vprint(priority, "dfm", format, android_args);
    va_end(android_args);
    va_end(args);
}
} // namespace zskernel::detail

#if defined(ZSKERNEL_ENABLE_LOGCAT) || defined(NENEHZ_ENABLE_LOGCAT)
#define ZSKERNEL_DETAIL_LOG(prio, ...) ::zskernel::detail::log((prio), __VA_ARGS__)
#else
#define ZSKERNEL_DETAIL_LOG(prio, ...) \
    do { if constexpr (false) ::zskernel::detail::log((prio), __VA_ARGS__); } while (0)
#endif

#ifndef NDEBUG
#define LOGD(...) ZSKERNEL_DETAIL_LOG(ANDROID_LOG_DEBUG, __VA_ARGS__)
#else
#define LOGD(...) ((void)0)
#endif
#define LOGI(...) ZSKERNEL_DETAIL_LOG(ANDROID_LOG_INFO, __VA_ARGS__)
#define LOGW(...) ZSKERNEL_DETAIL_LOG(ANDROID_LOG_WARN, __VA_ARGS__)
#define LOGE(...) ZSKERNEL_DETAIL_LOG(ANDROID_LOG_ERROR, __VA_ARGS__)

#endif
