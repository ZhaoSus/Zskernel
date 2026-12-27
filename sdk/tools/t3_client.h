#ifndef ZSKERNEL_T3_CLIENT_H
#define ZSKERNEL_T3_CLIENT_H

#include <string>

struct T3Content {
    bool version_ok = false;
    std::string latest_version;
    std::string version_error;
    bool notice_ok = false;
    std::string notice;
    std::string notice_error;
};

/* Fetches the latest version and the announcement without logging or returning
 * credentials. The version is returned verbatim for the caller to validate. */
T3Content t3_fetch_content();

#endif
