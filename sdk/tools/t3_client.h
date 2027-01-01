#ifndef ZSKERNEL_T3_CLIENT_H
#define ZSKERNEL_T3_CLIENT_H

#include <string>
#include <vector>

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

struct T3Download {
    bool ok = false;
    std::vector<unsigned char> data;
    std::string error;
};

/* Downloads a release asset from the fixed official repository. Redirects are
 * restricted to GitHub HTTPS hosts; callers must still authenticate the
 * result cryptographically before executing or installing it. */
T3Download t3_download_loader_asset(const std::string& asset_name,
                                    size_t max_bytes);

#endif
