#ifndef ZSKERNEL_ZS_CLIENT_H
#define ZSKERNEL_ZS_CLIENT_H

#include <cstddef>
#include <string>
#include <vector>

struct ZsContent {
    bool version_ok = false;
    std::string latest_version;
    std::string version_error;
    bool notice_ok = false;
    std::string notice;
    std::string notice_error;
};

/* Fetches the latest version and the announcement without logging or returning
 * credentials. The version is returned verbatim for the caller to validate. */
ZsContent zs_fetch_content();

struct ZsDownload {
    bool ok = false;
    std::vector<unsigned char> data;
    std::string error;
};

/* Receives the decoded response body as it arrives. total is zero when the
 * server did not declare a length; it is never larger than max_bytes. */
using ZsDownloadProgress = void (*)(size_t received, size_t total, void* context);

/* Downloads a release asset from the fixed official repository. Redirects are
 * restricted to GitHub HTTPS hosts; callers must still authenticate the
 * result cryptographically before executing or installing it. The progress
 * callback is optional and is used only for the final HTTP 200 response. */
ZsDownload zs_download_loader_asset(const std::string& asset_name,
                                    size_t max_bytes,
                                    ZsDownloadProgress progress = nullptr,
                                    void* progress_context = nullptr);

#endif
