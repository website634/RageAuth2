#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winhttp.h>

#include <cstdarg>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "winhttp.lib")

typedef enum {
    CURLE_OK = 0,
    CURLE_FAILED_INIT = 2,
    CURLE_URL_MALFORMAT = 3,
    CURLE_COULDNT_CONNECT = 7,
    CURLE_HTTP_RETURNED_ERROR = 22,
    CURLE_WRITE_ERROR = 23,
    CURLE_OPERATION_TIMEDOUT = 28,
    CURLE_SSL_CONNECT_ERROR = 35
} CURLcode;

typedef enum {
    CURL_GLOBAL_DEFAULT = 3
} CURL_GLOBAL;

typedef enum {
    CURLOPT_URL = 10002,
    CURLOPT_HTTPHEADER = 10023,
    CURLOPT_POSTFIELDS = 10015,
    CURLOPT_POSTFIELDSIZE = 60,
    CURLOPT_WRITEFUNCTION = 20011,
    CURLOPT_WRITEDATA = 10001,
    CURLOPT_TIMEOUT = 13,
    CURLOPT_SSL_VERIFYPEER = 64,
    CURLOPT_SSL_VERIFYHOST = 81,
    CURLOPT_USERAGENT = 10018,
    CURLOPT_PINNEDPUBLICKEY = 10230
} CURLoption;

typedef enum {
    CURLINFO_RESPONSE_CODE = 0x200002
} CURLINFO;

struct curl_slist {
    char* data = nullptr;
    curl_slist* next = nullptr;
};

using curl_write_callback = size_t (*)(void*, size_t, size_t, void*);

struct CURL {
    std::string url;
    curl_slist* headers = nullptr;
    std::string postfields;
    long postfieldsize = -1;
    curl_write_callback write_function = nullptr;
    void* write_data = nullptr;
    long timeout_seconds = 15;
    long response_code = 0;
};

inline int curl_global_init(long) {
    return 0;
}

inline void curl_global_cleanup() {}

inline CURL* curl_easy_init() {
    return new CURL();
}

inline void curl_easy_cleanup(CURL* curl) {
    delete curl;
}

inline curl_slist* curl_slist_append(curl_slist* list, const char* data) {
    auto* node = new curl_slist();
    const size_t len = std::strlen(data);
    node->data = static_cast<char*>(std::malloc(len + 1));
    std::memcpy(node->data, data, len + 1);

    if (!list) {
        return node;
    }
    auto* tail = list;
    while (tail->next) {
        tail = tail->next;
    }
    tail->next = node;
    return list;
}

inline void curl_slist_free_all(curl_slist* list) {
    while (list) {
        auto* next = list->next;
        std::free(list->data);
        delete list;
        list = next;
    }
}

inline CURLcode curl_easy_setopt(CURL* curl, CURLoption option, ...) {
    if (!curl) {
        return CURLE_FAILED_INIT;
    }

    va_list args;
    va_start(args, option);
    switch (option) {
        case CURLOPT_URL: {
            const char* value = va_arg(args, const char*);
            curl->url = value ? value : "";
            break;
        }
        case CURLOPT_HTTPHEADER:
            curl->headers = va_arg(args, curl_slist*);
            break;
        case CURLOPT_POSTFIELDS: {
            const char* value = va_arg(args, const char*);
            curl->postfields = value ? value : "";
            break;
        }
        case CURLOPT_POSTFIELDSIZE:
            curl->postfieldsize = va_arg(args, long);
            if (curl->postfieldsize >= 0 && static_cast<size_t>(curl->postfieldsize) <= curl->postfields.size()) {
                curl->postfields.resize(static_cast<size_t>(curl->postfieldsize));
            }
            break;
        case CURLOPT_WRITEFUNCTION:
            curl->write_function = va_arg(args, curl_write_callback);
            break;
        case CURLOPT_WRITEDATA:
            curl->write_data = va_arg(args, void*);
            break;
        case CURLOPT_TIMEOUT:
            curl->timeout_seconds = va_arg(args, long);
            break;
        case CURLOPT_SSL_VERIFYPEER:
        case CURLOPT_SSL_VERIFYHOST:
        case CURLOPT_USERAGENT:
        case CURLOPT_PINNEDPUBLICKEY:
            (void)va_arg(args, void*);
            break;
        default:
            break;
    }
    va_end(args);
    return CURLE_OK;
}

inline std::wstring curl_widen(const std::string& value) {
    if (value.empty()) {
        return L"";
    }
    int count = MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
    std::wstring output(count, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), output.data(), count);
    return output;
}

inline CURLcode curl_easy_perform(CURL* curl) {
    if (!curl || curl->url.empty()) {
        return CURLE_URL_MALFORMAT;
    }

    std::wstring full_url = curl_widen(curl->url);
    URL_COMPONENTSW components{};
    wchar_t host[256]{};
    wchar_t path[2048]{};
    components.dwStructSize = sizeof(components);
    components.lpszHostName = host;
    components.dwHostNameLength = static_cast<DWORD>(std::size(host));
    components.lpszUrlPath = path;
    components.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    if (!WinHttpCrackUrl(full_url.c_str(), 0, 0, &components)) {
        return CURLE_URL_MALFORMAT;
    }

    HINTERNET session = WinHttpOpen(L"RageAuthSdkLoader/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        return CURLE_FAILED_INIT;
    }
    DWORD timeout_ms = static_cast<DWORD>(curl->timeout_seconds > 0 ? curl->timeout_seconds * 1000 : 15000);
    WinHttpSetTimeouts(session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

    HINTERNET connection = WinHttpConnect(session, std::wstring(components.lpszHostName, components.dwHostNameLength).c_str(), components.nPort, 0);
    if (!connection) {
        WinHttpCloseHandle(session);
        return CURLE_COULDNT_CONNECT;
    }

    DWORD flags = components.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET request = WinHttpOpenRequest(connection, L"POST", std::wstring(components.lpszUrlPath, components.dwUrlPathLength).c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!request) {
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return CURLE_COULDNT_CONNECT;
    }

    std::wstring headers;
    for (curl_slist* item = curl->headers; item; item = item->next) {
        headers += curl_widen(item->data ? item->data : "");
        headers += L"\r\n";
    }

    BOOL ok = WinHttpSendRequest(
        request,
        headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str(),
        headers.empty() ? 0 : static_cast<DWORD>(headers.size()),
        curl->postfields.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(curl->postfields.data()),
        static_cast<DWORD>(curl->postfields.size()),
        static_cast<DWORD>(curl->postfields.size()),
        0
    );
    if (!ok || !WinHttpReceiveResponse(request, nullptr)) {
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return CURLE_COULDNT_CONNECT;
    }

    DWORD status = 0;
    DWORD status_size = sizeof(status);
    WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size, WINHTTP_NO_HEADER_INDEX);
    curl->response_code = static_cast<long>(status);

    std::string body;
    for (;;) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request, &available) || available == 0) {
            break;
        }
        std::string chunk(available, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(request, chunk.data(), available, &read)) {
            break;
        }
        chunk.resize(read);
        body += chunk;
    }

    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);

    if (curl->write_function) {
        size_t written = curl->write_function(body.data(), 1, body.size(), curl->write_data);
        if (written != body.size()) {
            return CURLE_WRITE_ERROR;
        }
    }
    return CURLE_OK;
}

inline CURLcode curl_easy_getinfo(CURL* curl, CURLINFO info, long* value) {
    if (!curl || !value) {
        return CURLE_FAILED_INIT;
    }
    if (info == CURLINFO_RESPONSE_CODE) {
        *value = curl->response_code;
    }
    return CURLE_OK;
}
