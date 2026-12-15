// LinkHelm-WFP — no-driver Web mode implementation. See web_proxy.h.
#define WIN32_LEAN_AND_MEAN
#include "web_proxy.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>

#include <fstream>
#include <filesystem>
#include <sstream>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")

namespace linkhelm {
namespace {

const wchar_t* kProxyKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
const wchar_t* kBackupFile = L"web_proxy_backup.txt";

struct ProxySnapshot {
    DWORD enable = 0;
    std::wstring server;
    std::wstring auto_config;
    bool valid = false;
};

bool ReadProxy(ProxySnapshot* s) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kProxyKey, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return false;
    DWORD enable = 0, type = REG_DWORD, sz = sizeof(enable);
    if (RegQueryValueExW(key, L"ProxyEnable", nullptr, &type,
                         reinterpret_cast<BYTE*>(&enable), &sz) != ERROR_SUCCESS) {
        enable = 0;
    }
    wchar_t buf[1024]{};
    DWORD n = sizeof(buf);
    std::wstring server, autoCfg;
    if (RegQueryValueExW(key, L"ProxyServer", nullptr, nullptr,
                         reinterpret_cast<BYTE*>(buf), &n) == ERROR_SUCCESS) {
        server.assign(buf, n / sizeof(wchar_t));
        if (!server.empty() && server.back() == L'\0') server.pop_back();
    }
    wchar_t buf2[1024]{};
    DWORD n2 = sizeof(buf2);
    if (RegQueryValueExW(key, L"AutoConfigURL", nullptr, nullptr,
                         reinterpret_cast<BYTE*>(buf2), &n2) == ERROR_SUCCESS) {
        autoCfg.assign(buf2, n2 / sizeof(wchar_t));
        if (!autoCfg.empty() && autoCfg.back() == L'\0') autoCfg.pop_back();
    }
    RegCloseKey(key);
    s->enable = enable;
    s->server = server;
    s->auto_config = autoCfg;
    s->valid = true;
    return true;
}

bool WriteProxy(const ProxySnapshot& s) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kProxyKey, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS)
        return false;
    bool ok = true;
    DWORD enable = s.enable;
    if (RegSetValueExW(key, L"ProxyEnable", 0, REG_DWORD,
                       reinterpret_cast<const BYTE*>(&enable), sizeof(enable)) != ERROR_SUCCESS)
        ok = false;
    if (RegSetValueExW(key, L"ProxyServer", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(s.server.c_str()),
                       (DWORD)((s.server.size() + 1) * sizeof(wchar_t))) != ERROR_SUCCESS)
        ok = false;
    if (RegSetValueExW(key, L"AutoConfigURL", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(s.auto_config.c_str()),
                       (DWORD)((s.auto_config.size() + 1) * sizeof(wchar_t))) != ERROR_SUCCESS)
        ok = false;
    RegCloseKey(key);
    // Tell WinINET and browsers the settings changed (INTERNET_OPTION_SETTINGS_CHANGED=39,
    // INTERNET_OPTION_REFRESH=37).
    InternetSetOptionW(nullptr, 39, nullptr, 0);
    InternetSetOptionW(nullptr, 37, nullptr, 0);
    return ok;
}

std::wstring AppDir() {
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring p(path);
    size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? p : p.substr(0, slash);
}

std::wstring BackupPath() { return AppDir() + L"\\" + kBackupFile; }

bool SaveBackup(const ProxySnapshot& s) {
    std::ofstream f(std::filesystem::path(BackupPath()), std::ios::binary | std::ios::trunc);
    if (!f.is_open()) return false;
    // UTF-16LE with a tiny fixed layout: enable|server|autoConfig, one per line.
    auto wide_line = [&f](const std::wstring& line) {
        f.write(reinterpret_cast<const char*>(line.data()), (std::streamsize)(line.size() * 2));
        f.write("\r\0\n\0", 4);
    };
    wide_line(std::to_wstring(s.enable));
    wide_line(s.server);
    wide_line(s.auto_config);
    return f.good();
}

bool LoadBackup(ProxySnapshot* s) {
    std::wifstream f(std::filesystem::path(BackupPath()), std::ios::binary);
    if (!f.is_open()) return false;
    std::wstring a, b, c;
    if (!std::getline(f, a) || !std::getline(f, b) || !std::getline(f, c)) return false;
    if (!a.empty() && a.back() == L'\r') a.pop_back();
    if (!b.empty() && b.back() == L'\r') b.pop_back();
    if (!c.empty() && c.back() == L'\r') c.pop_back();
    s->enable = (DWORD)_wtoi(a.c_str());
    s->server = b;
    s->auto_config = c;
    s->valid = true;
    return true;
}

bool TcpReachable(const std::wstring& ip, int port, DWORD timeout_ms) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    std::string narrow;
    narrow.reserve(ip.size());
    for (wchar_t ch : ip) narrow.push_back(static_cast<char>(ch));  // IP is ASCII
    int rc = getaddrinfo(narrow.c_str(), std::to_string(port).c_str(), &hints, &res);
    bool ok = false;
    if (rc == 0 && res) {
        SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (s != INVALID_SOCKET) {
            u_long mode = 1;  // non-blocking
            ioctlsocket(s, FIONBIO, &mode);
            connect(s, res->ai_addr, (int)res->ai_addrlen);
            fd_set wr{}, ex{};
            FD_ZERO(&wr); FD_ZERO(&ex);
            FD_SET(s, &wr); FD_SET(s, &ex);
            timeval tv{ (long)(timeout_ms / 1000), (long)((timeout_ms % 1000) * 1000) };
            int sel = select(0, nullptr, &wr, &ex, &tv);
            if (sel > 0 && !FD_ISSET(s, &ex)) {
                int err = 0, len = sizeof(err);
                getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &len);
                ok = (err == 0);
            }
            closesocket(s);
        }
        freeaddrinfo(res);
    }
    WSACleanup();
    return ok;
}

// Send an HTTP CONNECT to the phone proxy and require a 200 reply. This proves
// the phone can actually tunnel TLS — stronger than a bare TCP connect.
bool ProxyConnectWorks(const std::wstring& ip, int port,
                       const std::string& target_host, int target_port,
                       DWORD timeout_ms, std::string* reply) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    std::string narrow;
    narrow.reserve(ip.size());
    for (wchar_t ch : ip) narrow.push_back(static_cast<char>(ch));  // IP is ASCII
    int rc = getaddrinfo(narrow.c_str(), std::to_string(port).c_str(), &hints, &res);
    bool ok = false;
    if (rc == 0 && res) {
        SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (s != INVALID_SOCKET) {
            DWORD tv = timeout_ms;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv));
            if (connect(s, res->ai_addr, (int)res->ai_addrlen) == 0) {
                std::string req = "CONNECT " + target_host + ":" + std::to_string(target_port) +
                                  " HTTP/1.1\r\nHost: " + target_host + ":" +
                                  std::to_string(target_port) + "\r\nProxy-Connection: Keep-Alive\r\n\r\n";
                send(s, req.data(), (int)req.size(), 0);
                char buf[512]{};
                int n = recv(s, buf, sizeof(buf) - 1, 0);
                if (n > 0) {
                    buf[n] = '\0';
                    if (reply) *reply = buf;
                    std::string head(buf);
                    ok = (head.find("200") != std::string::npos &&
                          (head.rfind("HTTP/1.", 0) == 0));
                }
            }
            closesocket(s);
        }
        freeaddrinfo(res);
    }
    WSACleanup();
    return ok;
}

WebProxyResult MakeResult(bool ok, const wchar_t* reason, const std::wstring& detail) {
    WebProxyResult r;
    r.ok = ok;
    r.reason = reason;
    r.detail = detail;
    return r;
}

}  // namespace

struct WebProxy::Impl {
    LogFn log;
    bool active = false;
    ProxySnapshot backup;

    void LogLine(const std::wstring& m) { if (log) log(m); }
};

WebProxy::WebProxy(LogFn log) : impl_(new Impl()) { impl_->log = log; }
WebProxy::~WebProxy() { if (impl_->active) Disable(); delete impl_; }
bool WebProxy::active() const { return impl_->active; }

WebProxyResult WebProxy::Probe(const std::wstring& ip, int port, LogFn log) {
    if (ip.empty()) return MakeResult(false, L"bad_ip", L"Phone IP is empty");
    if (port <= 0 || port > 65535) return MakeResult(false, L"bad_ip", L"Invalid HTTP proxy port");
    if (log) log(L"[web] probing phone HTTP proxy " + ip + L":" + std::to_wstring(port));

    if (!TcpReachable(ip, port, 2500)) {
        return MakeResult(false, L"unreachable",
            L"Cannot reach " + ip + L":" + std::to_wstring(port) +
            L". Is the phone in Wi-Fi Direct mode with HostService running?");
    }
    std::string reply;
    if (!ProxyConnectWorks(ip, port, "www.baidu.com", 443, 6000, &reply)) {
        std::string d = "Proxy accepted TCP but CONNECT failed: " + reply.substr(0, 120);
        return MakeResult(false, L"proxy_no_response",
            std::wstring(d.begin(), d.end()));
    }
    return MakeResult(true, L"ok",
        L"Phone HTTP proxy reachable and CONNECT tunnel verified");
}

WebProxyResult WebProxy::Enable(const std::wstring& ip, int port) {
    if (impl_->active) return MakeResult(true, L"ok", L"Web mode already active");

    WebProxyResult p = Probe(ip, port, impl_->log);
    if (!p.ok) return p;

    ProxySnapshot now;
    if (!ReadProxy(&now)) {
        return MakeResult(false, L"registry_denied",
            L"Cannot read current proxy settings (registry access denied)");
    }
    if (!SaveBackup(now)) {
        return MakeResult(false, L"backup_failed",
            L"Cannot write proxy backup file; refusing to change system proxy");
    }

    ProxySnapshot target;
    target.enable = 1;
    target.server = ip + L":" + std::to_wstring(port);
    target.auto_config.clear();  // Scripts would override the manual proxy.
    if (!WriteProxy(target)) {
        WriteProxy(now);  // best-effort rollback
        return MakeResult(false, L"set_failed",
            L"Failed to set system proxy; attempted rollback");
    }
    impl_->backup = now;

    // Verify once more through the now-active system proxy using WinINET.
    HINTERNET h = InternetOpenW(L"LinkHelm-WebProbe", INTERNET_OPEN_TYPE_PROXY,
                                target.server.c_str(), nullptr, 0);
    bool verified = false;
    if (h) {
        HINTERNET url = InternetOpenUrlW(h, L"https://www.baidu.com", nullptr, 0,
                                         INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD, 0);
        if (url) { verified = true; InternetCloseHandle(url); }
        InternetCloseHandle(h);
    }
    if (!verified) {
        impl_->LogLine(L"[web] HTTPS verification failed; rolling back proxy");
        WriteProxy(impl_->backup);
        DeleteFileW(BackupPath().c_str());
        return MakeResult(false, L"https_failed",
            L"HTTPS through the phone proxy failed; original proxy restored");
    }

    impl_->active = true;
    impl_->LogLine(L"[web] system proxy -> " + target.server + L" (HTTPS verified)");
    return MakeResult(true, L"ok",
        L"Web mode active: browsers now use the phone HTTP proxy " + target.server);
}

WebProxyResult WebProxy::Disable() {
    if (!impl_->active) return MakeResult(true, L"ok", L"Web mode not active");
    bool ok = WriteProxy(impl_->backup);
    impl_->active = false;
    if (ok) {
        DeleteFileW(BackupPath().c_str());
        impl_->LogLine(L"[web] system proxy restored to original settings");
        return MakeResult(true, L"ok", L"Original proxy restored");
    }
    return MakeResult(false, L"set_failed",
        L"Could not restore the original proxy; backup file kept at " + BackupPath());
}

WebProxyResult WebProxy::RestoreFromCrash(LogFn log) {
    ProxySnapshot s;
    if (!LoadBackup(&s)) return MakeResult(false, L"ok", L"No crash backup found");
    if (log) log(L"[web] detected leftover proxy backup from a previous session; restoring");
    bool ok = WriteProxy(s);
    if (ok) DeleteFileW(BackupPath().c_str());
    return ok ? MakeResult(true, L"ok", L"Restored proxy after crash")
              : MakeResult(false, L"set_failed", L"Could not restore proxy after crash");
}

}  // namespace linkhelm
