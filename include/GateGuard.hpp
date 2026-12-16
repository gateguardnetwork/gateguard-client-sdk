/*
 * GateGuard Client SDK (Header-Only, Open Source - MIT License)
 * Website : https://gateguardnetwork.com/
 * Usage   : #include "GateGuard.hpp"
 *           GateGuard_PrepareConnect((sockaddr_in*)&targetAddr, "YOUR_LICENSE_KEY");
 */
#pragma once

#pragma warning(push)
#pragma warning(disable: 4996)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#if defined(_WINSOCK2API_)
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#elif defined(_WINSOCKAPI_)
#pragma comment(lib, "wsock32.lib")
#else
#include <windows.h>
#include <winsock.h>
#pragma comment(lib, "wsock32.lib")
#endif

#include <wininet.h>
#include <wincrypt.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "advapi32.lib")

// Required per-customer configuration (request your values from GateGuard and #define before including, or edit here)
#ifndef GG_API_HOST
#define GG_API_HOST "api.gateguardnetwork.com"
#endif
#ifndef GG_API_PATH
#define GG_API_PATH "/YOUR_SECRET_API_PATH"
#endif
#ifndef GG_CLIENT_KEY
#define GG_CLIENT_KEY "YOUR_CUSTOMER_API_KEY"
#endif
#ifndef GG_USER_AGENT
#define GG_USER_AGENT "YOUR_USER_AGENT"
#endif

template <size_t N, uint8_t K>
struct GG_ObfStr {
    char data[N];
    constexpr GG_ObfStr(const char(&s)[N]) : data{} {
        for (size_t i = 0; i < N; ++i)
            data[i] = (char)(s[i] ^ (uint8_t)(K + (uint8_t)(i * 31U)));
    }
    inline void decode(char(&out)[N]) const {
        for (size_t i = 0; i < N; ++i)
            out[i] = (char)(data[i] ^ (uint8_t)(K + (uint8_t)(i * 31U)));
    }
};

#define GG_OBF_DECODE(out_name, lit) \
    static constexpr GG_ObfStr<sizeof(lit), (uint8_t)((__LINE__ * 73U + sizeof(lit) * 19U) & 0xFFU)> _gg_obf_##out_name(lit); \
    char out_name[sizeof(lit)]; \
    _gg_obf_##out_name.decode(out_name)

#pragma pack(push, 1)
struct GG_Packet {
    uint8_t  type, flags;
    uint16_t src_port;
    uint32_t id;
    union {
        uint8_t token[24];
        struct { uint8_t pad[8]; uint64_t env[2]; } challenge;
        struct { uint64_t env[2]; uint8_t pad[8]; } solve;
    } data;
    uint64_t dyn_key[2];
};
#pragma pack(pop)

struct GG_State {
    uint32_t selected_ip;
    char     selected_str[16];
    uint8_t  token[16];
    uint64_t dyn_key[2];
    bool     has_token;
    struct { uint32_t ip; uint32_t rtt; } pool[32];
    int      count;
    uint32_t rng;
};

struct GG_Lock {
    CRITICAL_SECTION cs;
    GG_Lock() { InitializeCriticalSection(&cs); }
    ~GG_Lock() { DeleteCriticalSection(&cs); }
};

inline GG_Lock& GG_L() {
    static GG_Lock l;
    return l;
}

struct GG_Guard {
    CRITICAL_SECTION* pcs;
    GG_Guard() : pcs(&GG_L().cs) { EnterCriticalSection(pcs); }
    ~GG_Guard() { LeaveCriticalSection(pcs); }
};

inline GG_State& GG_S() {
    static GG_State s = {};
    return s;
}

inline uint32_t GG_Rand() {
    GG_State& s = GG_S();
    if (!s.rng) s.rng = (uint32_t)GetTickCount() ^ (uint32_t)(uintptr_t)&s ^ 0x5A17C3E9U;
    s.rng ^= s.rng << 13; s.rng ^= s.rng >> 17; s.rng ^= s.rng << 5;
    return s.rng;
}

inline void GG_SetSelected(uint32_t ip) {
    GG_State& s = GG_S();
    s.selected_ip = ip;
    in_addr in; in.s_addr = ip;
    const char* p = ip ? inet_ntoa(in) : "";
    strncpy(s.selected_str, p ? p : "", 15);
    s.selected_str[15] = '\0';
}

inline void GG_MD5(const char* str, uint8_t out[16]) {
    memset(out, 0, 16);
    HCRYPTPROV p = 0; HCRYPTHASH h = 0; DWORD len = 16;
    size_t slen = strlen(str); if (slen > 110) slen = 110;
    if (CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(p, CALG_MD5, 0, 0, &h)) {
            CryptHashData(h, (const BYTE*)str, (DWORD)slen, 0);
            CryptGetHashParam(h, HP_HASHVAL, out, &len, 0);
            CryptDestroyHash(h);
        }
        CryptReleaseContext(p, 0);
    }
}

inline uint64_t GG_HexToU64(const char* p, int len) {
    uint64_t v = 0;
    for (int i = 0; i < len; ++i) {
        char c = p[i];
        uint64_t d = 0;
        if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint64_t)(c - 'A' + 10);
        else return 0;
        v = (v << 4) | d;
    }
    return v;
}

inline bool GG_IsHexChar(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

inline bool GG_Knock(uint32_t ip) {
    if (!ip) return false;
    SOCKET sk = socket(AF_INET, SOCK_DGRAM, 0);
    if (sk == INVALID_SOCKET) return false;
    u_long nb = 1; ioctlsocket(sk, FIONBIO, &nb);

    GG_State& s = GG_S();
    GG_Packet req = {};
    req.type = 1;
    memcpy(req.data.token, s.token, 16);
    req.dyn_key[0] = s.dyn_key[0];
    req.dyn_key[1] = s.dyn_key[1];

    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)(9954 + (GG_Rand() % 3)));
    a.sin_addr.s_addr = ip;
    sendto(sk, (const char*)&req, sizeof(req), 0, (sockaddr*)&a, sizeof(a));

    bool ok = false, retried = false;
    uint32_t t0 = (uint32_t)GetTickCount();
    while (((uint32_t)GetTickCount() - t0) < 250U) {
        if (!retried && ((uint32_t)GetTickCount() - t0) >= 120U) {
            a.sin_port = htons((uint16_t)(9954 + (GG_Rand() % 3)));
            sendto(sk, (const char*)&req, sizeof(req), 0, (sockaddr*)&a, sizeof(a));
            retried = true;
        }
        fd_set rs; FD_ZERO(&rs); FD_SET(sk, &rs);
        timeval tv = { 0, 10000 };
        if (select(0, &rs, NULL, NULL, &tv) > 0) {
            GG_Packet rsp; sockaddr_in from; int flen = sizeof(from);
            if (recvfrom(sk, (char*)&rsp, sizeof(rsp), 0, (sockaddr*)&from, &flen) >= (int)sizeof(GG_Packet) && rsp.type == 2) {
                GG_Packet slv = {};
                slv.type = 3;
                slv.id = rsp.id;
                slv.data.solve.env[0] = rsp.data.challenge.env[0];
                slv.data.solve.env[1] = rsp.data.challenge.env[1];
                slv.dyn_key[0] = s.dyn_key[0];
                slv.dyn_key[1] = s.dyn_key[1];
                sendto(sk, (const char*)&slv, sizeof(slv), 0, (sockaddr*)&from, sizeof(from));
                ok = true;
                break;
            }
        }
    }
    closesocket(sk);
    return ok;
}

inline bool GG_DiscoverAndSeed() {
    GG_State& s = GG_S();
    if (!s.has_token) return false;

    GG_OBF_DECODE(ua, GG_USER_AGENT);
    GG_OBF_DECODE(host, GG_API_HOST);
    GG_OBF_DECODE(path, GG_API_PATH);
    GG_OBF_DECODE(hdr, "X-GG-Key: " GG_CLIENT_KEY "\r\n");

    char resp[1024] = {};
    HINTERNET hNet = InternetOpenA(ua, INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    SecureZeroMemory(ua, sizeof(ua));
    if (!hNet) {
        SecureZeroMemory(host, sizeof(host));
        SecureZeroMemory(path, sizeof(path));
        SecureZeroMemory(hdr, sizeof(hdr));
        return false;
    }
    DWORD to = 2000;
    InternetSetOptionA(hNet, INTERNET_OPTION_CONNECT_TIMEOUT, &to, sizeof(to));
    InternetSetOptionA(hNet, INTERNET_OPTION_RECEIVE_TIMEOUT, &to, sizeof(to));

    HINTERNET hConn = InternetConnectA(hNet, host, INTERNET_DEFAULT_HTTPS_PORT, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    SecureZeroMemory(host, sizeof(host));

    HINTERNET hReq = NULL;
    if (hConn) {
        hReq = HttpOpenRequestA(hConn, "GET", path, NULL, NULL, NULL,
            INTERNET_FLAG_RELOAD | INTERNET_FLAG_SECURE | INTERNET_FLAG_NO_CACHE_WRITE, 0);
    }
    SecureZeroMemory(path, sizeof(path));

    DWORD tot = 0, rd = 0;
    if (hReq && HttpSendRequestA(hReq, hdr, (DWORD)strlen(hdr), NULL, 0)) {
        SecureZeroMemory(hdr, sizeof(hdr));
        while (tot < sizeof(resp) - 1 && InternetReadFile(hReq, resp + tot, sizeof(resp) - 1 - tot, &rd) && rd > 0) tot += rd;
    } else {
        SecureZeroMemory(hdr, sizeof(hdr));
    }
    if (hReq) InternetCloseHandle(hReq);
    if (hConn) InternetCloseHandle(hConn);
    InternetCloseHandle(hNet);
    if (!tot) return false;

    char* cur = strstr(resp, "\r\n\r\n"); cur = cur ? (cur + 4) : resp;
    while (*cur == ' ' || *cur == '\r' || *cur == '\n') cur++;

    char keyHex[33] = {};
    int kLen = 0;
    while (kLen < 32 && GG_IsHexChar(cur[kLen])) {
        keyHex[kLen] = cur[kLen];
        kLen++;
    }
    if (kLen == 32 && (cur[32] == '\0' || cur[32] == '\r' || cur[32] == '\n' || cur[32] == ' ')) {
        s.dyn_key[0] = GG_HexToU64(keyHex, 16);
        s.dyn_key[1] = GG_HexToU64(keyHex + 16, 16);
        cur += 32;
    } else {
        s.dyn_key[0] = 0;
        s.dyn_key[1] = 0;
    }

    uint32_t rawIps[32]; int rawCount = 0; int seenCount = 0;
    uint32_t ipMask = (uint32_t)s.dyn_key[0];
    while (*cur) {
        while (*cur == ' ' || *cur == '\r' || *cur == '\n' || *cur == ',') cur++;
        if (!*cur) break;
        char hex[9] = {};
        for (int i = 0; i < 8 && *cur && *cur != ',' && *cur != ' ' && *cur != '\r' && *cur != '\n'; ++i) hex[i] = *cur++;
        if (strlen(hex) == 8) {
            uint32_t ip = htonl((uint32_t)strtoul(hex, NULL, 16) ^ ipMask);
            if (rawCount < 32) {
                rawIps[rawCount++] = ip;
            } else {
                uint32_t r = GG_Rand() % (uint32_t)(seenCount + 1);
                if (r < 32U) rawIps[r] = ip;
            }
            seenCount++;
        }
    }
    if (!rawCount) return false;

    SOCKET sk = socket(AF_INET, SOCK_DGRAM, 0);
    if (sk == INVALID_SOCKET) return false;
    u_long nb = 1; ioctlsocket(sk, FIONBIO, &nb);

    GG_Packet req = {};
    req.type = 1;
    memcpy(req.data.token, s.token, 16);
    req.dyn_key[0] = s.dyn_key[0];
    req.dyn_key[1] = s.dyn_key[1];

    uint32_t t0 = (uint32_t)GetTickCount();
    for (int i = 0; i < rawCount; ++i) {
        sockaddr_in a = {}; a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)(9954 + ((GG_Rand() + (uint32_t)i) % 3)));
        a.sin_addr.s_addr = rawIps[i];
        sendto(sk, (const char*)&req, sizeof(req), 0, (sockaddr*)&a, sizeof(a));
    }

    s.count = 0;
    while (((uint32_t)GetTickCount() - t0) < 250U && s.count < rawCount) {
        fd_set rs; FD_ZERO(&rs); FD_SET(sk, &rs);
        timeval tv = { 0, 10000 };
        if (select(0, &rs, NULL, NULL, &tv) > 0) {
            GG_Packet rsp; sockaddr_in from; int flen = sizeof(from);
            while (s.count < 32 && recvfrom(sk, (char*)&rsp, sizeof(rsp), 0, (sockaddr*)&from, &flen) >= (int)sizeof(GG_Packet)) {
                if (rsp.type != 2) continue;
                uint32_t ip = from.sin_addr.s_addr;
                bool dup = false;
                for (int k = 0; k < s.count; ++k) if (s.pool[k].ip == ip) { dup = true; break; }
                if (!dup) { s.pool[s.count].ip = ip; s.pool[s.count++].rtt = (uint32_t)GetTickCount() - t0; }
            }
        }
    }
    closesocket(sk);
    if (!s.count) return false;

    for (int i = 0; i < s.count - 1; ++i)
        for (int j = i + 1; j < s.count; ++j)
            if (s.pool[j].rtt < s.pool[i].rtt) { auto t = s.pool[i]; s.pool[i] = s.pool[j]; s.pool[j] = t; }

    int viable = 0;
    while (viable < s.count && s.pool[viable].rtt <= s.pool[0].rtt + 25U) viable++;
    GG_SetSelected(s.pool[GG_Rand() % (uint32_t)(viable > 0 ? viable : 1)].ip);
    return true;
}

inline bool GateGuard_Init(const char* licenseKey) {
    if (!licenseKey || !licenseKey[0]) return false;
    GG_Guard _gg_lock;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;

    GG_State& s = GG_S();
    GG_MD5(licenseKey, s.token);
    s.has_token = true;
    return GG_DiscoverAndSeed();
}

inline bool GG_TryAllShields(sockaddr_in* targetAddr) {
    GG_State& s = GG_S();
    if (s.selected_ip && GG_Knock(s.selected_ip)) {
        targetAddr->sin_addr.s_addr = s.selected_ip;
        return true;
    }
    for (int i = 0; i < s.count; ++i) {
        if (s.pool[i].ip != s.selected_ip && GG_Knock(s.pool[i].ip)) {
            GG_SetSelected(s.pool[i].ip);
            targetAddr->sin_addr.s_addr = s.selected_ip;
            return true;
        }
    }
    return false;
}

inline bool GateGuard_PrepareConnect(sockaddr_in* targetAddr, const char* licenseKey = NULL) {
    if (!targetAddr) return false;
    GG_Guard _gg_lock;
    GG_State& s = GG_S();
    if (!s.count && licenseKey && licenseKey[0]) GateGuard_Init(licenseKey);
    if (!s.count) return false;

    if (GG_TryAllShields(targetAddr)) return true;

    if (GG_DiscoverAndSeed()) {
        return GG_TryAllShields(targetAddr);
    }
    return false;
}

inline const char* GateGuard_OpenShield(const char* licenseKey = NULL) {
    sockaddr_in d = {}; d.sin_family = AF_INET;
    return GateGuard_PrepareConnect(&d, licenseKey) ? GG_S().selected_str : "";
}

inline const char* GateGuard_GetActiveIP() {
    GG_Guard _gg_lock;
    return GG_S().selected_str;
}

#pragma warning(pop)
