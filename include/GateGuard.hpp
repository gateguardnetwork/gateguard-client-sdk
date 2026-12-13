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
};
#pragma pack(pop)

struct GG_State {
    uint32_t selected_ip;
    char     selected_str[16];
    uint8_t  token[16];
    struct { uint32_t ip; uint32_t rtt; } pool[16];
    int      count;
    uint32_t rng;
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

inline bool GG_Knock(uint32_t ip) {
    if (!ip) return false;
    SOCKET sk = socket(AF_INET, SOCK_DGRAM, 0);
    if (sk == INVALID_SOCKET) return false;
    u_long nb = 1; ioctlsocket(sk, FIONBIO, &nb);

    GG_Packet req = {};
    req.type = 1;
    memcpy(req.data.token, GG_S().token, 16);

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
                sendto(sk, (const char*)&slv, sizeof(slv), 0, (sockaddr*)&from, sizeof(from));
                ok = true;
                break;
            }
        }
    }
    closesocket(sk);
    return ok;
}

inline bool GateGuard_Init(const char* licenseKey) {
    if (!licenseKey || !licenseKey[0]) return false;
    WSADATA wsa; WSAStartup(MAKEWORD(1, 1), &wsa);

    GG_State& s = GG_S();
    GG_MD5(licenseKey, s.token);

    char resp[1024] = {};
    HINTERNET hNet = InternetOpenA("GateGuardM2", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (!hNet) return false;
    DWORD to = 2000;
    InternetSetOptionA(hNet, INTERNET_OPTION_CONNECT_TIMEOUT, &to, sizeof(to));
    InternetSetOptionA(hNet, INTERNET_OPTION_RECEIVE_TIMEOUT, &to, sizeof(to));
    HINTERNET hUrl = InternetOpenUrlA(hNet, "https://api.gateguardnetwork.com", NULL, 0,
        INTERNET_FLAG_RELOAD | INTERNET_FLAG_SECURE | INTERNET_FLAG_NO_CACHE_WRITE, 0);
    DWORD tot = 0, rd = 0;
    if (hUrl) {
        while (tot < sizeof(resp) - 1 && InternetReadFile(hUrl, resp + tot, sizeof(resp) - 1 - tot, &rd) && rd > 0) tot += rd;
        InternetCloseHandle(hUrl);
    }
    InternetCloseHandle(hNet);
    if (!tot) return false;

    uint32_t rawIps[16]; int rawCount = 0;
    char* cur = strstr(resp, "\r\n\r\n"); cur = cur ? (cur + 4) : resp;
    while (*cur && rawCount < 16) {
        while (*cur == ' ' || *cur == '\r' || *cur == '\n' || *cur == ',') cur++;
        char hex[9] = {};
        for (int i = 0; i < 8 && *cur && *cur != ',' && *cur != ' ' && *cur != '\r' && *cur != '\n'; ++i) hex[i] = *cur++;
        if (strlen(hex) == 8) rawIps[rawCount++] = htonl((uint32_t)strtoul(hex, NULL, 16) ^ 0x9D8B7A44U);
    }
    if (!rawCount) return false;

    SOCKET sk = socket(AF_INET, SOCK_DGRAM, 0);
    if (sk == INVALID_SOCKET) return false;
    u_long nb = 1; ioctlsocket(sk, FIONBIO, &nb);

    GG_Packet req = {};
    req.type = 1;
    memcpy(req.data.token, s.token, 16);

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
            while (s.count < 16 && recvfrom(sk, (char*)&rsp, sizeof(rsp), 0, (sockaddr*)&from, &flen) >= (int)sizeof(GG_Packet)) {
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

inline bool GateGuard_PrepareConnect(sockaddr_in* targetAddr, const char* licenseKey = NULL) {
    if (!targetAddr) return false;
    GG_State& s = GG_S();
    if (!s.count && licenseKey && licenseKey[0]) GateGuard_Init(licenseKey);
    if (!s.count) return false;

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

inline const char* GateGuard_OpenShield(const char* licenseKey = NULL) {
    sockaddr_in d = {}; d.sin_family = AF_INET;
    return GateGuard_PrepareConnect(&d, licenseKey) ? GG_S().selected_str : "";
}

inline const char* GateGuard_GetActiveIP() {
    return GG_S().selected_str;
}

#pragma warning(pop)
