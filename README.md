# GateGuard Client SDK

Open-source, single-header client integration SDK for the **GateGuard Network** — Multi-Unicast L3/L4/L7 DDoS protection & full IP privacy for game servers and custom TCP/UDP applications.

- **Website:** https://gateguardnetwork.com/
- **Live Benchmarks:** https://gateguardnetwork.com/benchmarks.html
- **Network Infrastructure:** https://gateguardnetwork.com/network-infrastructure.html

---

## Özellikler / Features

- **Tek Dosya, Açık Kaynak (Header-Only):** Harici DLL veya kapalı binary gerektirmez; projenize yalnızca [`include/GateGuard.hpp`](include/GateGuard.hpp) dosyasını eklemeniz yeterlidir.
- **Tam IP Gizliliği & 0 Açık Port:** Ana sunucunuzun gerçek IP adresi dış dünyaya tamamen kapalı kalır; dış taramalarda tüm portlar kapalı görünür.
- **Çoklu Unicast & Düşük Jitter:** İstemci aktif ön sunucular arasından en düşük gecikmeli olanı otomatik seçer ve oturum boyunca aynı sabit rotada kalır.
- **Sunucu Tarafında Sıfır Kurulum:** GRE, IPIP veya WireGuard tüneli gerekmez. Gerçek kullanıcı IP adresi gerekiyorsa isteğe bağlı 8 baytlık hafif entegrasyon veya standart **Proxy Protocol v2** desteklenir.

---

## Hızlı Kurulum (C++ / Metin2 Örneği)

### 1. Dosyayı Ekleyin
[`include/GateGuard.hpp`](include/GateGuard.hpp) dosyasını istemci kaynak kodunuzda `EterLib/` (veya kendi include dizininiz) içine kopyalayın.

### 2. Bağlantı Bloğunu Güncelleyin
[`examples/metin2/NetStream_Connect.cpp`](examples/metin2/NetStream_Connect.cpp) örneğindeki gibi `CNetworkStream::Connect` öncesinde `GateGuard_PrepareConnect` çağrısını ekleyin:

```cpp
#define GG_API_PATH   "/YOUR_SECRET_API_PATH"
#define GG_CLIENT_KEY "YOUR_CUSTOMER_API_KEY"
#define GG_USER_AGENT "YOUR_USER_AGENT"
#include "GateGuard.hpp"
#define GATEGUARD_LICENSE "YOUR_LICENSE_KEY"

// Inside CNetworkStream::Connect (fail-closed):
if (!GateGuard_PrepareConnect((sockaddr_in*)&m_addr, GATEGUARD_LICENSE)) {
    Clear();
    OnConnectFailure();
    return false;
}
```

> **IP Gizliliği Notu (Pack / `serverinfo.py`):** İstemci pack dosyalarınızdaki gerçek sunucu IP adresini tamamen kaldırıp yerine `8.8.8.8` gibi rastgele bir IP yazabilirsiniz. `GateGuard_PrepareConnect` bağlantı anında hedef IP'yi otomatik olarak en düşük pingli GateGuard ön sunucusuna yönlendirir; böylece gerçek sunucu IP'niz pack içinde hiç yer almaz.

### 3. (İsteğe Bağlı) Gerçek Oyuncu IP İletimi
- **Proxy Protocol v2 Destekli Sunucular (Eklenti Gerekmez):** Standart **Proxy Protocol v2** desteği bulunan oyun sunucuları ve servislerde (Minecraft/Velocity, Nginx, HAProxy vb.) sunucu koduna hiçbir eklenti veya değişiklik yapmadan gerçek kullanıcı IP adresleri doğrudan iletilir.
- **Özel Oyun Çekirdekleri (Metin2 Örneği):** Proxy Protocol v2 desteği olmayan özel sunucularda (ban, log ve GM IP kontrolleri için) [`examples/metin2/REAL_IP_DESC_GUIDE.md`](examples/metin2/REAL_IP_DESC_GUIDE.md) rehberindeki 3 adımı uygulamanız yeterlidir.

---

## Platform & Dil Desteği

- **Dil ve İşletim Sistemi Bağımsız:** Bu repodaki hazır başlık dosyası C++ (Windows) içindir; ancak GateGuard bağlantısı herhangi bir dile veya platforma bağımlı değildir. **C#, Go, Python, Rust, Java, Unity, Linux, macOS, Android ve iOS** dahil istemcisi bulunan tüm TCP/UDP uygulamalara uyarlanabilir.
- **Neden Launcher Değil, İstemci İçi Entegrasyon?** Her yeni bağlantıda (ilk giriş, kanal değiştirme veya yeniden bağlanma anında) anlık doğrulama gerektiği için entegrasyon launcher'a değil, doğrudan bağlantıyı başlatan istemci koduna yapılır.

---

## Quick Start (English)

1. Drop [`include/GateGuard.hpp`](include/GateGuard.hpp) into your client source directory.
2. Define your `GG_API_PATH`, `GG_CLIENT_KEY`, and `GG_USER_AGENT` values (from GateGuard) before `#include "GateGuard.hpp"`.
3. Call `if (!GateGuard_PrepareConnect((sockaddr_in*)&targetAddr, "YOUR_LICENSE_KEY")) return false;` right before `connect()`.
4. Optionally enable Real-IP delivery (8-byte GGRI header or standard Proxy Protocol v2) — see [`examples/metin2/REAL_IP_DESC_GUIDE.md`](examples/metin2/REAL_IP_DESC_GUIDE.md).

---

## License

MIT License — see [`LICENSE`](LICENSE).
