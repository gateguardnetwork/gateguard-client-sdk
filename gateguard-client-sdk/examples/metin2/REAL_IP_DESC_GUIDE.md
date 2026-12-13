# GateGuard Real-IP (GGRI 8B) — Metin2 Game Source Entegrasyonu

Bu rehber, GateGuard arkasında çalışan Metin2 oyun sunucularının (ban, log ve GM IP kontrolleri için) oyuncuların gerçek IP adreslerini kayıpsız şekilde okuması içindir.

---

## 1. Adım: `desc.h`
`DESC` sınıfının içine (`protected:` veya `private:` bölümüne, `m_stHost` altına) ekleyin:

```cpp
bool m_bRealIpChecked;
```

## 2. Adım: `desc.cpp` → `DESC::Initialize()`
`DESC::Initialize()` içinde değişkenlerin sıfırlandığı yere ekleyin:

```cpp
m_bRealIpChecked = false;
```

## 3. Adım: `desc.cpp` → `DESC::ProcessInput()`
`buffer_write_proceed(m_lpInputBuffer, bytes_read);` satırının hemen altına ekleyin:

```cpp
	if (!m_bRealIpChecked)
	{
		int buf_len = buffer_size(m_lpInputBuffer);
		if (buf_len > 0)
		{
			const uint8_t* raw = (const uint8_t*)buffer_read_peek(m_lpInputBuffer);
			if (buf_len < 8)
			{
				if (raw[0] == 0x49)
					return 0;

				m_bRealIpChecked = true;
			}
			else
			{
				#pragma pack(push, 1)
				struct RealIpTag
				{
					uint32_t magic;
					uint32_t real_client_ip;
				};
				#pragma pack(pop)

				const RealIpTag* tag = (const RealIpTag*)raw;
				if (tag->magic == 0x47475249)
				{
					m_SockAddr.sin_addr.s_addr = tag->real_client_ip;
					m_stHost = inet_ntoa(m_SockAddr.sin_addr);
					buffer_read_proceed(m_lpInputBuffer, sizeof(RealIpTag));
					m_bRealIpChecked = true;

					if (buffer_size(m_lpInputBuffer) == 0)
						return 0;
				}
				else
				{
					m_bRealIpChecked = true;
				}
			}
		}
	}
```
