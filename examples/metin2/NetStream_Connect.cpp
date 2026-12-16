// Example: Metin2 Client -> client/Srcs/Client/EterLib/NetStream.cpp
// 1. Copy include/GateGuard.hpp into client/Srcs/Client/EterLib/
// 2. Replace YOUR_SECRET_API_PATH, YOUR_CUSTOMER_API_KEY, YOUR_USER_AGENT, and YOUR_LICENSE_KEY with values from GateGuard.
// 3. In pack/serverinfo.py you can remove your real server IP and put a placeholder like 8.8.8.8.

#define GG_API_PATH   "/YOUR_SECRET_API_PATH"
#define GG_CLIENT_KEY "YOUR_CUSTOMER_API_KEY"
#define GG_USER_AGENT "YOUR_USER_AGENT"
#include "GateGuard.hpp"
#define GATEGUARD_LICENSE "YOUR_LICENSE_KEY"

bool CNetworkStream::Connect(const CNetworkAddress& c_rkNetAddr, int limitSec)
{
	Clear();

	m_addr = c_rkNetAddr;

	if (!GateGuard_PrepareConnect((sockaddr_in*)&m_addr, GATEGUARD_LICENSE))
	{
		Clear();
		OnConnectFailure();
		return false;
	}

	m_sock = socket(AF_INET, SOCK_STREAM, 0);

	if (m_sock == INVALID_SOCKET)
	{
		Clear();
		OnConnectFailure();
		return false;
	}

	DWORD arg = 1;
	ioctlsocket(m_sock, FIONBIO, &arg); // Non-blocking mode

	if (connect(m_sock, (PSOCKADDR)&m_addr, m_addr.GetSize()) == SOCKET_ERROR)
	{
		int error = WSAGetLastError();

		if (error != WSAEWOULDBLOCK)
		{
			Tracen("error != WSAEWOULDBLOCK");
			Clear();
			OnConnectFailure();
			return false;
		}
	}

	m_connectLimitTime = time(NULL) + limitSec;
	return true;
}
