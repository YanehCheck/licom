#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include "licom/config.hpp"
#include "licom/interfaces/transport.hpp"

namespace licom::ports::win {

	/**
	 * @brief Non-blocking UDP/IPv4 transport for Windows using Winsock2.
	 * @details LinkAddress encoding (6 bytes): [ip0, ip1, ip2, ip3, port_hi, port_lo].
	 *          Multicast defaults follow spec §12.2: all-nodes `239.192.0.1`,
	 *          topic `239.193.0xHH.0xLL`.
	 */
	class WinUdpTransport final : public interfaces::ITransport {
	public:
		inline static constexpr std::uint16_t kDefaultPort = 44454u;
		inline static constexpr std::size_t kAddrLen = 6u;

		explicit WinUdpTransport(std::uint16_t port = kDefaultPort,
		                         types::HardwareId hw_id = {},
		                         std::uint32_t bind_ipv4_host_order = INADDR_ANY)
			: port_(port), hw_id_(hw_id), bind_ip_host_(bind_ipv4_host_order) {
			if (hw_id_.empty()) {
				const std::uint32_t pid = static_cast<std::uint32_t>(GetCurrentProcessId());
				const std::array<std::uint8_t, 6u> auto_id = {
					0x02u,
					static_cast<std::uint8_t>((pid >> 8u) & 0xFFu),
					static_cast<std::uint8_t>(pid & 0xFFu),
					static_cast<std::uint8_t>((port >> 8u) & 0xFFu),
					static_cast<std::uint8_t>(port & 0xFFu),
					0x01u,
				};
				(void) hw_id_.assign(
					helpers::Span<const std::uint8_t>(auto_id.data(), auto_id.size()));
			}
		}

		~WinUdpTransport() override {
			if (socket_ != INVALID_SOCKET) {
				closesocket(socket_);
				socket_ = INVALID_SOCKET;
			}
			if (wsa_initialized_) {
				WSACleanup();
				wsa_initialized_ = false;
			}
		}

		WinUdpTransport(const WinUdpTransport&) = delete;
		WinUdpTransport& operator=(const WinUdpTransport&) = delete;

		[[nodiscard]] Status init() override {
			WSADATA wsa_data{};
			if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
				return Status::TransportError;
			}
			wsa_initialized_ = true;

			socket_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
			if (socket_ == INVALID_SOCKET) {
				return Status::TransportError;
			}

			// Allow multiple local processes to bind the same port for testing.
			const BOOL reuse = TRUE;
			setsockopt(socket_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
			           sizeof(reuse));

			// Enable loopback so local multicast tests work on one host.
			const BOOL loop = TRUE;
			setsockopt(socket_, IPPROTO_IP, IP_MULTICAST_LOOP, reinterpret_cast<const char*>(&loop),
			           sizeof(loop));

			// Single-hop TTL.
			const DWORD ttl = 1;
			setsockopt(socket_, IPPROTO_IP, IP_MULTICAST_TTL, reinterpret_cast<const char*>(&ttl),
			           sizeof(ttl));

			// Prevent IP-layer fragmentation (spec §12.2).
			const DWORD df = 1;
			setsockopt(socket_, IPPROTO_IP, IP_DONTFRAGMENT, reinterpret_cast<const char*>(&df),
			           sizeof(df));

			sockaddr_in bind_addr{};
			bind_addr.sin_family = AF_INET;
			bind_addr.sin_addr.s_addr = htonl(bind_ip_host_);
			bind_addr.sin_port = htons(port_);

			if (bind(socket_, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) ==
			    SOCKET_ERROR) {
				return Status::TransportError;
			}

			if (bind_ip_host_ != INADDR_ANY) {
				const in_addr if_addr = bind_addr.sin_addr;
				setsockopt(socket_, IPPROTO_IP, IP_MULTICAST_IF,
				           reinterpret_cast<const char*>(&if_addr), sizeof(if_addr));
			}

			u_long non_blocking = 1;
			if (ioctlsocket(socket_, FIONBIO, &non_blocking) == SOCKET_ERROR) {
				return Status::TransportError;
			}

			// Join all-nodes multicast group (239.192.0.1, spec §12.2).
			all_nodes_addr_ = make_all_nodes_sockaddr();
			ip_mreq mreq{};
			mreq.imr_multiaddr = all_nodes_addr_.sin_addr;
			mreq.imr_interface.s_addr = htonl(bind_ip_host_);
			if (setsockopt(socket_, IPPROTO_IP, IP_ADD_MEMBERSHIP,
			               reinterpret_cast<const char*>(&mreq), sizeof(mreq)) == SOCKET_ERROR) {
				return Status::TransportError;
			}

			return Status::Ok;
		}

		[[nodiscard]] std::size_t max_datagram_size() const override {
			return LICOM_MAX_MESSAGE;
		}

		[[nodiscard]] bool supports_multicast() const override {
			return true;
		}
		[[nodiscard]] types::HardwareId hardware_id() const override {
			return hw_id_;
		}
		[[nodiscard]] SOCKET native_handle() const noexcept {
			return socket_;
		}

		[[nodiscard]] Status send_unicast(const state::LinkAddress& dest,
		                                  helpers::Span<const std::uint8_t> datagram,
		                                  types::Priority prio) override {
			sockaddr_in to{};
			if (!unpack_addr(dest, to)) {
				return Status::BadValue;
			}
			apply_dscp(prio);
			return send_raw(to, datagram);
		}

		[[nodiscard]] Status send_broadcast(helpers::Span<const std::uint8_t> datagram,
		                                    types::Priority prio) override {
			apply_dscp(prio);
			return send_raw(all_nodes_addr_, datagram);
		}

		[[nodiscard]] Status send_topic(types::TopicId topic,
		                                helpers::Span<const std::uint8_t> datagram,
		                                types::Priority prio) override {
			const auto raw = topic.raw();
			const sockaddr_in group =
				make_multicast_sockaddr(static_cast<std::uint8_t>((raw >> 8) & 0xFFu),
			                            static_cast<std::uint8_t>(raw & 0xFFu));
			apply_dscp(prio);
			return send_raw(group, datagram);
		}

		[[nodiscard]] Status receive(helpers::Span<std::uint8_t> buffer, std::size_t& out_len,
		                             state::LinkAddress& out_src) override {
			sockaddr_in from{};
			int from_len = sizeof(from);
			const int n = recvfrom(socket_, reinterpret_cast<char*>(buffer.data()),
			                       static_cast<int>(buffer.size()), 0,
			                       reinterpret_cast<sockaddr*>(&from), &from_len);
			if (n == SOCKET_ERROR) {
				const int err = WSAGetLastError();
				if (err == WSAEWOULDBLOCK) {
					return Status::WouldBlock;
				}
				return Status::TransportError;
			}

			out_len = static_cast<std::size_t>(n);
			pack_addr(from, out_src);
			return Status::Ok;
		}

		[[nodiscard]] Status join_topic(types::TopicId topic) override {
			return update_topic_membership(topic, IP_ADD_MEMBERSHIP);
		}

		[[nodiscard]] Status leave_topic(types::TopicId topic) override {
			return update_topic_membership(topic, IP_DROP_MEMBERSHIP);
		}

	private:
		sockaddr_in make_all_nodes_sockaddr() const {
			sockaddr_in addr{};
			addr.sin_family = AF_INET;
			addr.sin_port = htons(port_);
			const std::uint8_t bytes[4] = { 239u, 192u, 0u, 1u };
			std::memcpy(&addr.sin_addr, bytes, sizeof(bytes));
			return addr;
		}

		sockaddr_in make_multicast_sockaddr(std::uint8_t hi, std::uint8_t lo) const {
			sockaddr_in addr{};
			addr.sin_family = AF_INET;
			addr.sin_port = htons(port_);
			const std::uint8_t bytes[4] = { 239u, 193u, hi, lo };
			std::memcpy(&addr.sin_addr, bytes, sizeof(bytes));
			return addr;
		}

		Status update_topic_membership(types::TopicId topic, int optname) {
			const auto raw = topic.raw();
			const sockaddr_in group =
				make_multicast_sockaddr(static_cast<std::uint8_t>((raw >> 8) & 0xFFu),
			                            static_cast<std::uint8_t>(raw & 0xFFu));
			ip_mreq mreq{};
			mreq.imr_multiaddr = group.sin_addr;
			mreq.imr_interface.s_addr = htonl(bind_ip_host_);
			if (setsockopt(socket_, IPPROTO_IP, optname, reinterpret_cast<const char*>(&mreq),
			               sizeof(mreq)) == SOCKET_ERROR) {
				return Status::TransportError;
			}
			return Status::Ok;
		}

		Status send_raw(const sockaddr_in& to, helpers::Span<const std::uint8_t> datagram) const {
			if (datagram.size() > max_datagram_size()) {
				return Status::BufferFull;
			}
			const int sent = sendto(socket_, reinterpret_cast<const char*>(datagram.data()),
			                        static_cast<int>(datagram.size()), 0,
			                        reinterpret_cast<const sockaddr*>(&to), sizeof(to));
			return sent == static_cast<int>(datagram.size()) ? Status::Ok : Status::TransportError;
		}

		void apply_dscp(types::Priority prio) {
			static constexpr int kDscpTable[8] = {
				1,  // 0: LOWEST   -> LE   (1)
				8,  // 1: LOW      -> CS1  (8)
				0,  // 2: LOWER    -> CS0  (0)
				0,  // 3: NORMAL   -> CS0  (0)
				18, // 4: HIGHER   -> AF21 (18)
				26, // 5: HIGH     -> AF31 (26)
				34, // 6: HIGHEST  -> AF41 (34)
				46, // 7: REALTIME -> EF   (46)
			};

			const auto idx = static_cast<std::size_t>(prio.raw()) & 0x07u;
			const int tos = kDscpTable[idx] << 2;
			if (tos == last_tos_) {
				return;
			}
			if (setsockopt(socket_, IPPROTO_IP, IP_TOS, reinterpret_cast<const char*>(&tos),
			               sizeof(tos)) != SOCKET_ERROR) {
				last_tos_ = tos;
			}
		}

		static void pack_addr(const sockaddr_in& in, state::LinkAddress& out) {
			out = state::LinkAddress{};
			out.length = static_cast<std::uint8_t>(kAddrLen);
			std::memcpy(out.bytes.data(), &in.sin_addr, 4u);
			std::memcpy(out.bytes.data() + 4u, &in.sin_port, 2u);
		}

		static bool unpack_addr(const state::LinkAddress& in, sockaddr_in& out) {
			if (in.length != kAddrLen) {
				return false;
			}
			out = sockaddr_in{};
			out.sin_family = AF_INET;
			std::memcpy(&out.sin_addr, in.bytes.data(), 4u);
			std::memcpy(&out.sin_port, in.bytes.data() + 4u, 2u);
			return true;
		}

		std::uint16_t port_;
		types::HardwareId hw_id_{};
		std::uint32_t bind_ip_host_ = INADDR_ANY;
		SOCKET socket_ = INVALID_SOCKET;
		sockaddr_in all_nodes_addr_{};
		int last_tos_ = -1;
		bool wsa_initialized_ = false;
	};

} // namespace licom::ports::win
