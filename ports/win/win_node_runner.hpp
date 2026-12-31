#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <thread>
#include <utility>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>

#include "licom/node.hpp"
#include "win_udp_transport.hpp"

namespace licom::ports::win {

	/**
	 * @brief Background-thread runner for a licom::Node on Windows.
	 * @details Replaces manual poll()/tick() loops by waiting on Winsock2 socket readiness and a
	 *          periodic tick timeout. All Node accesses from user threads should go through
	 *          with_node() to synchronize with the background thread.
	 */
	class WinNodeRunner final {
	public:
		explicit WinNodeRunner(Node& node, WinUdpTransport& transport,
		                       std::uint32_t tick_interval_ms = 5u)
			: node_(node), transport_(transport), tick_interval_ms_(tick_interval_ms) {}

		~WinNodeRunner() {
			stop();
		}

		WinNodeRunner(const WinNodeRunner&) = delete;
		WinNodeRunner& operator=(const WinNodeRunner&) = delete;

		/** @brief Starts the background poll/tick thread. Returns false on Winsock event error. */
		[[nodiscard]] bool start() {
			if (running_.load(std::memory_order_acquire)) {
				return true;
			}

			const SOCKET sock = transport_.native_handle();
			if (sock == INVALID_SOCKET) {
				return false;
			}

			sock_event_ = WSACreateEvent();
			wake_event_ = WSACreateEvent();
			if (sock_event_ == WSA_INVALID_EVENT || wake_event_ == WSA_INVALID_EVENT) {
				cleanup_events();
				return false;
			}

			if (WSAEventSelect(sock, sock_event_, FD_READ | FD_CLOSE) == SOCKET_ERROR) {
				cleanup_events();
				return false;
			}

			stop_requested_.store(false, std::memory_order_release);
			running_.store(true, std::memory_order_release);
			thread_ = std::thread(&WinNodeRunner::run_loop, this);
			return true;
		}

		/** @brief Signals the background thread to exit and joins it. */
		void stop() {
			if (!running_.exchange(false, std::memory_order_acq_rel)) {
				return;
			}
			stop_requested_.store(true, std::memory_order_release);
			if (wake_event_ != WSA_INVALID_EVENT) {
				WSASetEvent(wake_event_);
			}
			if (thread_.joinable()) {
				thread_.join();
			}
			const SOCKET sock = transport_.native_handle();
			if (sock != INVALID_SOCKET) {
				WSAEventSelect(sock, nullptr, 0);
				u_long non_blocking = 1;
				ioctlsocket(sock, FIONBIO, &non_blocking);
			}
			cleanup_events();
		}

		/** @brief Returns true if the background thread is currently running. */
		[[nodiscard]] bool is_running() const noexcept {
			return running_.load(std::memory_order_acquire);
		}

		/** @brief Executes @p fn with exclusive thread-safe access to the managed Node. */
		template <typename Fn> auto with_node(Fn&& fn) -> decltype(fn(std::declval<Node&>())) {
			std::lock_guard<std::recursive_mutex> lock(mutex_);
			return fn(node_);
		}

		/** @brief Wakes the background thread early (e.g. after queueing an outgoing request). */
		void wake() noexcept {
			if (wake_event_ != WSA_INVALID_EVENT) {
				WSASetEvent(wake_event_);
			}
		}

	private:
		void run_loop() {
			const SOCKET sock = transport_.native_handle();
			WSAEVENT events[2] = { wake_event_, sock_event_ };

			while (!stop_requested_.load(std::memory_order_acquire)) {
				const DWORD wait_res =
					WSAWaitForMultipleEvents(2u, events, FALSE, tick_interval_ms_, FALSE);

				if (stop_requested_.load(std::memory_order_acquire)) {
					break;
				}

				if (wait_res == WSA_WAIT_EVENT_0) {
					WSAResetEvent(wake_event_);
				}
				else if (wait_res == WSA_WAIT_EVENT_0 + 1u) {
					WSANETWORKEVENTS net_events{};
					WSAEnumNetworkEvents(sock, sock_event_, &net_events);
				}

				{
					std::lock_guard<std::recursive_mutex> lock(mutex_);
					(void) node_.poll();
					node_.tick();
				}
			}
		}

		void cleanup_events() {
			if (sock_event_ != WSA_INVALID_EVENT) {
				WSACloseEvent(sock_event_);
				sock_event_ = WSA_INVALID_EVENT;
			}
			if (wake_event_ != WSA_INVALID_EVENT) {
				WSACloseEvent(wake_event_);
				wake_event_ = WSA_INVALID_EVENT;
			}
		}

		Node& node_;
		WinUdpTransport& transport_;
		std::uint32_t tick_interval_ms_ = 5u;

		std::recursive_mutex mutex_{};
		std::thread thread_{};
		std::atomic<bool> running_{ false };
		std::atomic<bool> stop_requested_{ false };
		WSAEVENT sock_event_ = WSA_INVALID_EVENT;
		WSAEVENT wake_event_ = WSA_INVALID_EVENT;
	};

} // namespace licom::ports::win

