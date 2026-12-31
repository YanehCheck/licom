#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

#include "licom/node.hpp"
#include "licom/services/diag_client.hpp"
#include "win_clock.hpp"
#include "win_file_storage.hpp"
#include "win_node_runner.hpp"
#include "win_random.hpp"
#include "win_udp_transport.hpp"

namespace {
	using namespace licom;
	using namespace licom::ports::win;
	using namespace licom::types;

	std::atomic<bool> g_got_echo{ false };
	std::string g_echo_str{};

	void on_echo_ok(helpers::Span<const std::uint8_t> payload) {
		g_echo_str.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
		g_got_echo.store(true, std::memory_order_release);
	}

	TEST(WinPort, ClockAndRandomWork) {
		WinClock clk;
		const std::uint32_t t0 = clk.now_us();
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
		const std::uint32_t t1 = clk.now_us();
		EXPECT_GE(static_cast<std::uint32_t>(t1 - t0), 1000u);

		WinRandom rng;
		std::array<std::uint8_t, 32u> buf{};
		EXPECT_EQ(rng.fill(helpers::Span<std::uint8_t>(buf.data(), buf.size())), Status::Ok);
		bool any_nonzero = false;
		for (std::uint8_t b : buf) {
			if (b != 0u) {
				any_nonzero = true;
				break;
			}
		}
		EXPECT_TRUE(any_nonzero);
	}

	TEST(WinPort, FileStorageEpochRoundtrip) {
		const std::string path = "licom_test_epoch.bin";
		std::remove(path.c_str());

		FileStorage storage(path);
		RestartEpoch loaded{};
		EXPECT_EQ(storage.load_epoch(loaded), Status::NotFound);

		EXPECT_EQ(storage.save_epoch(RestartEpoch(42u)), Status::Ok);
		EXPECT_EQ(storage.load_epoch(loaded), Status::Ok);
		EXPECT_EQ(loaded.raw(), 42u);

		std::remove(path.c_str());
	}

	TEST(WinPort, WinNodeRunnerDiscoversAndExchangesDiagEcho) {
		g_got_echo.store(false, std::memory_order_release);
		g_echo_str.clear();

		constexpr std::uint16_t kTestPort = 44555u;
		WinClock clk_a;
		WinClock clk_b;
		WinRandom rng_a;
		WinRandom rng_b;
		FileStorage store_a("licom_win_test_a.bin");
		FileStorage store_b("licom_win_test_b.bin");

		// Distinct hardware IDs so two nodes in the same process do not look like loopback.
		const std::array<std::uint8_t, 6u> raw_a = { 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Au };
		const std::array<std::uint8_t, 6u> raw_b = { 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Bu };
		HardwareId hw_a{};
		HardwareId hw_b{};
		ASSERT_TRUE(hw_a.assign(helpers::Span<const std::uint8_t>(raw_a.data(), raw_a.size())));
		ASSERT_TRUE(hw_b.assign(helpers::Span<const std::uint8_t>(raw_b.data(), raw_b.size())));
		WinUdpTransport tr_a(kTestPort, hw_a, 0x7F000001u); // 127.0.0.1
		WinUdpTransport tr_b(kTestPort, hw_b, 0x7F000002u); // 127.0.0.2

		licom::Node node_a(tr_a, clk_a, store_a, rng_a);
		licom::Node node_b(tr_b, clk_b, store_b, rng_b);

		NodeConfig cfg_a{};
		cfg_a.node_id = NodeId(0x0001u);
		cfg_a.volatile_storage = true;
		cfg_a.capabilities.services = Service::Diag;

		NodeConfig cfg_b{};
		cfg_b.node_id = NodeId(0x0002u);
		cfg_b.volatile_storage = true;
		cfg_b.capabilities.services = Service::Diag;

		ASSERT_EQ(node_a.init(cfg_a), Status::Ok);
		ASSERT_EQ(node_b.init(cfg_b), Status::Ok);

		WinNodeRunner runner_a(node_a, tr_a, 2u);
		WinNodeRunner runner_b(node_b, tr_b, 2u);
		ASSERT_TRUE(runner_a.start());
		ASSERT_TRUE(runner_b.start());

		// Wait up to 2s for automatic background discovery & echo.
		bool sent = false;
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
		while (std::chrono::steady_clock::now() < deadline &&
		       !g_got_echo.load(std::memory_order_acquire)) {
			if (!sent) {
				runner_a.with_node([&](licom::Node& n) {
					if (n.state().peers.find(NodeId(0x0002u)) != nullptr) {
						const char msg[] = "hello-win";
						const Status s = n.diag_echo<&on_echo_ok>(
							NodeId(0x0002u),
							helpers::Span<const std::uint8_t>(
								reinterpret_cast<const std::uint8_t*>(msg), sizeof(msg) - 1u));
						if (s == Status::Ok) {
							sent = true;
						}
					}
				});
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(5));
		}

		runner_a.stop();
		runner_b.stop();

		EXPECT_TRUE(sent);
		EXPECT_TRUE(g_got_echo.load(std::memory_order_acquire));
		EXPECT_EQ(g_echo_str, "hello-win");
	}

} // namespace
