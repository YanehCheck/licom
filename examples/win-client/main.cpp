// Licom Windows Reference Client

// This file is part of the LiCoM reference implementation for Windows. It demonstrates how to
// create a LiCoM node, set up handlers for peer events and messages, and other functionality. It is
// intended for educational and demonstration purposes only, and is not intended for serious use.
// Due to the REPL nature of this client, not every feature of LiCoM is utilised.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>

#include "cli/command_registry.hpp"
#include "cli/console.hpp"
#include "cli/format.hpp"
#include "commands.hpp"
#include "endpoints.hpp"
#include "licom/node.hpp"
#include "topics.hpp"
#include "win_clock.hpp"
#include "win_file_storage.hpp"
#include "win_node_runner.hpp"
#include "win_random.hpp"
#include "win_udp_transport.hpp"

using namespace licom;
using namespace licom::types;
using namespace licom::ports;
using namespace licom_win_ref_client;

int main(int argc, char** argv) {
	std::uint16_t port = win::WinUdpTransport::kDefaultPort;
	std::uint32_t bind_ip = INADDR_ANY;
	// Default node ID is a solicitation ID, which will be dynamically replaced by a proper ID after
	// joining the network. You can override this with a specific node ID. Any collisions will be
	// attempted to be resolved by the network, but it is recommended to use a unique IDs from the static
	// pool.
	NodeId node_id = NodeId::solicitation();

	for (int i = 1; i < argc; ++i) {
		const std::string arg = argv[i];
		if (arg == "--port" && i + 1 < argc) {
			std::uint32_t v = 0u;
			if (!cli::parse_u32(argv[++i], v) || v == 0u || v > 65535u) {
				std::fprintf(stderr, "Invalid --port value\n");
				return 1;
			}
			port = static_cast<std::uint16_t>(v);
		}
		else if (arg == "--id" && i + 1 < argc) {
			std::uint16_t v = 0u;
			if (!cli::parse_u16(argv[++i], v)) {
				std::fprintf(stderr, "Invalid --id value\n");
				return 1;
			}
			node_id = NodeId(v);
		}
		else if (arg == "--bind" && i + 1 < argc) {
			if (!cli::parse_ipv4(argv[++i], bind_ip)) {
				std::fprintf(stderr, "Invalid --bind IPv4 address\n");
				return 1;
			}
		}
		else {
			std::printf("Usage: %s [--port N] [--id N] [--bind A.B.C.D]\n", argv[0]);
			return 0;
		}
	}

	// --- Dependencies ---
	win::WinClock clock;
	win::WinRandom random;
	win::FileStorage storage("licom_win_client_epoch.bin");
	win::WinUdpTransport transport(port, HardwareId{}, bind_ip);

    // --- Create Node ---
	licom::Node node(transport, clock, storage, random);
	// --- Set Handlers ---
	node.set_peer_event_handler(&on_peer_event);
	node.set_control_modifier_handler(&on_control_modifier);
	node.set_delivery_failure_handler(&on_delivery_failure);
#if LICOM_ENABLE_TIMING
	node.set_deadline_miss_handler(&on_deadline_miss);
#endif
	node.set_node_failure_handler(&on_node_failure);

	node.set_publish_handler(&on_publish);

	// Do not forget to	node.subscribe_topics() after starting the runner as subscriptions are runtime operations.
	LICOM_DEFINE_TOPIC_ENDPOINTS(node, LICOM_DEFINE_TOPIC_ENDPOINT(Topic::Chat, &on_chat));

	LICOM_DEFINE_MESSAGE_ENDPOINTS(node,
		LICOM_DEFINE_MESSAGE_ENDPOINT(1u, msg_echo),
	    LICOM_DEFINE_MESSAGE_ENDPOINT(2u, msg_upper)
	);

#if LICOM_ENABLE_RPC
	LICOM_DEFINE_RPC_ENDPOINTS(node,
		LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add)
	);
#endif

#if LICOM_ENABLE_PARAM
	LICOM_DEFINE_PARAM_ENDPOINTS(node,
		LICOM_DEFINE_PARAM_ENDPOINT(1u, g_demo_gain)
	);
#endif

	// --- Init ---

	NodeConfig cfg{};
	cfg.node_id = node_id;
	cfg.capabilities.services = Service::Diag | Service::Rpc | Service::Param;
	cfg.diag.firmware_version = 0x00010000u;

	const Status init_status = node.init(cfg);
	if (init_status != Status::Ok) {
		std::fprintf(stderr, "Failed to initialize LiCoM node (port %u): %s (%u)\n", port,
		             cli::status_name(init_status), static_cast<unsigned>(init_status));
		return 1;
	}

	// --- Run Using WinNodeRunner ---

	win::WinNodeRunner runner(node, transport);
	if (!runner.start()) {
		std::fprintf(stderr, "Failed to start WinNodeRunner\n");
		return 1;
	}

	// --- Command Loop ---

	node.subscribe_topics();

	cli::CommandRegistry cmds;
	register_default_commands(cmds, clock);

	std::printf("LiCoM Windows reference client started on UDP port %u\n", port);
	cli::print_prompt();

	std::string line;
	while (std::getline(std::cin, line)) {
		if (!cmds.dispatch(line, runner)) {
			break;
		}
		cli::print_prompt();
	}

	runner.stop();
	(void) node.leave();
	return 0;
}
