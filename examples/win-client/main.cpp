#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#include "licom/node.hpp"
#include "licom/services/diag_client.hpp"
#include "win_clock.hpp"
#include "win_file_storage.hpp"
#include "win_node_runner.hpp"
#include "win_random.hpp"
#include "win_udp_transport.hpp"

using namespace licom;
using namespace licom::ports::win;
using namespace licom::types;

namespace {

	std::mutex g_io_mu;

	// ---- Pretty-printers ---------------------------------------------------

	const char* health_name(services::HealthState h) {
		if (h == services::HealthState::boot())
			return "boot";
		if (h == services::HealthState::ok())
			return "ok";
		if (h == services::HealthState::degraded())
			return "degraded";
		if (h == services::HealthState::fault())
			return "fault";
		if (h == services::HealthState::estop())
			return "estop";
		if (h == services::HealthState::maintenance())
			return "maintenance";
		return h.is_application_defined() ? "app" : "reserved";
	}

	const char* peer_event_name(PeerEvent ev) {
		switch (ev) {
			case PeerEvent::Appeared:
				return "appeared";
			case PeerEvent::Restarted:
				return "restarted";
			case PeerEvent::Left:
				return "left";
			case PeerEvent::Timeout:
				return "timeout";
		}
		return "unknown";
	}

	const char* status_name(Status s) {
		switch (s) {
			case Status::Ok:
				return "Ok";
			case Status::Truncated:
				return "Truncated";
			case Status::BadLength:
				return "BadLength";
			case Status::ReservedBits:
				return "ReservedBits";
			case Status::BadValue:
				return "BadValue";
			case Status::BadTag:
				return "BadTag";
			case Status::BadBool:
				return "BadBool";
			case Status::TypeMismatch:
				return "TypeMismatch";
			case Status::UnknownExtensionSection:
				return "UnknownExtensionSection";
			case Status::UnknownSection:
				return "UnknownSection";
			case Status::TooLarge:
				return "TooLarge";
			case Status::BufferFull:
				return "BufferFull";
			case Status::NoResources:
				return "NoResources";
			case Status::NotFound:
				return "NotFound";
			case Status::Unsupported:
				return "Unsupported";
			case Status::Unauthorized:
				return "Unauthorized";
			case Status::Security:
				return "Security";
			case Status::Busy:
				return "Busy";
			case Status::WouldBlock:
				return "WouldBlock";
			case Status::TransportError:
				return "TransportError";
			case Status::AlreadyExists:
				return "AlreadyExists";
		}
		return "Unknown";
	}

	std::string format_link_addr(const state::LinkAddress& addr) {
		if (addr.length == 0u) {
			return "-";
		}
		char buf[64];
		// Common UDP IPv4 layout: 4-byte IPv4 + 2-byte big-endian port
		if (addr.length == 6u) {
			const auto port = static_cast<std::uint16_t>(
				(static_cast<std::uint16_t>(addr.bytes[4]) << 8u) | addr.bytes[5]);
			std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u", addr.bytes[0], addr.bytes[1],
			              addr.bytes[2], addr.bytes[3], port);
			return buf;
		}
		std::string out;
		out.reserve(addr.length * 3u);
		for (std::size_t i = 0u; i < addr.length; ++i) {
			std::snprintf(buf, sizeof(buf), i == 0u ? "%02X" : ":%02X", addr.bytes[i]);
			out += buf;
		}
		return out;
	}

	std::string format_services(const types::Capabilities& caps) {
		std::string out;
		const auto add = [&](bool on, const char* name) {
			if (!on)
				return;
			if (!out.empty())
				out += ',';
			out += name;
		};
		const auto svc = static_cast<std::uint16_t>(caps.services);
		add((svc & static_cast<std::uint16_t>(Service::Rpc)) != 0u, "rpc");
		add((svc & static_cast<std::uint16_t>(Service::Param)) != 0u, "param");
		add((svc & static_cast<std::uint16_t>(Service::Diag)) != 0u, "diag");
		add((svc & static_cast<std::uint16_t>(Service::Lease)) != 0u, "lease");
		add((svc & static_cast<std::uint16_t>(Service::Ota)) != 0u, "ota");
		if (out.empty()) {
			char buf[16];
			std::snprintf(buf, sizeof(buf), "0x%04X", svc);
			return buf;
		}
		return out;
	}

	std::string format_payload(helpers::Span<const std::uint8_t> payload) {
		std::string out;
		out.reserve(payload.size());
		for (std::uint8_t b : payload) {
			if (b >= 0x20u && b <= 0x7Eu) {
				out.push_back(static_cast<char>(b));
			}
			else {
				char buf[5];
				std::snprintf(buf, sizeof(buf), "\\x%02X", b);
				out += buf;
			}
		}
		return out;
	}

	// Thread-safe print for callbacks running on WinNodeRunner's thread.
	void print_async(const std::string& line) {
		std::lock_guard<std::mutex> lk(g_io_mu);
		std::printf("\r%s\n> ", line.c_str());
		std::fflush(stdout);
	}

	void print_prompt() {
		std::lock_guard<std::mutex> lk(g_io_mu);
		std::printf("> ");
		std::fflush(stdout);
	}

	void print_sync(const std::string& msg) {
		std::lock_guard<std::mutex> lk(g_io_mu);
		std::printf("%s\n", msg.c_str());
		std::fflush(stdout);
	}

	// ---- Callbacks ---------------------------------------------------------

	void on_peer_event(NodeId id, PeerEvent ev, void*) {
		char buf[64];
		std::snprintf(buf, sizeof(buf), "[peer 0x%04X] %s", id.raw(), peer_event_name(ev));
		print_async(buf);
	}

	void on_publish(helpers::Span<const std::uint8_t> payload, const PublishRxContext& ctx) {
		const std::string text = format_payload(payload);
		char hdr[64];
		std::snprintf(hdr, sizeof(hdr), "[pub  0x%04X <- 0x%04X] ", ctx.topic.raw(),
		              ctx.sender.raw());
		print_async(std::string(hdr) + text);
	}

	void on_echo_ok(helpers::Span<const std::uint8_t> payload, const ResponseRxContext& ctx) {
		const std::string text = format_payload(payload);
		char hdr[64];
		std::snprintf(hdr, sizeof(hdr), "[echo <- 0x%04X] ", ctx.sender.raw());
		print_async(std::string(hdr) + text);
	}

	void on_status_ok(const services::DiagStatus& s, const ResponseRxContext& ctx) {
		char buf[128];
		std::snprintf(
			buf, sizeof(buf), "[status <- 0x%04X] uptime=%u ms  health=%s (0x%02X)  peers=%u",
			ctx.sender.raw(), s.uptime_ms, health_name(s.health), s.health.raw(), s.active_peers);
		print_async(buf);
	}

	void on_version_ok(const services::DiagVersion& v, const ResponseRxContext& ctx) {
		char buf[128];
		std::snprintf(buf, sizeof(buf), "[version <- 0x%04X] proto=%u.%u  fw=0x%08X  build=0x%08X",
		              ctx.sender.raw(), v.protocol_major, v.protocol_minor, v.firmware_version,
		              v.build_hash);
		print_async(buf);
	}

	void on_app_err(ResponseStatus status, helpers::Span<const std::uint8_t>,
	                const ResponseRxContext& ctx) {
		char buf[96];
		std::snprintf(buf, sizeof(buf), "[app err <- 0x%04X] status=0x%02X", ctx.sender.raw(),
		              status.raw());
		print_async(buf);
	}

	void on_net_err(NackReason reason, const RequestFailureContext& ctx) {
		char buf[96];
		std::snprintf(buf, sizeof(buf), "[net err -> 0x%04X] nack=0x%02X", ctx.dest.raw(),
		              reason.raw());
		print_async(buf);
	}

	// ---- Parsing -----------------------------------------------------------

	bool parse_u32(const std::string& s, std::uint32_t& out) {
		if (s.empty())
			return false;
		char* end = nullptr;
		const unsigned long val = std::strtoul(s.c_str(), &end, 0);
		if (end == s.c_str() || *end != '\0')
			return false;
		out = static_cast<std::uint32_t>(val);
		return true;
	}

	bool parse_u16(const std::string& s, std::uint16_t& out) {
		std::uint32_t v = 0u;
		if (!parse_u32(s, v) || v > 0xFFFFu)
			return false;
		out = static_cast<std::uint16_t>(v);
		return true;
	}

	bool parse_ipv4(const std::string& s, std::uint32_t& out_host_order) {
		unsigned int a = 0, b = 0, c = 0, d = 0;
		if (sscanf_s(s.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4 || a > 255u || b > 255u ||
		    c > 255u || d > 255u) {
			return false;
		}
		out_host_order = (a << 24u) | (b << 16u) | (c << 8u) | d;
		return true;
	}

	std::string read_rest_trimmed(std::istringstream& iss) {
		std::string rest;
		std::getline(iss, rest);
		if (!rest.empty() && rest[0] == ' ')
			rest.erase(0u, 1u);
		return rest;
	}

	struct Command {
		const char* name;
		const char* usage;
		const char* help;
		std::function<bool(std::istringstream&, WinNodeRunner&)> fn; // returns false to quit
	};

} // namespace

int main(int argc, char** argv) {
	std::uint16_t port = WinUdpTransport::kDefaultPort;
	std::uint32_t bind_ip = INADDR_ANY;
	NodeId node_id = NodeId::solicitation();

	for (int i = 1; i < argc; ++i) {
		const std::string arg = argv[i];
		if (arg == "--port" && i + 1 < argc) {
			std::uint32_t v = 0u;
			if (!parse_u32(argv[++i], v) || v == 0u || v > 65535u) {
				std::fprintf(stderr, "Invalid --port value\n");
				return 1;
			}
			port = static_cast<std::uint16_t>(v);
		}
		else if (arg == "--id" && i + 1 < argc) {
			std::uint16_t v = 0u;
			if (!parse_u16(argv[++i], v)) {
				std::fprintf(stderr, "Invalid --id value\n");
				return 1;
			}
			node_id = NodeId(v);
		}
		else if (arg == "--bind" && i + 1 < argc) {
			if (!parse_ipv4(argv[++i], bind_ip)) {
				std::fprintf(stderr, "Invalid --bind IPv4 address\n");
				return 1;
			}
		}
		else {
			std::printf("Usage: %s [--port N] [--id N] [--bind A.B.C.D]\n", argv[0]);
			return 0;
		}
	}

	WinClock clock;
	WinRandom random;
	FileStorage storage("licom_win_client_epoch.bin");
	WinUdpTransport transport(port, HardwareId{}, bind_ip);

	licom::Node node(transport, clock, storage, random);
	node.set_peer_event_handler(&on_peer_event);
	node.set_publish_handler(&on_publish);

	NodeConfig cfg{};
	cfg.node_id = node_id;
	cfg.capabilities.services = Service::Diag;
	cfg.diag.firmware_version = 0x00010000u;

	const Status init_status = node.init(cfg);
	if (init_status != Status::Ok) {
		std::fprintf(stderr, "Failed to initialize LiCoM node (port %u): %s (%u)\n", port,
		             status_name(init_status), static_cast<unsigned>(init_status));
		return 1;
	}

	WinNodeRunner runner(node, transport);
	if (!runner.start()) {
		std::fprintf(stderr, "Failed to start WinNodeRunner\n");
		return 1;
	}

	const auto report_status = [](const char* op, Status s) {
		if (s != Status::Ok) {
			char buf[96];
			std::snprintf(buf, sizeof(buf), "%s failed: %s (%u)", op, status_name(s),
			              static_cast<unsigned>(s));
			print_sync(buf);
		}
	};

	std::vector<Command> commands;
	commands = {
		{ "peers", "", "List self state and discovered peers",
		  [&](std::istringstream&, WinNodeRunner& r) {
			  r.with_node([&](licom::Node& n) {
				  const auto& peers = n.state().peers;
				  const std::uint32_t now_ms = clock.now_ms();
				  char line[256];
				  std::ostringstream out;

				  std::snprintf(line, sizeof(line),
			                    "Self: 0x%04X  (identity_state=%u)  Active peers: %zu / %zu",
			                    n.state().self_id.raw(), static_cast<unsigned>(n.identity_state()),
			                    peers.size(), state::PeerTable::kCapacity);
				  out << line;

				  if (peers.size() > 0u) {
					  out << "\n\n"
						  << "  NodeId   Address                Epoch  Tag   TTL Remaining  "
				             "Services          Flags\n"
						  << "  ------   ---------------------  -----  ----  -------------  "
				             "----------------  ----------------\n";
					  for (const auto& p : peers) {
						  if (!p.occupied) {
							  continue;
						  }
						  const std::string addr_str = format_link_addr(p.addr);
						  const std::string svc_str = format_services(p.caps);

						  char ttl_buf[24];
						  if (p.permanent) {
							  std::snprintf(ttl_buf, sizeof(ttl_buf), "perm");
						  }
						  else {
							  const auto rem = static_cast<std::int32_t>(
								  static_cast<std::uint32_t>(p.expires_at_ms - now_ms));
							  if (rem > 0) {
								  std::snprintf(ttl_buf, sizeof(ttl_buf), "%d ms", rem);
							  }
							  else {
								  std::snprintf(ttl_buf, sizeof(ttl_buf), "expired");
							  }
						  }

						  std::string flags;
						  if (p.permanent)
							  flags += "perm ";
						  if (p.caps.volatile_only)
							  flags += "volatile ";
						  if (flags.empty())
							  flags = "-";

						  std::snprintf(line, sizeof(line),
					                    "  0x%04X   %-21s  %-5u  0x%02X  %-13s  %-16s  %s\n",
					                    p.id.raw(), addr_str.c_str(), p.epoch.raw(), p.caps.tag,
					                    ttl_buf, svc_str.c_str(), flags.c_str());
						  out << line;
					  }
				  }

				  print_sync(out.str());
			  });
			  return true;
		  } },
		{ "echo", "<node_id> <text>", "Send DIAG ECHO",
		  [&](std::istringstream& iss, WinNodeRunner& r) {
			  std::string id_str;
			  std::uint16_t id = 0u;
			  if (!(iss >> id_str) || !parse_u16(id_str, id)) {
				  print_sync("Usage: echo <node_id> <text>");
				  return true;
			  }
			  const std::string text = read_rest_trimmed(iss);
			  const helpers::Span<const std::uint8_t> bytes(
				  reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
			  const Status s = r.with_node([&](licom::Node& n) {
				  return n.diag_echo<&on_echo_ok, &on_app_err, &on_net_err>(NodeId(id), bytes);
			  });
			  report_status("echo", s);
			  return true;
		  } },
		{ "status", "<node_id>", "Query DIAG STATUS",
		  [&](std::istringstream& iss, WinNodeRunner& r) {
			  std::string id_str;
			  std::uint16_t id = 0u;
			  if (!(iss >> id_str) || !parse_u16(id_str, id)) {
				  print_sync("Usage: status <node_id>");
				  return true;
			  }
			  const Status s = r.with_node([&](licom::Node& n) {
				  return n.diag_status<&on_status_ok, &on_app_err, &on_net_err>(NodeId(id));
			  });
			  report_status("status", s);
			  return true;
		  } },
		{ "version", "<node_id>", "Query DIAG VERSION",
		  [&](std::istringstream& iss, WinNodeRunner& r) {
			  std::string id_str;
			  std::uint16_t id = 0u;
			  if (!(iss >> id_str) || !parse_u16(id_str, id)) {
				  print_sync("Usage: version <node_id>");
				  return true;
			  }
			  const Status s = r.with_node([&](licom::Node& n) {
				  return n.diag_version<&on_version_ok, &on_app_err, &on_net_err>(NodeId(id));
			  });
			  report_status("version", s);
			  return true;
		  } },
		{ "pub", "<topic_id> <text>", "Publish payload to topic",
		  [&](std::istringstream& iss, WinNodeRunner& r) {
			  std::string id_str;
			  std::uint16_t id = 0u;
			  if (!(iss >> id_str) || !parse_u16(id_str, id)) {
				  print_sync("Usage: pub <topic_id> <text>");
				  return true;
			  }
			  const std::string text = read_rest_trimmed(iss);
			  const helpers::Span<const std::uint8_t> bytes(
				  reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
			  const Status s =
				  r.with_node([&](licom::Node& n) { return n.publish(TopicId(id), bytes); });
			  report_status("pub", s);
			  return true;
		  } },
		{ "sub", "<topic_id>", "Subscribe to topic",
		  [&](std::istringstream& iss, WinNodeRunner& r) {
			  std::string id_str;
			  std::uint16_t id = 0u;
			  if (!(iss >> id_str) || !parse_u16(id_str, id)) {
				  print_sync("Usage: sub <topic_id>");
				  return true;
			  }
			  const Status s =
				  r.with_node([&](licom::Node& n) { return n.subscribe(TopicId(id)); });
			  report_status("sub", s);
			  return true;
		  } },
		{ "help", "", "Show this help",
		  [&](std::istringstream&, WinNodeRunner&) {
			  std::ostringstream out;
			  out << "Commands:\n";
			  for (const auto& c : commands) {
				  char line[128];
				  std::snprintf(line, sizeof(line), "  %-8s %-18s %s\n", c.name, c.usage, c.help);
				  out << line;
			  }
			  print_sync(out.str());
			  return true;
		  } },
		{ "quit", "", "Leave network and exit",
		  [](std::istringstream&, WinNodeRunner&) { return false; } },
		{ "exit", "", "Alias for quit", [](std::istringstream&, WinNodeRunner&) { return false; } },
	};

	std::printf("LiCoM Windows client started on UDP port %u\n", port);
	print_prompt();

	std::string line;
	while (std::getline(std::cin, line)) {
		std::istringstream iss(line);
		std::string cmd_name;
		if (!(iss >> cmd_name)) {
			print_prompt();
			continue;
		}

		bool found = false;
		bool keep_running = true;
		for (const auto& c : commands) {
			if (cmd_name == c.name) {
				found = true;
				keep_running = c.fn(iss, runner);
				break;
			}
		}
		if (!found) {
			print_sync("Unknown command (type 'help')");
		}
		if (!keep_running) {
			break;
		}
		print_prompt();
	}

	runner.stop();
	(void) node.leave();
	return 0;
}
