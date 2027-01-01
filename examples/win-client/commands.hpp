#pragma once

#include <cstdint>
#include <cstdio>
#include <sstream>
#include <string>

#include "cli/command_registry.hpp"
#include "cli/console.hpp"
#include "cli/format.hpp"
#include "win_clock.hpp"

namespace licom_win_ref_client {

	using namespace licom;
	using namespace licom::types;
	using namespace cli;

	// ---- Generic Callbacks -------------------------------------------------

	inline void on_peer_event(NodeId id, PeerEvent ev, void*) {
		char buf[64];
		std::snprintf(buf, sizeof(buf), "[peer 0x%04X] %s", id.raw(), cli::peer_event_name(ev));
		cli::print_async(buf);
	}

	inline void on_control_modifier(const ControlRxContext& ctx) {
		char buf[64];
		std::snprintf(buf, sizeof(buf), "[ctrl <- 0x%04X] modifiers received", ctx.sender.raw());
		cli::print_async(buf);
	}

	inline void on_delivery_failure(NackReason nack_reason, NodeId dest, SequenceNumber seq,
	                                void*) {
		char buf[96];
		std::snprintf(buf, sizeof(buf), "[tx fail -> 0x%04X] seq=%u nack=0x%02X", dest.raw(),
		              static_cast<unsigned>(seq.raw()), nack_reason.raw());
		cli::print_async(buf);
	}

#if LICOM_ENABLE_TIMING
	inline void on_deadline_miss(TopicId topic, NodeId sender, void*) {
		char buf[80];
		std::snprintf(buf, sizeof(buf), "[deadline miss] topic=0x%04X sender=0x%04X", topic.raw(),
		              sender.raw());
		cli::print_async(buf);
	}
#endif

	inline void on_node_failure(NodeFailure reason, void*) {
		char buf[80];
		std::snprintf(buf, sizeof(buf), "[node failure] %s", cli::node_failure_name(reason));
		cli::print_async(buf);
	}

	// ---- Generic REQ/RESP callbacks ----------------------------------------
	inline void on_req_ok(helpers::Span<const std::uint8_t> payload, const ResponseRxContext& ctx) {
		char hdr[96];
		std::snprintf(hdr, sizeof(hdr), "[resp <- 0x%04X] ok (%zu B): ", ctx.sender.raw(),
		              payload.size());
		print_async(std::string(hdr) + format_payload(payload));
	}

	inline void on_req_app_err(ResponseStatus status, helpers::Span<const std::uint8_t> payload,
	                           const ResponseRxContext& ctx) {
		char hdr[96];
		std::snprintf(hdr, sizeof(hdr), "[resp err <- 0x%04X] status=0x%02X (%zu B)",
		              ctx.sender.raw(), status.raw(), payload.size());
		if (payload.empty()) {
			print_async(hdr);
		}
		else {
			print_async(std::string(hdr) + ": " + format_payload(payload));
		}
	}

	inline void on_req_net_err(NackReason reason, const RequestFailureContext& ctx) {
		char buf[96];
		std::snprintf(buf, sizeof(buf), "[net err -> 0x%04X] nack=0x%02X", ctx.dest.raw(),
		              reason.raw());
		print_async(buf);
	}

	// ---- RPC callbacks --------------------------------------------------------

	#if LICOM_ENABLE_RPC
	// ---- RPC introspection callback ----------------------------------------
	inline void on_rpc_introspect_ok(const services::RpcInspectResult& result,
	                                 const ResponseRxContext& ctx) {
		char line[160];
		std::ostringstream out;
		std::snprintf(line, sizeof(line),
		              "[rpc introspect <- 0x%04X] showing %u / %u endpoint(s):\n", ctx.sender.raw(),
		              result.count, result.total);
		out << line;

		for (const auto& d : result.entries) {
			std::string name(d.name);
			std::snprintf(line, sizeof(line),
			              "  ep=0x%04X  %-24s  argc=%-3u (spec %zu B)  retc=%-3u (spec %zu B)\n",
			              d.endpoint_id.raw(), name.c_str(), d.argc, d.arg_specs.size(), d.retc,
			              d.ret_specs.size());
			out << line;
		}
		print_async(out.str());
	}
#endif

	// ---- Command Registration ------------------------------------------------

	inline void register_default_commands(CommandRegistry& cmds,
	                                      licom::ports::win::WinClock& clock) {

		cmds.add(
			"peers", "", "List self state and full peer table entries",
			[&](std::istringstream&, ports::win::WinNodeRunner& r) {
				r.with_node([&](licom::Node& n) {
					const auto& peers = n.state().peers;
					const std::uint32_t now_ms = clock.now_ms();
					char line[256];
					std::ostringstream out;

					// ---- Self (separated first item) ----
					std::snprintf(line, sizeof(line),
				                  "SELF  0x%04X  (identity_state=%u)  Active peers: %zu / %zu\n",
				                  n.state().self_id.raw(),
				                  static_cast<unsigned>(n.identity_state()), peers.size(),
				                  state::PeerTable::kCapacity);
					out << line;
					out << "=================================================================\n";

					if (peers.size() == 0u) {
						out << "  (no active peers)\n";
						print_sync(out.str());
						return;
					}

					// ---- Peers (two lines per entry) ----
					for (const auto& p : peers) {
						if (!p.occupied)
							continue;

						char ttl_buf[24];
						if (p.permanent) {
							std::snprintf(ttl_buf, sizeof(ttl_buf), "perm");
						}
						else {
							const auto rem = static_cast<std::int32_t>(
								static_cast<std::uint32_t>(p.expires_at_ms - now_ms));
							if (rem > 0)
								std::snprintf(ttl_buf, sizeof(ttl_buf), "%d ms", rem);
							else
								std::snprintf(ttl_buf, sizeof(ttl_buf), "expired");
						}

						std::string hw_str;
						if (p.hw_id.empty()) {
							hw_str = "-";
						}
						else {
							char hb[4];
							const auto& raw = p.hw_id.bytes;
							for (std::size_t i = 0u; i < raw.size(); ++i) {
								std::snprintf(hb, sizeof(hb), i == 0u ? "%02X" : ":%02X", raw[i]);
								hw_str += hb;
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
					                  "PEER  0x%04X  | %-21s | epoch=%-3u | ttl=%s\n", p.id.raw(),
					                  format_link_addr(p.addr).c_str(), p.epoch.raw(), ttl_buf);
						out << line;

						std::snprintf(line, sizeof(line),
					                  "      hw=%s  | svc=%s  | tag=0x%02X  | flags=%s\n",
					                  hw_str.c_str(), format_services(p.caps).c_str(), p.caps.tag,
					                  flags.c_str());
						out << line;

						out << "-----------------------------------------------------------------"
							   "\n";
					}

					print_sync(out.str());
				});
				return true;
			});

		cmds.add("pub", "<topic_id> <text>", "Publish payload to topic",
		         [](std::istringstream& iss, ports::win::WinNodeRunner& r) {
					 std::string id_str;
					 std::uint16_t id = 0u;
					 if (!(iss >> id_str) || !parse_u16(id_str, id)) {
						 print_sync("Usage: pub <topic_id> <text>");
						 return true;
					 }
					 const std::string text = read_rest_trimmed(iss);
					 const helpers::Span<const std::uint8_t> bytes(
						 reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
					 report_status("pub", r.with_node([&](licom::Node& n) {
						 return n.publish(TopicId(id), bytes);
					 }));
					 return true;
				 });
		cmds.add("subs", "", "List subscribed topics",
		         [](std::istringstream&, ports::win::WinNodeRunner& r) {
					 r.with_node([&](licom::Node& n) {
						 std::ostringstream out;
						 char line[96];
						 std::snprintf(line, sizeof(line), "Subscribed topics: %zu\n",
				                       n.state().subscriptions.size());
						 out << line;
						 n.state().subscriptions.for_each([&](const auto& s) {
							 std::snprintf(line, sizeof(line), "  0x%04X\n", s.raw());
							 out << line;
						 });
						 print_sync(out.str());
					 });
					 return true;
				 });
		cmds.add("sub", "<topic_id>", "Subscribe to topic",
		         [](std::istringstream& iss, ports::win::WinNodeRunner& r) {
					 std::string id_str;
					 std::uint16_t id = 0u;
					 if (!(iss >> id_str) || !parse_u16(id_str, id)) {
						 print_sync("Usage: sub <topic_id>");
						 return true;
					 }
					 report_status("sub", r.with_node([&](licom::Node& n) {
						 return n.subscribe(TopicId(id));
					 }));
					 return true;
				 });

		cmds.add("unsub", "<topic_id>", "Unsubscribe from topic",
		         [](std::istringstream& iss, ports::win::WinNodeRunner& r) {
					 std::string id_str;
					 std::uint16_t id = 0u;
					 if (!(iss >> id_str) || !parse_u16(id_str, id)) {
						 print_sync("Usage: unsub <topic_id>");
						 return true;
					 }
					 report_status("unsub", r.with_node([&](licom::Node& n) {
						 return n.unsubscribe(TopicId(id));
					 }));
					 return true;
				 });
		cmds.add("req", "<node_id> <endpoint_id> [text|0x..|hex:..]",
		         "Send raw REQUEST to message endpoint",
		         [](std::istringstream& iss, ports::win::WinNodeRunner& r) {
					 std::string id_str, ep_str;
					 std::uint16_t node_id = 0u, ep_id = 0u;
					 if (!(iss >> id_str >> ep_str) || !parse_u16(id_str, node_id) ||
			             !parse_u16(ep_str, ep_id)) {
						 print_sync("Usage: req <node_id> <ep_id> [text|0x..|hex:..]");
						 return true;
					 }

					 const std::string rest = read_rest_trimmed(iss);
					 std::vector<std::uint8_t> payload;
					 if (!parse_payload(rest, payload)) {
						 print_sync("Invalid hex payload (expected even number of hex digits)");
						 return true;
					 }

					 const helpers::Span<const std::uint8_t> bytes(payload.data(), payload.size());
					 report_status("req", r.with_node([&](licom::Node& n) {
						 return n.request<&on_req_ok, &on_req_app_err, &on_req_net_err>(
							 NodeId(node_id), EndpointId(ep_id), bytes);
					 }));
					 return true;
				 });
#if LICOM_ENABLE_RPC
		cmds.add("rpc-inspect", "<node_id> [offset] [max]",
		         "Introspect RPC endpoints on peer (0xFFFF)",
			[](std::istringstream& iss, ports::win::WinNodeRunner& r) {
				std::string id_str;
				std::uint16_t node_id = 0u;
				if (!(iss >> id_str) || !parse_u16(id_str, node_id)) {
					print_sync("Usage: rpc-introspect <node_id> [offset] [max]");
					return true;
				}

				std::uint16_t offset = 0u;
				std::uint16_t max_entries = 0xFFFFu;
				std::string opt;
				if (iss >> opt && !parse_u16(opt, offset)) {
					print_sync("Invalid offset");
					return true;
				}
				if (iss >> opt && !parse_u16(opt, max_entries)) {
					print_sync("Invalid max_entries");
					return true;
				}

				report_status("rpc-introspect", r.with_node([&](licom::Node& n) {
					return n.rpc_inspect<&on_rpc_introspect_ok, &on_req_app_err, &on_req_net_err>(
						NodeId(node_id), offset, max_entries);
				}));
				return true;
			});
#endif
		cmds.add("help", "", "Show this help",
		         [&](std::istringstream&, ports::win::WinNodeRunner&) {
					 cmds.print_help();
					 return true;
				 });

		cmds.add("quit", "", "Leave network and exit",
		         [](std::istringstream&, ports::win::WinNodeRunner&) { return false; });
		cmds.add("exit", "", "Alias for quit",
		         [](std::istringstream&, ports::win::WinNodeRunner&) { return false; });
	}

} // namespace licom_win_ref_client
