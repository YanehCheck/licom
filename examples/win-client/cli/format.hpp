#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <string>

#include "licom/node.hpp"

namespace licom_win_ref_client::cli {

	inline const char* peer_event_name(licom::PeerEvent ev) {
		switch (ev) {
			case licom::PeerEvent::Appeared:
				return "appeared";
			case licom::PeerEvent::Restarted:
				return "restarted";
			case licom::PeerEvent::Left:
				return "left";
			case licom::PeerEvent::Timeout:
				return "timeout";
		}
		return "unknown";
	}

	inline std::string format_link_addr(const licom::state::LinkAddress& addr) {
		if (addr.length == 0u)
			return "-";
		char buf[64];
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

	inline std::string format_services(const licom::types::Capabilities& caps) {
		std::string out;
		const auto add = [&](bool on, const char* name) {
			if (!on)
				return;
			if (!out.empty())
				out += ',';
			out += name;
		};
		const auto svc = static_cast<std::uint16_t>(caps.services);
		add((svc & static_cast<std::uint16_t>(licom::types::Service::Rpc)) != 0u, "rpc");
		add((svc & static_cast<std::uint16_t>(licom::types::Service::Param)) != 0u, "param");
		add((svc & static_cast<std::uint16_t>(licom::types::Service::Diag)) != 0u, "diag");
		add((svc & static_cast<std::uint16_t>(licom::types::Service::Lease)) != 0u, "lease");
		add((svc & static_cast<std::uint16_t>(licom::types::Service::Ota)) != 0u, "ota");
		if (out.empty()) {
			char buf[16];
			std::snprintf(buf, sizeof(buf), "0x%04X", svc);
			return buf;
		}
		return out;
	}

	inline bool parse_u32(const std::string& s, std::uint32_t& out) {
		if (s.empty())
			return false;
		char* end = nullptr;
		const unsigned long val = std::strtoul(s.c_str(), &end, 0);
		if (end == s.c_str() || *end != '\0')
			return false;
		out = static_cast<std::uint32_t>(val);
		return true;
	}

	inline bool parse_u16(const std::string& s, std::uint16_t& out) {
		std::uint32_t v = 0u;
		if (!parse_u32(s, v) || v > 0xFFFFu)
			return false;
		out = static_cast<std::uint16_t>(v);
		return true;
	}

	inline bool parse_ipv4(const std::string& s, std::uint32_t& out_host_order) {
		unsigned int a = 0, b = 0, c = 0, d = 0;
		if (sscanf_s(s.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4 || a > 255u || b > 255u ||
		    c > 255u || d > 255u) {
			return false;
		}
		out_host_order = (a << 24u) | (b << 16u) | (c << 8u) | d;
		return true;
	}

	inline std::string read_rest_trimmed(std::istringstream& iss) {
		std::string rest;
		std::getline(iss, rest);
		if (!rest.empty() && rest[0] == ' ')
			rest.erase(0u, 1u);
		return rest;
	}

	inline bool parse_payload(const std::string& input, std::vector<std::uint8_t>& out) {
		out.clear();
		if (input.empty())
			return true;

		std::string hex;
		if (input.rfind("hex:", 0u) == 0u) {
			hex = input.substr(4u);
		}
		else if (input.rfind("0x", 0u) == 0u || input.rfind("0X", 0u) == 0u) {
			hex = input.substr(2u);
		}
		else {
			out.assign(input.begin(), input.end());
			return true;
		}

		std::string clean;
		for (char c : hex) {
			if (c != ' ' && c != ':' && c != '\t')
				clean.push_back(c);
		}
		if (clean.size() % 2u != 0u)
			return false;

		out.reserve(clean.size() / 2u);
		for (std::size_t i = 0u; i < clean.size(); i += 2u) {
			const std::string byte_str = clean.substr(i, 2u);
			char* end = nullptr;
			const unsigned long val = std::strtoul(byte_str.c_str(), &end, 16);
			if (end != byte_str.c_str() + 2u)
				return false;
			out.push_back(static_cast<std::uint8_t>(val));
		}
		return true;
	}

	inline const char* node_failure_name(licom::NodeFailure reason) {
		switch (reason) {
			case licom::NodeFailure::IdCollision:
				return "id_collision";
			case licom::NodeFailure::IdAssignmentFailed:
				return "id_assignment_failed";
		}
		return "unknown";
	}
} // namespace licom_win_ref_client::cli
