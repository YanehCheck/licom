#pragma once

#include <cstdint>
#include <cstdio>
#include <mutex>
#include <string>

#include "licom/helpers/span.hpp"
#include "licom/status.hpp"

namespace licom_win_ref_client::cli {

	inline std::mutex& io_mutex() {
		static std::mutex mu;
		return mu;
	}

	inline void print_async(const std::string& line) {
		std::lock_guard<std::mutex> lk(io_mutex());
		std::printf("\r%s\n> ", line.c_str());
		std::fflush(stdout);
	}

	inline void print_sync(const std::string& msg) {
		std::lock_guard<std::mutex> lk(io_mutex());
		std::printf("%s\n", msg.c_str());
		std::fflush(stdout);
	}

	inline void print_prompt() {
		std::lock_guard<std::mutex> lk(io_mutex());
		std::printf("> ");
		std::fflush(stdout);
	}

	inline const char* status_name(licom::Status s) {
		switch (s) {
			case licom::Status::Ok:
				return "Ok";
			case licom::Status::Truncated:
				return "Truncated";
			case licom::Status::BadLength:
				return "BadLength";
			case licom::Status::ReservedBits:
				return "ReservedBits";
			case licom::Status::BadValue:
				return "BadValue";
			case licom::Status::BadTag:
				return "BadTag";
			case licom::Status::BadBool:
				return "BadBool";
			case licom::Status::TypeMismatch:
				return "TypeMismatch";
			case licom::Status::UnknownExtensionSection:
				return "UnknownExtensionSection";
			case licom::Status::UnknownSection:
				return "UnknownSection";
			case licom::Status::TooLarge:
				return "TooLarge";
			case licom::Status::BufferFull:
				return "BufferFull";
			case licom::Status::NoResources:
				return "NoResources";
			case licom::Status::NotFound:
				return "NotFound";
			case licom::Status::Unsupported:
				return "Unsupported";
			case licom::Status::Unauthorized:
				return "Unauthorized";
			case licom::Status::Security:
				return "Security";
			case licom::Status::Busy:
				return "Busy";
			case licom::Status::WouldBlock:
				return "WouldBlock";
			case licom::Status::TransportError:
				return "TransportError";
			case licom::Status::AlreadyExists:
				return "AlreadyExists";
		}
		return "Unknown";
	}

	inline void report_status(const char* op, licom::Status s) {
		if (s != licom::Status::Ok) {
			char buf[96];
			std::snprintf(buf, sizeof(buf), "%s failed: %s (%u)", op, status_name(s),
			              static_cast<unsigned>(s));
			print_sync(buf);
		}
	}

	inline std::string format_payload(licom::helpers::Span<const std::uint8_t> payload) {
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

} // namespace licom_win_ref_client::cli
