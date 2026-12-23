#include "licom/simpleargs/writer.hpp"

namespace licom::simpleargs {

	using helpers::Span;

	void ArgsWriter::put_void() {
		if (!ok()) {
			return;
		}
		if (streaming_) {
			failed_ = true;
			return;
		}
		out_.u8(Type::void_type().raw());
		if (!out_.ok()) {
			failed_ = true;
		}
	}

	void ArgsWriter::put_str(std::string_view s) {
		if (!ok()) {
			return;
		}
		if (streaming_ || s.size() > Type::kMaxVarLength) {
			failed_ = true;
			return;
		}
		out_.u8(Type::str().raw());
		out_.u16(static_cast<std::uint16_t>(s.size()));
		out_.bytes(
			Span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()));
		if (!out_.ok()) {
			failed_ = true;
		}
	}

	void ArgsWriter::put_bytes(Span<const std::uint8_t> b) {
		if (!ok()) {
			return;
		}
		if (streaming_ || b.size() > Type::kMaxVarLength) {
			failed_ = true;
			return;
		}
		out_.u8(Type::bytes().raw());
		out_.u16(static_cast<std::uint16_t>(b.size()));
		out_.bytes(b);
		if (!out_.ok()) {
			failed_ = true;
		}
	}

	void ArgsWriter::begin_array(Type element_type, std::uint16_t count) {
		if (!ok()) {
			return;
		}
		if (streaming_ || !element_type.is_valid_element()) {
			failed_ = true;
			return;
		}
		out_.u8(Type::array().raw());
		out_.u8(element_type.raw());
		out_.u16(count);
		if (!out_.ok()) {
			failed_ = true;
			return;
		}
		streaming_ = true;
		stream_element_type_ = element_type;
		stream_expected_ = count;
		stream_written_ = 0;
	}

	void ArgsWriter::end_array() {
		if (!ok()) {
			return;
		}
		if (!streaming_ || stream_written_ != stream_expected_) {
			failed_ = true;
			return;
		}
		streaming_ = false;
		stream_element_type_ = Type::void_type();
		stream_expected_ = 0;
		stream_written_ = 0;
	}

} // namespace licom::simpleargs
