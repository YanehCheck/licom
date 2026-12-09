#include "licom/simpleargs/reader.hpp"

#include <cstring>

#include "licom/helpers/endian.hpp"

using namespace licom::helpers;

namespace licom::simpleargs {

	namespace {
		Status require_bytes(std::size_t remaining, std::size_t need) {
			return remaining < need ? Status::Truncated : Status::Ok;
		}
	} // namespace

	Status ArgsReader::peek_type(Type& out) const {
		if (remaining() < 1) {
			return Status::Truncated;
		}
		const std::uint8_t tag = payload_.data()[position_];
		const Type t = Type::from_raw(tag);
		if (!t.is_known()) {
			return Status::BadTag;
		}
		out = t;
		return Status::Ok;
	}

	Status ArgsReader::parse_one_(std::size_t start, std::size_t& end, Value* out) const {
		if (payload_.size() - start < 1) {
			return Status::Truncated;
		}

		const std::uint8_t* data = payload_.data();
		std::size_t pos = start;
		const std::uint8_t tag = data[pos++];
		const Type type = Type::from_raw(tag);
		if (!type.is_known()) {
			return Status::BadTag;
		}

		Value parsed;
		parsed.type = type;

		auto rem = [&]() { return payload_.size() - pos; };

		switch (static_cast<Type::Tag>(type.raw())) {
			case Type::Tag::Void:
				break;
			case Type::Tag::Bool: {
				if (Status s = require_bytes(rem(), 1); s != Status::Ok) {
					return s;
				}
				const std::uint8_t v = data[pos++];
				if (v > 1) {
					return Status::BadBool;
				}
				parsed.bits = v;
				break;
			}
			case Type::Tag::U8:
			case Type::Tag::I8:
				if (Status s = require_bytes(rem(), 1); s != Status::Ok) {
					return s;
				}
				parsed.bits = data[pos++];
				break;
			case Type::Tag::U16:
			case Type::Tag::I16:
			case Type::Tag::F16:
				if (Status s = require_bytes(rem(), 2); s != Status::Ok) {
					return s;
				}
				parsed.bits = load_le16(data + pos);
				pos += 2;
				break;
			case Type::Tag::U32:
			case Type::Tag::I32:
			case Type::Tag::F32:
				if (Status s = require_bytes(rem(), 4); s != Status::Ok) {
					return s;
				}
				parsed.bits = load_le32(data + pos);
				pos += 4;
				break;
			case Type::Tag::U64:
			case Type::Tag::I64:
			case Type::Tag::F64:
				if (Status s = require_bytes(rem(), 8); s != Status::Ok) {
					return s;
				}
				parsed.bits = load_le64(data + pos);
				pos += 8;
				break;
			case Type::Tag::Str:
			case Type::Tag::Bytes: {
				if (Status s = require_bytes(rem(), 2); s != Status::Ok) {
					return s;
				}
				const std::uint16_t len = load_le16(data + pos);
				pos += 2;
				if (rem() < len) {
					return Status::BadLength;
				}
				parsed.bytes = Span<const std::uint8_t>(data + pos, len);
				pos += len;
				break;
			}
			case Type::Tag::Array: {
				if (Status s = require_bytes(rem(), 1); s != Status::Ok) {
					return s;
				}
				const std::uint8_t elem_tag = data[pos++];
				const Type elem_type = Type::from_raw(elem_tag);
				if (!elem_type.is_known() || !elem_type.is_valid_element()) {
					return Status::BadTag;
				}
				if (Status s = require_bytes(rem(), 2); s != Status::Ok) {
					return s;
				}
				const std::uint16_t count = load_le16(data + pos);
				pos += 2;
				const std::size_t elem_size = elem_type.fixed_size();
				const std::size_t bytes = static_cast<std::size_t>(count) * elem_size;
				if (rem() < bytes) {
					return Status::BadLength;
				}
				if (elem_type == Type::Tag::Bool) {
					for (std::size_t i = 0; i < bytes; ++i) {
						if (data[pos + i] > 1) {
							return Status::BadBool;
						}
					}
				}
				parsed.array =
					ArrayView(elem_type, count, Span<const std::uint8_t>(data + pos, bytes));
				pos += bytes;
				break;
			}
		}

		end = pos;
		if (out != nullptr) {
			*out = parsed;
		}
		return Status::Ok;
	}

	Status ArgsReader::next(Value& out) {
		std::size_t end = position_;
		Status s = parse_one_(position_, end, &out);
		if (s == Status::Ok) {
			position_ = end;
		}
		return s;
	}

	Status ArgsReader::skip() {
		std::size_t end = position_;
		Status s = parse_one_(position_, end, nullptr);
		if (s == Status::Ok) {
			position_ = end;
		}
		return s;
	}

	Status ArgsReader::read_typed_value_(Type expected, Value& out) {
		std::size_t end = position_;
		Status s = parse_one_(position_, end, &out);
		if (s != Status::Ok) {
			return s;
		}
		if (out.type != expected) {
			return Status::TypeMismatch;
		}
		position_ = end;
		return Status::Ok;
	}

	Status ArgsReader::read_void() {
		Value value;
		return read_typed_value_(Type::void_type(), value);
	}

	Status ArgsReader::read_str(std::string_view& out) {
		Value value;
		Status s = read_typed_value_(Type::str(), value);
		if (s != Status::Ok) {
			return s;
		}
		out = value.as_str();
		return Status::Ok;
	}

	Status ArgsReader::read_bytes(Span<const std::uint8_t>& out) {
		Value value;
		Status s = read_typed_value_(Type::bytes(), value);
		if (s != Status::Ok) {
			return s;
		}
		out = value.bytes;
		return Status::Ok;
	}

	Status ArgsReader::read_array(ArrayView& out) {
		Value value;
		Status s = read_typed_value_(Type::array(), value);
		if (s != Status::Ok) {
			return s;
		}
		out = value.array;
		return Status::Ok;
	}

	Status ArgsReader::validate(Span<const std::uint8_t> payload, std::size_t* values) {
		ArgsReader reader(payload);
		std::size_t count = 0;
		while (!reader.at_end()) {
			Status s = reader.skip();
			if (s != Status::Ok) {
				return s;
			}
			++count;
		}
		if (values != nullptr) {
			*values = count;
		}
		return Status::Ok;
	}

	bool is_valid_utf8(std::string_view text) {
		std::size_t i = 0;
		while (i < text.size()) {
			const auto c0 = static_cast<std::uint8_t>(text[i]);
			if (c0 <= 0x7Fu) {
				++i;
				continue;
			}

			std::size_t need = 0;
			std::uint32_t code = 0;
			if ((c0 & 0xE0u) == 0xC0u) {
				need = 1;
				code = c0 & 0x1Fu;
				if (code == 0) {
					return false;
				}
			}
			else if ((c0 & 0xF0u) == 0xE0u) {
				need = 2;
				code = c0 & 0x0Fu;
			}
			else if ((c0 & 0xF8u) == 0xF0u) {
				need = 3;
				code = c0 & 0x07u;
				if (code > 0x04u) {
					return false;
				}
			}
			else {
				return false;
			}

			if (i + need >= text.size()) {
				return false;
			}
			for (std::size_t j = 0; j < need; ++j) {
				const auto cx = static_cast<std::uint8_t>(text[i + 1 + j]);
				if ((cx & 0xC0u) != 0x80u) {
					return false;
				}
				code = (code << 6) | (cx & 0x3Fu);
			}

			if ((need == 1 && code < 0x80u) || (need == 2 && code < 0x800u) ||
			    (need == 3 && code < 0x10000u) || (code >= 0xD800u && code <= 0xDFFFu) ||
			    code > 0x10FFFFu) {
				return false;
			}
			i += need + 1;
		}
		return true;
	}

} // namespace licom::simpleargs
