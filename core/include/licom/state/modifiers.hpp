#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <type_traits>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/interfaces/clock.hpp"
#include "licom/types/base.hpp"
#include "licom/types/duration.hpp"
#include "licom/types/modifiers.hpp"
#include "licom/wire/sections.hpp"

namespace licom {
	class Node;
} // namespace licom

namespace licom::state {
	/**
	 * @brief Modifiers attached to the immediately following section.
	 * @note Stored payloads point into the RX buffer and are only valid during the callback.
	 */
	class SectionModifiers {
	public:
		static constexpr std::size_t kMaxExtensions = config::kMaxExtensionsPerSection;

		/** @brief Returns true if any modifier is attached. */
		[[nodiscard]] constexpr bool has_any() const noexcept {
#if LICOM_ENABLE_TIMING
			return ext_count_ > 0u || timing_mask_ != 0u;
#else
			return ext_count_ > 0u;
#endif
		}

		/** @brief Returns true if an official (vendor 0) modifier of @p type is present. */
		[[nodiscard]] bool has_modifier(types::ExtensionType type) const noexcept {
			return has_modifier(types::VendorExtensionSet(0u), type);
		}

		/** @brief Returns true if a vendor extension matching @p vend and @p etype is present. */
		[[nodiscard]] bool has_modifier(types::VendorExtensionSet vend,
		                                types::ExtensionType etype) const noexcept {
			return get_modifier(vend, etype) != nullptr;
		}

		/**
		 * @brief Returns a pointer to the last matching official (vendor 0) modifier payload,
		 *        or nullptr if absent.
		 */
		[[nodiscard]] const helpers::Span<const std::uint8_t>*
		get_modifier(types::ExtensionType type) const noexcept {
			return get_modifier(types::VendorExtensionSet(0u), type);
		}

		/**
		 * @brief Returns a pointer to the last matching vendor extension payload,
		 *        or nullptr if absent.
		 */
		[[nodiscard]] const helpers::Span<const std::uint8_t>*
		get_modifier(types::VendorExtensionSet vend, types::ExtensionType etype) const noexcept {
			for (std::size_t i = ext_count_; i > 0u; --i) {
				const wire::ExtensionSection& ext = extensions_[i - 1u];
				if (ext.vend == vend && ext.etype == etype) {
					return &ext.payload;
				}
			}
			return nullptr;
		}

#if LICOM_ENABLE_TIMING
		/** @brief Returns true if a TIMING modifier of @p type is present. */
		[[nodiscard]] bool has_modifier(types::TimingType type) const noexcept {
			return get_modifier(type) != nullptr;
		}

		/** @brief Returns the last TIMING modifier of @p type, or nullptr if absent. */
		[[nodiscard]] const types::Duration* get_modifier(types::TimingType type) const noexcept {
			const std::size_t i = type.raw();
			if (i >= kTimingTypes || (timing_mask_ & (1u << i)) == 0u) {
				return nullptr;
			}
			return &timing_[i];
		}

		/** @brief TIMESTAMP in the sender's clock, microseconds modulo 2^32. */
		[[nodiscard]] std::optional<std::uint32_t> timestamp_us() const noexcept {
			const types::Duration* ts = get_modifier(types::TimingType::timestamp());
			if (ts == nullptr) {
				return std::nullopt;
			}
			return static_cast<std::uint32_t>(ts->to_us());
		}

		/**
		 * @brief Time left of EXEC_DEADLINE, counted from just before the handler was called.
		 * @return std::nullopt if the request has no deadline, zero if it has run out.
		 * @note Not enforced by the library: the handler decides how to react.
		 */
		[[nodiscard]] std::optional<std::chrono::microseconds> get_execution_time_left() const {
			return time_left(types::TimingType::execution_deadline(), handler_start_us_);
		}

		/**
		 * @brief Time left of VALIDITY, counted from TIMESTAMP, or from reception if there is
		 *        none (or the clocks are not synchronised).
		 * @return std::nullopt if there is no VALIDITY, zero if the data has expired.
		 * @note Not enforced by the library: expired data is still delivered.
		 */
		[[nodiscard]] std::optional<std::chrono::microseconds> get_validity_time_left() const {
			return time_left(types::TimingType::validity(), validity_start_us_);
		}
#endif

	private:
		friend class ::licom::Node;

		/** @brief Clears all stored modifiers. */
		constexpr void reset() noexcept {
			ext_count_ = 0u;
#if LICOM_ENABLE_TIMING
			timing_mask_ = 0u;
			validity_start_us_ = 0u;
			handler_start_us_ = 0u;
#endif
		}

		/**
		 * @brief Appends an extension modifier to the current section scope.
		 * @return false if the fixed capacity is full.
		 */
		[[nodiscard]] bool add_extension(const wire::ExtensionSection& ext) noexcept {
			if (ext_count_ >= kMaxExtensions) {
				return false;
			}
			extensions_[ext_count_++] = ext;
			return true;
		}

#if LICOM_ENABLE_TIMING
		static constexpr std::size_t kTimingTypes = 5u;
		static_assert(types::TimingType::validity().raw() + 1u == kTimingTypes);

		[[nodiscard]] std::optional<std::chrono::microseconds>
		time_left(types::TimingType type, std::uint32_t start_us) const {
			const types::Duration* limit = get_modifier(type);
			if (limit == nullptr || clock_ == nullptr) {
				return std::nullopt;
			}
			const auto now_us = static_cast<std::uint32_t>(clock_->now_ms() * 1000u);
			const auto diff = static_cast<std::int32_t>(now_us - start_us);
			// A start in the future (clock skew) counts as no time elapsed.
			const std::uint64_t elapsed = diff > 0 ? static_cast<std::uint32_t>(diff) : 0u;
			const std::uint64_t total = limit->to_us();
			return std::chrono::microseconds(
				static_cast<std::int64_t>(total > elapsed ? total - elapsed : 0u));
		}

		/** @brief Stores a TIMING modifier; a later one of the same type replaces it. */
		void apply_timing(const wire::TimingSection& timing) noexcept {
			const std::size_t i = timing.ttype.raw();
			if (i >= kTimingTypes) {
				return; // Reserved; rejected during message validation.
			}
			timing_[i] = types::Duration{ timing.time, timing.time_in_seconds };
			timing_mask_ = static_cast<std::uint8_t>(timing_mask_ | (1u << i));
		}

		std::array<types::Duration, kTimingTypes> timing_{};
		std::uint8_t timing_mask_ = 0u;
		const interfaces::IClock* clock_ = nullptr;
		std::uint32_t validity_start_us_ = 0u;
		std::uint32_t handler_start_us_ = 0u;
#endif

		std::array<wire::ExtensionSection, kMaxExtensions> extensions_{};
		std::size_t ext_count_ = 0u;
	};

	static_assert(std::is_trivially_copyable_v<SectionModifiers>);
	static_assert(std::is_standard_layout_v<SectionModifiers>);

} // namespace licom::state
