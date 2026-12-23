#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/types/base.hpp"
#include "licom/types/modifiers.hpp"
#include "licom/wire/sections.hpp"

namespace licom {
	class Node;
} // namespace licom

namespace licom::state {
	/** @brief Identifies an extension by its vendor set and extension type. */
	struct ExtensionKey {
		types::VendorExtensionSet vend = types::VendorExtensionSet(0u);
		types::ExtensionType etype = types::ExtensionType(0u);

		constexpr bool operator==(const ExtensionKey& other) const noexcept {
			return vend == other.vend && etype == other.etype;
		}
		constexpr bool operator!=(const ExtensionKey& other) const noexcept {
			return !(*this == other);
		}
	};

	static_assert(std::is_trivially_copyable_v<ExtensionKey>);
	static_assert(std::is_standard_layout_v<ExtensionKey>);

	/**
	 * @brief Callback invoked to validate or handle a registered extension.
	 * @return true if handled, false to treat the extension as unknown.
	 */
	using ExtensionHandler = bool (*)(types::NodeId sender, const wire::ExtensionSection& ext,
	                                  void* user_ctx);

	/** @brief Binds an extension key to a handler callback. */
	struct ExtensionEntry {
		ExtensionKey key{};
		ExtensionHandler handler = nullptr;
		void* user_ctx = nullptr;
	};

	/**
	 * @brief Modifiers attached to the immediately following section.
	 * @note Stored payloads point into the RX buffer and are only valid during the callback.
	 */
	class SectionModifiers {
	public:
		static constexpr std::size_t kMaxExtensions = kMaxExtensionsPerSection;

		/** @brief Returns true if any modifier is attached. */
		[[nodiscard]] constexpr bool has_any() const noexcept {
#if LICOM_ENABLE_TIMING
			// TODO(Phase 4): Include timing modifiers in this check.
			return ext_count_ > 0u;
#else
			return ext_count_ > 0u;
#endif
		}

		/** @brief Returns true if an official (vendor 0) modifier of @p type is present. */
		[[nodiscard]] bool has_modifier(types::ExtensionType type) const noexcept {
			return has_modifier(types::VendorExtensionSet(0u), type);
		}

		/** @brief Returns true if a vendor extension matching @p vend and @p etype is present. */
		[[nodiscard]] bool has_modifier(types::VendorExtensionSet vend, types::ExtensionType etype) const noexcept {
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
		// TODO(Phase 4): Add has_modifier(TimingType) and get_modifier(TimingType).
#endif

	private:
		friend class ::licom::Node;

		/** @brief Clears all stored modifiers. */
		constexpr void reset() noexcept {
			ext_count_ = 0u;
#if LICOM_ENABLE_TIMING
			// TODO(Phase 4): Reset timing modifier slots.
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
		// TODO(Phase 4): Add apply_timing(const wire::TimingSection&) and timing slots.
#endif

		std::array<wire::ExtensionSection, kMaxExtensions> extensions_{};
		std::size_t ext_count_ = 0u;
	};

	static_assert(std::is_trivially_copyable_v<SectionModifiers>);
	static_assert(std::is_standard_layout_v<SectionModifiers>);

} // namespace licom::state
