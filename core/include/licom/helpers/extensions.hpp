#pragma once

#include <cstdint>

#include "licom/types/modifiers.hpp"

namespace licom::helpers {

	/** @brief Describes how the core handles an extension. */
	enum class ExtensionKind : std::uint8_t {
		Unsupported = 0u, // Unknown extension (skip if C=0, drop/NACK if C=1).
		Modifier = 1u,    // Attaches to the immediately following section.
		Standalone = 2u,  // Handled on its own in wire order.
	};

	/** @brief Returns how the extension (@p vend, @p etype) is handled at compile time. */
	[[nodiscard]] constexpr ExtensionKind classify_extension(types::VendorExtensionSet vend,
	                                                         types::ExtensionType etype) noexcept {
		if (vend == types::VendorExtensionSet(0u)) {
			if (etype == types::ExtensionType::aux_data()) {
				return ExtensionKind::Modifier;
			}
			// Add future official standalone/modifier extensions here.
		}
		// Add vendor extension sets here.
		return ExtensionKind::Unsupported;
	}

	/** @brief Returns true if the extension (@p vend, @p etype) is supported. */
	[[nodiscard]] constexpr bool is_extension_supported(types::VendorExtensionSet vend,
	                                                    types::ExtensionType etype) noexcept {
		return classify_extension(vend, etype) != ExtensionKind::Unsupported;
	}

} // namespace licom::state
