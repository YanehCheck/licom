#pragma once

#include "licom/state/inflight_table.hpp"
#include "licom/state/peer_table.hpp"
#include "licom/state/pubsub_state.hpp"
#include "licom/state/request_table.hpp"
#include "licom/types/base.hpp"
#include "licom/types/capabilities.hpp"
#include "licom/types/security.hpp"

namespace licom::state {

	/** @brief Local runtime state for a single LICOM link. */
	struct LinkState {
		types::NodeId self_id = types::NodeId::solicitation();
		types::HardwareId self_hw_id{};
		types::RestartEpoch self_epoch{};
		types::SequenceNumber next_seq{};
		types::Capabilities self_caps{};

#if LICOM_ENABLE_SECURITY
		types::CryptoSequence next_crypto_seq{};
#endif

		PeerTable peers{};
		InflightTable inflight{};

		SubscriptionSet subscriptions{};
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		SubscriberTable subscribers{};
#endif
		RequestTable requests{};

		/** @brief Returns the current transmit sequence number and increments it. */
		types::SequenceNumber allocate_seq() {
			const types::SequenceNumber current = next_seq;
			next_seq = types::SequenceNumber(static_cast<std::uint16_t>(next_seq.raw() + 1u));
			return current;
		}

#if LICOM_ENABLE_SECURITY
		/** @brief Returns the current crypto sequence number and increments it. */
		types::CryptoSequence allocate_crypto_seq() {
			const types::CryptoSequence current = next_crypto_seq;
			next_crypto_seq =
				types::CryptoSequence(static_cast<std::uint32_t>(next_crypto_seq.raw() + 1u));
			return current;
		}
#endif
	};

} // namespace licom::state
