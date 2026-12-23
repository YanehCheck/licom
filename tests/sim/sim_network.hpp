#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <set>
#include <vector>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/helpers/wrap_sequence.hpp"
#include "licom/interfaces/transport.hpp"
#include "licom/state/peer_table.hpp"
#include "licom/status.hpp"
#include "licom/types/priority.hpp"
#include "licom/types/pubsub.hpp"
#include "sim_clock.hpp"
#include "sim_random.hpp"

namespace licom::sim {

	class SimNetwork;

	/** @brief Fault-injection and capability configuration for SimNetwork. */
	struct SimNetworkConfig {
		std::size_t max_datagram_size = LICOM_MAX_MESSAGE;
		bool supports_multicast = true;
		bool supports_broadcast = true;
		bool loopback_broadcast = true;

		double drop_rate = 0.0;
		double dup_rate = 0.0;
		std::uint32_t min_delay_ms = 0u;
		std::uint32_t max_delay_ms = 0u;
		bool reverse_reorder = false;
	};

	/** @brief Single queued datagram on a simulated transport. */
	struct SimPacket {
		state::LinkAddress src{};
		state::LinkAddress dest{};
		std::vector<std::uint8_t> data{};
		types::Priority prio = types::Priority::default_value();
		std::uint32_t deliver_at_ms = 0u;
		std::uint64_t seq_order = 0u;
	};

	/**
	 * @brief In-memory ITransport attached to a SimNetwork.
	 */
	class SimTransport final : public interfaces::ITransport {
	public:
		SimTransport(SimNetwork& net, state::LinkAddress addr)
			: net_(net), addr_(addr) {
			if (addr_.length > 0u) {
				const std::size_t len =
					addr_.length < types::HardwareId::kMaxBytes ? addr_.length
					                                            : types::HardwareId::kMaxBytes;
				(void) hw_id_.assign(helpers::Span<const std::uint8_t>(addr_.bytes.data(), len));
			}
		}

		[[nodiscard]] Status init() override {
			initialized_ = true;
			return Status::Ok;
		}

		[[nodiscard]] std::size_t max_datagram_size() const override;
		[[nodiscard]] bool supports_multicast() const override;

		[[nodiscard]] Status send_unicast(const state::LinkAddress& dest,
		                                  helpers::Span<const std::uint8_t> datagram,
		                                  types::Priority prio) override;

		[[nodiscard]] Status send_broadcast(helpers::Span<const std::uint8_t> datagram,
		                                    types::Priority prio) override;

		[[nodiscard]] Status receive(helpers::Span<std::uint8_t> buffer,
		                             std::size_t& out_len, state::LinkAddress& out_src) override;

		[[nodiscard]] Status send_topic(types::TopicId topic,
		                                helpers::Span<const std::uint8_t> datagram,
		                                types::Priority prio) override;

		[[nodiscard]] Status join_topic(types::TopicId topic) override {
			joined_topics_.insert(topic.raw());
			return join_status_;
		}

		[[nodiscard]] Status leave_topic(types::TopicId topic) override {
			joined_topics_.erase(topic.raw());
			return Status::Ok;
		}

		[[nodiscard]] types::HardwareId hardware_id() const override {
			return hw_id_;
		}

		void set_hardware_id(const types::HardwareId& hw_id) {
			hw_id_ = hw_id;
		}

		[[nodiscard]] const state::LinkAddress& address() const {
			return addr_;
		}

		[[nodiscard]] bool is_initialized() const {
			return initialized_;
		}

		[[nodiscard]] bool is_joined(types::TopicId topic) const {
			return joined_topics_.count(topic.raw()) != 0u;
		}

		void set_join_status(Status s) {
			join_status_ = s;
		}

		void set_send_status(Status s) {
			send_status_ = s;
		}

		void enqueue(SimPacket pkt) {
			rx_queue_.push_back(std::move(pkt));
		}

		[[nodiscard]] std::size_t pending_rx() const {
			return rx_queue_.size();
		}

		void clear_rx() {
			rx_queue_.clear();
		}

	private:
		friend class SimNetwork;

		SimNetwork& net_;
		state::LinkAddress addr_{};
		types::HardwareId hw_id_{};
		bool initialized_ = false;
		Status join_status_ = Status::Ok;
		Status send_status_ = Status::Ok;
		std::set<std::uint16_t> joined_topics_{};
		std::deque<SimPacket> rx_queue_{};
	};

	/**
	 * @brief In-memory multi-node network supporting loss, duplication, reordering, and delay.
	 */
	class SimNetwork {
	public:
		explicit SimNetwork(SimClock* clock = nullptr, SimRandom* rng = nullptr,
		                    SimNetworkConfig cfg = {})
			: clock_(clock), rng_(rng), cfg_(cfg) {}

		[[nodiscard]] SimTransport& add_node(const state::LinkAddress& addr) {
			nodes_.push_back(std::make_unique<SimTransport>(*this, addr));
			return *nodes_.back();
		}

		[[nodiscard]] static state::LinkAddress make_addr(std::uint8_t id) {
			state::LinkAddress a{};
			a.length = 4u;
			a.bytes[0] = 10u;
			a.bytes[1] = 0u;
			a.bytes[2] = 0u;
			a.bytes[3] = id;
			return a;
		}

		[[nodiscard]] SimNetworkConfig& config() {
			return cfg_;
		}
		[[nodiscard]] const SimNetworkConfig& config() const {
			return cfg_;
		}

		void set_drop_predicate(std::function<bool(const SimPacket&)> pred) {
			drop_pred_ = std::move(pred);
		}

		void drop_next(std::size_t count) {
			drop_next_count_ += count;
		}

		[[nodiscard]] std::size_t tx_count() const {
			return tx_count_;
		}
		[[nodiscard]] std::size_t rx_count() const {
			return rx_count_;
		}
		[[nodiscard]] std::size_t dropped_count() const {
			return dropped_count_;
		}
		[[nodiscard]] std::size_t duplicated_count() const {
			return duplicated_count_;
		}

		void reset_counters() {
			tx_count_ = 0u;
			rx_count_ = 0u;
			dropped_count_ = 0u;
			duplicated_count_ = 0u;
		}

		Status dispatch_unicast(const SimTransport& src, const state::LinkAddress& dest,
		                        helpers::Span<const std::uint8_t> datagram, types::Priority prio) {
			if (datagram.size() > cfg_.max_datagram_size) {
				return Status::BadLength;
			}
			++tx_count_;
			for (auto& node : nodes_) {
				if (node->address() == dest) {
					deliver_to(*node, src.address(), datagram, prio);
					return Status::Ok;
				}
			}
			return Status::Ok;
		}

		Status dispatch_broadcast(const SimTransport& src,
		                          helpers::Span<const std::uint8_t> datagram, types::Priority prio) {
			if (!cfg_.supports_broadcast) {
				return Status::Unsupported;
			}
			if (datagram.size() > cfg_.max_datagram_size) {
				return Status::BadLength;
			}
			++tx_count_;
			for (auto& node : nodes_) {
				if (!cfg_.loopback_broadcast && node->address() == src.address()) {
					continue;
				}
				deliver_to(*node, src.address(), datagram, prio);
			}
			return Status::Ok;
		}

		Status dispatch_topic(const SimTransport& src, types::TopicId topic,
		                      helpers::Span<const std::uint8_t> datagram, types::Priority prio) {
			if (!cfg_.supports_multicast) {
				return dispatch_broadcast(src, datagram, prio);
			}
			if (datagram.size() > cfg_.max_datagram_size) {
				return Status::BadLength;
			}
			++tx_count_;
			for (auto& node : nodes_) {
				if (!cfg_.loopback_broadcast && node->address() == src.address()) {
					continue;
				}
				if (node->is_joined(topic)) {
					deliver_to(*node, src.address(), datagram, prio);
				}
			}
			return Status::Ok;
		}

		Status pop_ready(SimTransport& target, helpers::Span<std::uint8_t> buffer,
		                 std::size_t& out_len, state::LinkAddress& out_src) {
			const std::uint32_t now = (clock_ != nullptr) ? clock_->now_ms() : 0u;

			auto it = target.rx_queue_.end();
			if (cfg_.reverse_reorder) {
				for (auto rit = target.rx_queue_.rbegin(); rit != target.rx_queue_.rend(); ++rit) {
					if (is_ready(rit->deliver_at_ms, now)) {
						it = std::next(rit).base();
						break;
					}
				}
			}
			else {
				for (auto fit = target.rx_queue_.begin(); fit != target.rx_queue_.end(); ++fit) {
					if (is_ready(fit->deliver_at_ms, now)) {
						it = fit;
						break;
					}
				}
			}

			if (it == target.rx_queue_.end()) {
				return Status::WouldBlock;
			}

			if (it->data.size() > buffer.size()) {
				target.rx_queue_.erase(it);
				return Status::BufferFull;
			}

			out_len = it->data.size();
			if (out_len > 0u) {
				std::memcpy(buffer.data(), it->data.data(), out_len);
			}
			out_src = it->src;
			target.rx_queue_.erase(it);
			++rx_count_;
			return Status::Ok;
		}

	private:
		using SimTime = helpers::WrapSequence<std::uint32_t, struct SimTimeTag>;

		[[nodiscard]] bool is_ready(std::uint32_t deliver_at_ms, std::uint32_t now_ms) const {
			if (clock_ == nullptr) {
				return true;
			}
			// Modular comparison: ready if now_ms >= deliver_at_ms (within half-range).
			return !(SimTime(now_ms) < SimTime(deliver_at_ms));
		}

		[[nodiscard]] std::uint32_t sample_delay_ms() {
			if (clock_ == nullptr || cfg_.max_delay_ms <= cfg_.min_delay_ms) {
				return cfg_.min_delay_ms;
			}
			const std::uint32_t span = cfg_.max_delay_ms - cfg_.min_delay_ms + 1u;
			const std::uint32_t r = (rng_ != nullptr) ? rng_->next_u32() : 0u;
			return cfg_.min_delay_ms + (r % span);
		}

		[[nodiscard]] bool should_drop(const SimPacket& pkt) {
			if (drop_next_count_ > 0u) {
				--drop_next_count_;
				return true;
			}
			if (drop_pred_ && drop_pred_(pkt)) {
				return true;
			}
			if (cfg_.drop_rate > 0.0 && rng_ != nullptr) {
				return rng_->next_unit() < cfg_.drop_rate;
			}
			return false;
		}

		[[nodiscard]] bool should_duplicate() {
			if (cfg_.dup_rate > 0.0 && rng_ != nullptr) {
				return rng_->next_unit() < cfg_.dup_rate;
			}
			return false;
		}

		void deliver_to(SimTransport& target, const state::LinkAddress& src,
		                helpers::Span<const std::uint8_t> datagram, types::Priority prio) {
			SimPacket pkt{};
			pkt.src = src;
			pkt.dest = target.address();
			pkt.data.assign(datagram.data(), datagram.data() + datagram.size());
			pkt.prio = prio;
			const std::uint32_t now = (clock_ != nullptr) ? clock_->now_ms() : 0u;
			pkt.deliver_at_ms = now + sample_delay_ms();
			pkt.seq_order = ++seq_order_;

			if (should_drop(pkt)) {
				++dropped_count_;
				return;
			}

			if (should_duplicate()) {
				SimPacket dup = pkt;
				dup.deliver_at_ms = now + sample_delay_ms();
				dup.seq_order = ++seq_order_;
				insert_ordered(target, std::move(dup));
				++duplicated_count_;
			}

			insert_ordered(target, std::move(pkt));
		}

		void insert_ordered(SimTransport& target, SimPacket pkt) {
			if (clock_ == nullptr || (cfg_.min_delay_ms == 0u && cfg_.max_delay_ms == 0u)) {
				target.enqueue(std::move(pkt));
				return;
			}
			auto it = target.rx_queue_.begin();
			while (it != target.rx_queue_.end() &&
			       !(SimTime(pkt.deliver_at_ms) < SimTime(it->deliver_at_ms))) {
				++it;
			}
			target.rx_queue_.insert(it, std::move(pkt));
		}

		SimClock* clock_ = nullptr;
		SimRandom* rng_ = nullptr;
		SimNetworkConfig cfg_{};
		std::vector<std::unique_ptr<SimTransport>> nodes_{};
		std::function<bool(const SimPacket&)> drop_pred_{};
		std::size_t drop_next_count_ = 0u;
		std::uint64_t seq_order_ = 0u;
		std::size_t tx_count_ = 0u;
		std::size_t rx_count_ = 0u;
		std::size_t dropped_count_ = 0u;
		std::size_t duplicated_count_ = 0u;
	};

	inline std::size_t SimTransport::max_datagram_size() const {
		return net_.config().max_datagram_size;
	}

	inline bool SimTransport::supports_multicast() const {
		return net_.config().supports_multicast;
	}

	inline Status SimTransport::send_unicast(const state::LinkAddress& dest,
	                                         helpers::Span<const std::uint8_t> datagram,
	                                         types::Priority prio) {
		if (send_status_ != Status::Ok) {
			return send_status_;
		}
		return net_.dispatch_unicast(*this, dest, datagram, prio);
	}

	inline Status SimTransport::send_broadcast(helpers::Span<const std::uint8_t> datagram,
	                                           types::Priority prio) {
		if (send_status_ != Status::Ok) {
			return send_status_;
		}
		return net_.dispatch_broadcast(*this, datagram, prio);
	}

	inline Status SimTransport::receive(helpers::Span<std::uint8_t> buffer, std::size_t& out_len,
	                                    state::LinkAddress& out_src) {
		return net_.pop_ready(*this, buffer, out_len, out_src);
	}

	inline Status SimTransport::send_topic(types::TopicId topic,
	                                       helpers::Span<const std::uint8_t> datagram,
	                                       types::Priority prio) {
		if (send_status_ != Status::Ok) {
			return send_status_;
		}
		return net_.dispatch_topic(*this, topic, datagram, prio);
	}

} // namespace licom::sim
