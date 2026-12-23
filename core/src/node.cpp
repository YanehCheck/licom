#include "licom/node.hpp"

#include "licom/helpers/endian.hpp"
#include "licom/wire/sections.hpp"
#include "licom/helpers/extensions.hpp"

namespace licom {

	namespace {

		[[nodiscard]] bool time_reached(std::uint32_t now_ms, std::uint32_t target_ms) {
			const auto diff =
				static_cast<std::int32_t>(static_cast<std::uint32_t>(now_ms - target_ms));
			return diff >= 0;
		}

		[[nodiscard]] bool sections_contain_advertisement(helpers::Span<const std::uint8_t> bytes) {
			wire::SectionIterator it(bytes);
			wire::ParsedSection sec{};
			while (!it.done()) {
				if (it.next(sec) != Status::Ok) {
					return false;
				}
				if (sec.type == wire::SectionType::Advertisement) {
					return true;
				}
			}
			return false;
		}

		[[nodiscard]] types::HardwareId hw_from_span(helpers::Span<const std::uint8_t> s) {
			types::HardwareId hw{};
			if (s.size() <= types::HardwareId::kMaxBytes) {
				(void) hw.assign(s);
			}
			return hw;
		}

	} // namespace

	Node::Node(interfaces::ITransport& transport, interfaces::IClock& clock,
	           interfaces::IStorage& storage, interfaces::IRandom& random,
	           interfaces::ICryptoBackend* crypto)
		: transport_(transport), clock_(clock), storage_(storage), random_(random),
		  crypto_(crypto) {}

	Status Node::init(const NodeConfig& cfg) {
		cfg_ = cfg;
		state_.self_caps = cfg.capabilities;
		state_.self_caps.volatile_only = cfg.volatile_storage;
		state_.self_hw_id = cfg.hardware_id.empty() ? transport_.hardware_id() : cfg.hardware_id;
		state_.peers.clear();
		state_.inflight.clear();
		leave_all_topics();
		state_.requests.clear();
		active_server_requests_ = 0u;
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		state_.subscribers.clear();
#endif
		state_.next_seq = types::SequenceNumber(0u);

		if (cfg.volatile_storage) {
			std::uint8_t rand_byte = 0u;
			(void) random_.fill(helpers::Span<std::uint8_t>(&rand_byte, 1u));
			state_.self_epoch = types::RestartEpoch(rand_byte);
		}
		else {
			types::RestartEpoch stored{};
			if (storage_.load_epoch(stored) == Status::Ok) {
				state_.self_epoch =
					types::RestartEpoch(static_cast<std::uint8_t>(stored.raw() + 1u));
			}
			else {
				std::uint8_t rand_byte = 0u;
				(void) random_.fill(helpers::Span<std::uint8_t>(&rand_byte, 1u));
				state_.self_epoch = types::RestartEpoch(rand_byte);
			}
			(void) storage_.save_epoch(state_.self_epoch);
		}

		const Status tr_status = transport_.init();
		if (tr_status != Status::Ok) {
			identity_state_ = IdentityState::Halted;
			return tr_status;
		}

		const std::uint32_t now_ms = clock_.now_ms();
		pending_bcast_adv_reply_ = false;
		pending_startup_solicit_ = false;
		ttl_refresh_armed_ = false;
		startup_adv_remaining_ = 0u;
		probe_attempts_ = 0u;

		if (cfg.node_id.is_unicast()) {
			static_assignment_ = true;
			state_.self_id = cfg.node_id;
			enter_active_state(now_ms);
		}
		else {
			static_assignment_ = false;
			state_.self_id = types::NodeId::solicitation();
			identity_state_ = IdentityState::Probing;
			start_new_probe_candidate(now_ms);
		}

		return Status::Ok;
	}

	Status Node::leave() {
		Status s = Status::Ok;
		if (identity_state_ == IdentityState::Active) {
			s = advertise(0u);
		}
		identity_state_ = IdentityState::Halted;
		state_.inflight.clear();
		state_.requests.drain([](const state::RequestEntry& req) {
			if (req.on_failure != nullptr) {
				req.on_failure(req.dest, types::ApplicationService(req.srv),
				               types::TransactionId(req.tx_id), types::NackReason::unspecified(),
				               req.user_ctx);
			}
		});
		leave_all_topics();
		active_server_requests_ = 0u;
		startup_adv_remaining_ = 0u;
		ttl_refresh_armed_ = false;
		pending_bcast_adv_reply_ = false;
		pending_startup_solicit_ = false;
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		state_.subscribers.clear();
#endif
		return s;
	}

	Status Node::poll() {
		for (;;) {
			std::size_t rx_len = 0u;
			state::LinkAddress src{};
			const Status status = transport_.receive(
				helpers::Span<std::uint8_t>(rx_buf_.data(), rx_buf_.size()), rx_len, src);

			if (status == Status::WouldBlock) {
				return Status::Ok;
			}
			if (status != Status::Ok) {
				return status;
			}

			handle_datagram(helpers::Span<const std::uint8_t>(rx_buf_.data(), rx_len), src);
		}
	}

	void Node::tick() {
		const std::uint32_t now_ms = clock_.now_ms();

		(void) state_.peers.expire(now_ms, [this](const state::PeerEntry& expired) {
			clear_inflight_for(expired.id);
			notify_peer_event(expired.id, PeerEvent::Timeout);
			fail_requests_for(expired.id);
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
			state_.subscribers.remove_peer(expired.id);
#endif
		});

		(void) state_.requests.expire(now_ms, [this](const state::RequestEntry& expired) {
			(void) state_.inflight.remove(expired.dest, expired.seq);
			if (expired.on_failure != nullptr) {
				expired.on_failure(expired.dest, types::ApplicationService(expired.srv),
				                   types::TransactionId(expired.tx_id),
				                   types::NackReason::unspecified(), expired.user_ctx);
			}
		});

		if (identity_state_ == IdentityState::Probing) {
			if (time_reached(now_ms, probe_timer_ms_)) {
				if (probes_sent_ < cfg_.probe_count) {
					send_probe();
					++probes_sent_;
					probe_timer_ms_ =
						now_ms + rand_range(cfg_.probe_interval_min_ms, cfg_.probe_interval_max_ms);
				}
				else {
					state_.self_id = probe_candidate_;
					enter_active_state(now_ms);
				}
			}
		}
		else if (identity_state_ == IdentityState::ProbeBackoff) {
			if (time_reached(now_ms, probe_timer_ms_)) {
				probe_attempts_ = 0u;
				identity_state_ = IdentityState::Probing;
				start_new_probe_candidate(now_ms);
			}
		}
		else if (identity_state_ == IdentityState::Active) {
			if (startup_adv_remaining_ > 0u && time_reached(now_ms, startup_adv_timer_ms_)) {
				(void) advertise(cfg_.advertisement_ttl_s);
				--startup_adv_remaining_;
				if (startup_adv_remaining_ > 0u) {
					startup_adv_timer_ms_ =
						now_ms + rand_range(cfg_.startup_adv_min_ms, cfg_.startup_adv_max_ms);
				}
			}

			if (pending_bcast_adv_reply_ && time_reached(now_ms, bcast_adv_reply_at_ms_)) {
				pending_bcast_adv_reply_ = false;
				(void) advertise(cfg_.advertisement_ttl_s);
			}

			if (pending_startup_solicit_ && time_reached(now_ms, startup_solicit_at_ms_)) {
				pending_startup_solicit_ = false;
				(void) solicit(types::NodeId::broadcast());
			}

			if (ttl_refresh_armed_ && time_reached(now_ms, ttl_refresh_timer_ms_)) {
				(void) advertise(cfg_.advertisement_ttl_s);
				schedule_ttl_refresh(now_ms);
			}
		}

		for (std::size_t i = 0u; i < state::InflightTable::kCapacity; ++i) {
			state::InflightEntry& entry = state_.inflight.at(i);
			if (!entry.occupied || !state::InflightTable::is_due(entry, now_ms)) {
				continue;
			}
			if (entry.tx_count >= state::InflightTable::kMaxTransmissions) {
				const types::NodeId dest = entry.dest;
				const types::SequenceNumber seq = entry.seq;
				entry = state::InflightEntry{};
				fail_request_by_seq(dest, seq, types::NackReason::unspecified());
				if (on_delivery_failure_ != nullptr) {
					on_delivery_failure_(dest, seq, std::nullopt, on_delivery_failure_ctx_);
				}
				continue;
			}
			state::InflightTable::schedule_next_retry(entry, now_ms);
			(void) transport_.send_unicast(
				entry.dest_addr,
				helpers::Span<const std::uint8_t>(entry.frame.data(), entry.frame_len), entry.prio);
		}
	}

#if LICOM_ENABLE_SUBSCRIBER_TRACKING
	Status Node::register_served_topic(types::TopicId topic) {
		return state_.subscribers.register_topic(topic);
	}

	bool Node::unregister_served_topic(types::TopicId topic) {
		return state_.subscribers.unregister_topic(topic);
	}
#endif

	Status Node::request(types::NodeId dest_id, types::EndpointId endpoint_id,
	                     helpers::Span<const std::uint8_t> payload,
	                     state::ResponseCallback on_response,
	                     state::RequestFailureCallback on_failure, void* user_ctx,
	                     types::TransactionId* out_tx_id, types::Priority prio,
	                     std::uint32_t timeout_ms) {
		if (dest_id.is_broadcast() || state_.self_id.is_broadcast() ||
		    identity_state_ != IdentityState::Active) {
			return Status::BadValue;
		}
		const state::PeerEntry* peer = state_.peers.find(dest_id);
		if (peer == nullptr) {
			return Status::NotFound;
		}

		std::uint8_t raw_tx_id = 0u;
		if (!state_.requests.allocate_tx_id(dest_id, raw_tx_id)) {
			return Status::NoResources;
		}

		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(dest_id, prio, true);
		wire::RequestSection req{};
		req.srv = types::ApplicationService::message();
		req.tx_id = types::TransactionId(raw_tx_id);
		req.endpoint_id = endpoint_id;
		req.payload = payload;

		Status status = builder.write_header(hdr);
		if (status == Status::Ok) {
			status = builder.write_section(req);
		}
		if (status != Status::Ok) {
			return status;
		}

		const std::uint32_t eff_timeout = (timeout_ms > 0u) ? timeout_ms : cfg_.request_timeout_ms;
		status = check_tx(status, builder.written().size(), dest_id);
		if (status != Status::Ok)
			return status;
		status = state_.requests.insert(dest_id, raw_tx_id, hdr.sequence, req.srv.raw(),
		                                clock_.now_ms() + eff_timeout, on_response, on_failure,
		                                user_ctx);
		if (status != Status::Ok) {
			return status;
		}

		status = send_reliable_unicast(dest_id, peer->addr, hdr.sequence, builder.written(), prio);
		if (status != Status::Ok) {
			(void) state_.requests.remove(dest_id, raw_tx_id);
			return status;
		}

		if (out_tx_id != nullptr) {
			*out_tx_id = types::TransactionId(raw_tx_id);
		}
		return Status::Ok;
	}

	Status Node::response(types::NodeId dest_id, const state::LinkAddress& dest_addr,
	                      types::ApplicationService srv, types::TransactionId tx_id,
	                      types::ResponseStatus status, helpers::Span<const std::uint8_t> payload,
	                      std::optional<types::SequenceNumber> ack_seq, types::Priority prio) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(dest_id, prio, false);

		Status s = builder.write_header(hdr);
		if (s == Status::Ok && ack_seq.has_value()) {
			wire::AckSection ack{};
			ack.nack = false;
			ack.reason = types::NackReason::unspecified();
			ack.seq = *ack_seq;
			s = builder.write_section(ack);
		}
		if (s == Status::Ok) {
			wire::ResponseSection resp{};
			resp.srv = srv;
			resp.tx_id = tx_id;
			resp.status = status;
			resp.payload = payload;
			s = builder.write_section(resp);
		}
		if (s != Status::Ok) {
			return s;
		}
		s = check_tx(s, builder.written().size(), dest_id);
		if (s != Status::Ok)
			return s;
		return transport_.send_unicast(dest_addr, builder.written(), prio);
	}

	Status Node::publish(types::TopicId topic, helpers::Span<const std::uint8_t> payload,
	                     types::Priority prio) {
		auto send_pub_unicast = [&](types::NodeId dest_id,
		                            const state::LinkAddress& addr) -> Status {
			wire::MessageBuilder builder(
				helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
			const wire::CommonHeader hdr = make_header(dest_id, prio);
			wire::PublishSection pub{};
			pub.topic_id = topic;
			pub.payload = payload;

			Status s = builder.write_header(hdr);
			if (s == Status::Ok) {
				s = builder.write_section(pub);
			}
			s = check_tx(s, builder.written().size(), dest_id);
			if (s == Status::Ok) {
				s = transport_.send_unicast(addr, builder.written(), prio);
			}
			return s;
		};

#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		// If subscriber tracking is enabled and unicast published is preferred, send unicast.
		if (cfg_.always_unicast_publish) {
			Status last_status = Status::Ok;
			state_.subscribers.for_each_subscriber(topic, [&](types::NodeId sub_id) {
				const state::PeerEntry* peer = state_.peers.find(sub_id);
				if (peer == nullptr) {
					return;
				}
				const Status s = send_pub_unicast(sub_id, peer->addr);
				if (s != Status::Ok) {
					last_status = s;
				}
			});
			return last_status;
		}

		// If subscriber tracking is enabled and only one subscriber is registered, send unicast.
		if (state_.subscribers.subscriber_count(topic) == 1u &&
		    cfg_.allow_unicast_publish_to_single_subscriber) {
			const types::NodeId sub_id = state_.subscribers.first_subscriber(topic);
			const state::PeerEntry* peer = state_.peers.find(sub_id);
			if (peer != nullptr) {
				return send_pub_unicast(sub_id, peer->addr);
			}
		}
#endif
		// Otherwise use multicast/broadcast for the topic.
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), prio);
		wire::PublishSection pub{};
		pub.topic_id = topic;
		pub.payload = payload;

		Status status = builder.write_header(hdr);
		if (status != Status::Ok) {
			return status;
		}
		status = builder.write_section(pub);
		if (status != Status::Ok) {
			return status;
		}

		status = check_tx(status, builder.written().size(), types::NodeId::broadcast());
		if (status != Status::Ok)
			return status;
		return transport_.send_topic(topic, builder.written(), prio);
	}

	Status Node::publish_multiple(helpers::Span<const types::PublishItem> items,
	                              types::Priority prio) {
		if (items.empty()) {
			return Status::BadValue;
		}
		Status last_status = Status::Ok;

#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		// Unicast was asked for, so route each topic separately (unbatched).
		if (cfg_.always_unicast_publish) {
			for (std::size_t i = 0u; i < items.size(); ++i) {
				const Status s = publish(items[i].topic, items[i].payload, prio);
				if (s != Status::Ok) {
					last_status = s;
				}
			}
			return last_status;
		}
#endif

		constexpr std::size_t kPublishOverhead = 5u;
		const std::size_t cap = effective_tx_cap();
		std::size_t idx = 0u;

		while (idx < items.size()) {
			wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), cap));
			const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), prio);
			Status status = builder.write_header(hdr);
			if (status != Status::Ok) {
				return status;
			}

			std::size_t sections_in_frame = 0u;
			while (idx < items.size() &&
			       builder.written().size() + kPublishOverhead + items[idx].payload.size() <= cap) {
				wire::PublishSection pub{};
				pub.topic_id = items[idx].topic;
				pub.payload = items[idx].payload;
				status = builder.write_section(pub);
				if (status != Status::Ok) {
					return status;
				}
				++sections_in_frame;
				++idx;
			}

			if (sections_in_frame == 0u) { // this item can never fit: skip it
				last_status = Status::BufferFull;
				++idx;
				continue;
			}

			status = transport_.send_broadcast(builder.written(), prio);
			if (status != Status::Ok) {
				last_status = status;
			}
		}
		return last_status;
	}

	Status Node::subscribe_topics(types::Priority prio) {
		if (topic_handlers_.empty()) {
			return Status::BadValue;
		}
		std::array<types::TopicId, decltype(state_.subscriptions)::kCapacity> topics{};
		if (topic_handlers_.size() > topics.size()) {
			return Status::NoResources;
		}
		for (std::size_t i = 0u; i < topic_handlers_.size(); ++i) {
			topics[i] = topic_handlers_[i].id;
		}
		return subscribe_multiple(
			helpers::Span<const types::TopicId>(topics.data(), topic_handlers_.size()), prio);
	}

	void Node::dispatch_publish(types::NodeId sender, const wire::PublishSection& pub,
	                            const state::SectionModifiers& modifiers) {
		if (!state_.subscriptions.contains(pub.topic_id)) {
			return;
		}
		for (std::size_t i = 0u; i < topic_handlers_.size(); ++i) {
			const state::TopicEntry& entry = topic_handlers_[i];
			if (entry.id == pub.topic_id && entry.handler != nullptr) {
				entry.handler(pub.topic_id, sender, pub.payload, modifiers, entry.user_ctx);
				return;
			}
		}
		if (on_publish_ != nullptr) {
			on_publish_(pub.topic_id, sender, pub.payload, modifiers, on_publish_ctx_);
		}
	}

	Status Node::subscribe(types::TopicId topic, types::Priority prio) {
		const bool was_subscribed = state_.subscriptions.contains(topic);

		const Status sub_status = state_.subscriptions.insert(topic);
		if (sub_status != Status::Ok) {
			return sub_status;
		}

		const Status join_status = transport_.join_topic(topic);
		if (join_status != Status::Ok) {
			if (!was_subscribed) {
				(void) state_.subscriptions.remove(topic);
			}
			return join_status;
		}
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), prio);
		wire::SubscribeSection sub{};
		sub.unsubscribe = false;
		sub.topic_id = topic;

		Status status = builder.write_header(hdr);
		if (status != Status::Ok) {
			return status;
		}
		status = builder.write_section(sub);
		if (status != Status::Ok) {
			return status;
		}

		return transport_.send_broadcast(builder.written(), prio);
	}

	Status Node::subscribe_multiple(helpers::Span<const types::TopicId> topics,
	                                types::Priority prio) {
		if (topics.empty()) {
			return Status::BadValue;
		}

		std::array<types::TopicId, decltype(state_.subscriptions)::kCapacity> added{};
		std::size_t added_count = 0u;
		auto rollback = [&]() {
			for (std::size_t i = 0u; i < added_count; ++i) {
				(void) transport_.leave_topic(added[i]);
				(void) state_.subscriptions.remove(added[i]);
			}
		};

		for (std::size_t i = 0u; i < topics.size(); ++i) {
			const types::TopicId topic = topics[i];
			if (state_.subscriptions.contains(topic))
				continue;
			Status s = state_.subscriptions.insert(topic);
			if (s != Status::Ok) {
				rollback();
				return s;
			}
			s = transport_.join_topic(topic);
			if (s != Status::Ok) {
				(void) state_.subscriptions.remove(topic);
				rollback();
				return s;
			}
			added[added_count++] = topic;
		}

		// Pack as many SUBSCRIBE sections per datagram as fit in tx_buf_.
		std::size_t idx = 0u;
		bool sent_any_frame = false;
		while (idx < topics.size()) {
			wire::MessageBuilder builder(
				helpers::Span<std::uint8_t>(tx_buf_.data(), effective_tx_cap()));
			const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), prio);

			Status status = builder.write_header(hdr);
			if (status != Status::Ok) {
				if (!sent_any_frame) {
					rollback();
				}
				return status;
			}

			std::size_t sections_in_frame = 0u;
			constexpr std::size_t kSubscribeSize = 3u;
			const std::size_t cap = effective_tx_cap();
			while (idx < topics.size() && builder.written().size() + kSubscribeSize <= cap) {
				wire::SubscribeSection sub{};
				sub.unsubscribe = false;
				sub.topic_id = topics[idx];
				if (builder.write_section(sub) != Status::Ok) {
					break;
				}
				++sections_in_frame;
				++idx;
			}

			// Single topic was larger than tx_buf_ (shouldn't happen normally, guard anyway).
			if (sections_in_frame == 0u) {
				if (!sent_any_frame) {
					rollback();
				}
				return Status::BufferFull;
			}

			const Status tx_status = transport_.send_broadcast(builder.written(), prio);
			if (tx_status != Status::Ok) {
				if (!sent_any_frame) {
					rollback();
				}
				return tx_status;
			}
			sent_any_frame = true;
		}

		return Status::Ok;
	}

	Status Node::unsubscribe(types::TopicId topic, types::Priority prio) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), prio);
		wire::SubscribeSection sub{};
		sub.unsubscribe = true;
		sub.topic_id = topic;

		Status status = builder.write_header(hdr);
		if (status != Status::Ok) {
			return status;
		}
		status = builder.write_section(sub);
		if (status != Status::Ok) {
			return status;
		}

		const Status tx_status = transport_.send_broadcast(builder.written(), prio);
		(void) transport_.leave_topic(topic);
		(void) state_.subscriptions.remove(topic);
		return tx_status;
	}

	Status Node::unsubscribe_multiple(helpers::Span<const types::TopicId> topics,
	                                  types::Priority prio) {
		if (topics.empty()) {
			return Status::BadValue;
		}

		std::size_t idx = 0u;
		Status last_tx_status = Status::Ok;
		while (idx < topics.size()) {
			wire::MessageBuilder builder(
				helpers::Span<std::uint8_t>(tx_buf_.data(), effective_tx_cap()));
			const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), prio);

			Status status = builder.write_header(hdr);
			if (status != Status::Ok) {
				return status;
			}

			std::size_t sections_in_frame = 0u;
			constexpr std::size_t kSubscribeSize = 3u;
			const std::size_t cap = effective_tx_cap();
			while (idx < topics.size() && builder.written().size() + kSubscribeSize <= cap) {
				wire::SubscribeSection sub{};
				sub.unsubscribe = true;
				sub.topic_id = topics[idx];
				if (builder.write_section(sub) != Status::Ok) {
					break;
				}
				++sections_in_frame;
				++idx;
			}

			if (sections_in_frame == 0u) {
				return Status::BufferFull;
			}

			const Status tx_status = transport_.send_broadcast(builder.written(), prio);
			if (tx_status != Status::Ok) {
				last_tx_status = tx_status;
				break;
			}
		}

		for (std::size_t i = 0u; i < topics.size(); ++i) {
			(void) transport_.leave_topic(topics[i]);
			(void) state_.subscriptions.remove(topics[i]);
		}

		return last_tx_status;
	}

	Status Node::advertise(std::uint16_t ttl_s, types::Priority prio) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));

		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), prio);
		wire::AdvertisementSection adv{};
		adv.ttl_in_seconds = true;
		adv.ttl = ttl_s;
		adv.capabilities = state_.self_caps;
		adv.payload = state_.self_hw_id.view();

		Status status = builder.write_header(hdr);
		if (status != Status::Ok) {
			return status;
		}
		status = builder.write_section(adv);
		if (status != Status::Ok) {
			return status;
		}

		return transport_.send_broadcast(builder.written(), prio);
	}

	Status Node::solicit(types::NodeId target_id, types::Priority prio) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), prio);
		wire::SolicitationSection sol{};
		sol.probe = false;
		sol.target_id = target_id;

		Status status = builder.write_header(hdr);
		if (status != Status::Ok) {
			return status;
		}
		status = builder.write_section(sol);
		if (status != Status::Ok) {
			return status;
		}

		return transport_.send_broadcast(builder.written(), prio);
	}

	Status Node::send_reliable_unicast(types::NodeId dest_id, const state::LinkAddress& dest_addr,
	                                   types::SequenceNumber seq,
	                                   helpers::Span<const std::uint8_t> datagram,
	                                   types::Priority prio) {
		if (dest_id.is_broadcast() || state_.self_id.is_broadcast() ||
		    identity_state_ != IdentityState::Active) {
			return Status::BadValue;
		}
		if (datagram.size() > effective_max_rx(dest_id)) {
			return Status::TooLarge;
		}
		const Status insert_status =
			state_.inflight.insert(dest_id, dest_addr, seq, prio, datagram, clock_.now_ms());
		if (insert_status != Status::Ok) {
			return insert_status;
		}
		const Status tx_status = transport_.send_unicast(dest_addr, datagram, prio);
		if (tx_status != Status::Ok) {
			(void) state_.inflight.remove(dest_id, seq);
			return tx_status;
		}
		return Status::Ok;
	}

	void Node::handle_datagram(helpers::Span<const std::uint8_t> datagram,
	                           const state::LinkAddress& src) {
		if (identity_state_ == IdentityState::Halted) {
			return;
		}

		// 1. Envelope parse.
		wire::MessageView view{};
		if (wire::MessageView::parse_with_suite_tag(datagram, view) != Status::Ok) {
			return;
		}

		// 2. Filter destination (accept self_id or broadcast 0xFFFF).
		const bool for_us =
			view.header.destination.is_broadcast() ||
			(!state_.self_id.is_broadcast() && view.header.destination == state_.self_id);
		if (!for_us) {
			return;
		}

		// Detect own loopback vs ID collision on ADVERTISEMENT (sender == self_id).
		if (!state_.self_id.is_broadcast() && view.header.sender == state_.self_id) {
			if (!view.has_security) {
				wire::SectionIterator it(view.sections);
				wire::ParsedSection sec{};
				while (!it.done()) {
					if (it.next(sec) != Status::Ok) {
						return;
					}
					if (sec.type == wire::SectionType::Advertisement) {
						const auto& adv = sec.data.advertisement;
						if (adv.ver == kProtocolVersionMajor &&
						    (state_.self_hw_id.empty() || adv.payload.empty() ||
						     hw_from_span(adv.payload) != state_.self_hw_id)) {
							handle_advertisement(view.header, src, adv);
							return;
						}
					}
				}
			}
			return;
		}

		// 3. (Phase 5 hook) Security policy + replay check + tag verify before touching peer/dup
		// state.
		if (view.has_security) {
			return;
		}

		// 4. Epoch check & 5. Sequence duplicate window check for known peers.
		state::PeerEntry* peer =
			view.header.sender.is_broadcast() ? nullptr : state_.peers.find(view.header.sender);
		bool peer_restarted = false;
		if (peer != nullptr) {
			const auto action = state::PeerTable::classify_epoch(*peer, view.header.epoch);
			if (action == state::EpochAction::StaleDrop) {
				return;
			}
			if (action == state::EpochAction::Restarted) {
				peer->reset_run_state(view.header.epoch);
				peer_restarted = true;
			}

			const auto win_res = peer->dup_window.check(view.header.sequence);
			if (win_res == state::WindowResult::Duplicate) {
				if (view.header.ack_requested && !view.header.destination.is_broadcast() &&
				    !view.header.sender.is_broadcast()) {
					send_ack(view.header.sender, src, view.header.sequence, view.header.priority);
				}
				return;
			}
			if (win_res == state::WindowResult::TooOld) {
				return;
			}
		}

		// 6. Section validation in wire order; drop whole message and NACK unicast on error.
		{
			wire::SectionIterator it(view.sections);
			wire::ParsedSection section{};
			bool dangling_timing = false;
			while (!it.done()) {
				const Status sec_status = it.next(section);
				if (sec_status != Status::Ok) {
					if (!view.header.destination.is_broadcast() &&
					    !view.header.sender.is_broadcast()) {
						types::NackReason reason = types::to_nack_reason(sec_status);
						if (reason == types::NackReason::unspecified()) {
							reason = types::NackReason::malformed();
						}
						send_nack(view.header.sender, src, view.header.sequence, reason,
						          view.header.priority);
					}
					return;
				}

				if (section.type == wire::SectionType::Extension) {
					const auto& ext = section.data.extension;
					if (ext.critical && !helpers::is_extension_supported(ext.vend, ext.etype)) {
						if (!view.header.destination.is_broadcast() &&
						    !view.header.sender.is_broadcast()) {
							send_nack(view.header.sender, src, view.header.sequence,
							          types::NackReason::unsupported(), view.header.priority);
						}
						return;
					}
				}

				else if (section.type == wire::SectionType::Timing) {
#if !LICOM_ENABLE_TIMING
					if (view.header.ack_requested) {
						if (!view.header.destination.is_broadcast() &&
						    !view.header.sender.is_broadcast()) {
							send_nack(view.header.sender, src, view.header.sequence,
							          types::NackReason::unsupported(), view.header.priority);
						}
						return;
					}
#else
					dangling_timing = true;
					// TODO(Phase 4): Reject reserved timing types with NACK(BAD_VALUE).
					// TODO(Phase 4): Validate DELIVERY_DEADLINE has TIMESTAMP, else MALFORMED.
#endif
				}
				else {
					dangling_timing = false;
				}
			}

#if LICOM_ENABLE_TIMING
			if (dangling_timing) {
				// TODO(Phase 4): Reject dangling TIMING modifier with NACK(MALFORMED).
				(void) dangling_timing;
			}
#else
			(void) dangling_timing;
#endif
		}

		if (peer != nullptr) {
			(void) peer->dup_window.accept(view.header.sequence);
			if (peer->addr != src) {
				peer->addr = src;
			}
		}

		const bool has_adv = sections_contain_advertisement(view.sections);
		if (peer_restarted) {
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
			state_.subscribers.remove_peer(view.header.sender);
#endif
			resubscribe_all(view.header.priority);
			clear_inflight_for(view.header.sender);
			fail_requests_for(view.header.sender);
			notify_peer_event(view.header.sender, PeerEvent::Restarted);
			if (!has_adv && identity_state_ == IdentityState::Active) {
				send_solicitation_to(view.header.sender, &src, view.header.sender, false,
				                     view.header.priority);
			}
		}
		else if (peer == nullptr && !view.header.sender.is_broadcast() && !has_adv &&
		         identity_state_ == IdentityState::Active) {
			send_solicitation_to(view.header.sender, &src, view.header.sender, false,
			                     view.header.priority);
		}

		piggybacked_ack_sent_ = false;
		state::SectionModifiers pending{};
		wire::SectionIterator it(view.sections);
		wire::ParsedSection section{};
		while (!it.done()) {
			if (it.next(section) != Status::Ok) {
				return;
			}
			if (section.type == wire::SectionType::Extension) {
				const auto& ext = section.data.extension;
				switch (helpers::classify_extension(ext.vend, ext.etype)) {
					case helpers::ExtensionKind::Modifier:
						(void) pending.add_extension(ext);
						break;
					case helpers::ExtensionKind::Standalone:
						// Handle any standalone extension here if needed. Currently, no standalone
						// extensions are defined.
						break;
					case helpers::ExtensionKind::Unsupported:
						// C=0 already known, skip.
						break;
				}
				continue;
			}
			if (section.type == wire::SectionType::Timing) {
#if LICOM_ENABLE_TIMING
				// TODO(Phase 4): pending.apply_timing(section.data.timing);
#endif
				continue;
			}
			handle_section(view.header, src, section, pending);
			pending.reset();
		}

		if (view.header.ack_requested && !piggybacked_ack_sent_ &&
		    !view.header.destination.is_broadcast() && !view.header.sender.is_broadcast()) {
			send_ack(view.header.sender, src, view.header.sequence, view.header.priority);
		}
	}

	void Node::handle_section(const wire::CommonHeader& header, const state::LinkAddress& src,
	                          const wire::ParsedSection& section,
	                          const state::SectionModifiers& modifiers) {
		auto notify_control = [&]() {
			if (modifiers.has_any() && on_control_modifiers_ != nullptr) {
				on_control_modifiers_(section.type, header.sender, modifiers,
				                      on_control_modifiers_ctx_);
			}
		};

		switch (section.type) {
			case wire::SectionType::Ack:
				notify_control();
				handle_ack(header, section.data.ack);
				break;
			case wire::SectionType::Solicitation:
				notify_control();
				handle_solicitation(header, src, section.data.solicitation);
				break;
			case wire::SectionType::Advertisement:
				notify_control();
				handle_advertisement(header, src, section.data.advertisement);
				break;
			case wire::SectionType::Subscribe:
				notify_control();
				handle_subscribe(header, src, section.data.subscribe);
				break;
			case wire::SectionType::Publish:
				dispatch_publish(header.sender, section.data.publish, modifiers);
				break;
			case wire::SectionType::Request:
				handle_request(header, src, section.data.request, modifiers);
				break;
			case wire::SectionType::Response:
				handle_response(header, section.data.response, modifiers);
				break;
			default:
				break;
		}
	}

	void Node::handle_ack(const wire::CommonHeader& header, const wire::AckSection& ack) {
		if (!ack.nack) {
			(void) state_.inflight.remove(header.sender, ack.seq);
			return;
		}
		if (state_.inflight.find(header.sender, ack.seq) == nullptr ||
		    state::is_transient_nack(ack.reason)) {
			return;
		}

		(void) state_.inflight.remove(header.sender, ack.seq);
		fail_request_by_seq(header.sender, ack.seq, ack.reason);
		if (on_delivery_failure_ != nullptr) {
			on_delivery_failure_(header.sender, ack.seq, ack.reason, on_delivery_failure_ctx_);
		}
	}

	void Node::handle_subscribe(const wire::CommonHeader& header, const state::LinkAddress& src,
	                            const wire::SubscribeSection& sub) {
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		if (header.sender.is_broadcast()) {
			return;
		}
		const bool is_unicast = !header.destination.is_broadcast();

		if (sub.unsubscribe) {
			(void) state_.subscribers.remove_subscriber(sub.topic_id, header.sender);
			return;
		}

		const Status add_status = state_.subscribers.add_subscriber(sub.topic_id, header.sender);
		if (add_status != Status::Ok && is_unicast) {
			const types::NackReason reason = (add_status == Status::NotFound)
			                                     ? types::NackReason::not_found()
			                                     : types::NackReason::no_resources();
			send_nack(header.sender, src, header.sequence, reason, header.priority);
		}
#else
		(void) header;
		(void) src;
		(void) sub;
#endif
	}

	void Node::resubscribe_all(types::Priority prio) {

		if (transport_.supports_multicast()) {
			return;
		}

		std::array<types::TopicId, decltype(state_.subscriptions)::kCapacity> topics{};
		std::size_t count = 0u;
		state_.subscriptions.for_each([&](types::TopicId topic) { topics[count++] = topic; });

		if (count > 0u) {
			(void) subscribe_multiple(helpers::Span<const types::TopicId>(topics.data(), count),
			                          prio);
		}
		/** Non-batched version
		if (transport_.supports_multicast()) {
		    return;
		}
		state_.subscriptions.for_each([&](types::TopicId topic) {
		    wire::MessageBuilder builder(
		        helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		    const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), prio);
		    wire::SubscribeSection sub{};
		    sub.unsubscribe = false;
		    sub.topic_id = topic;
		    if (builder.write_header(hdr) == Status::Ok &&
		        builder.write_section(sub) == Status::Ok) {
		        (void) transport_.send_broadcast(builder.written(), prio);
		    }
		}); */
	}

	void Node::handle_advertisement(const wire::CommonHeader& header, const state::LinkAddress& src,
	                                const wire::AdvertisementSection& adv) {
		if (adv.ver != kProtocolVersionMajor) {
			return;
		}

		const types::HardwareId peer_hw = hw_from_span(adv.payload);

		// Probing conflict check: candidate already in use.
		if (identity_state_ == IdentityState::Probing && header.sender == probe_candidate_) {
			start_new_probe_candidate(clock_.now_ms());
			return;
		}

		// Active ID collision check: another node is using our self_id with a different HardwareId.
		if (identity_state_ == IdentityState::Active && !state_.self_id.is_broadcast() &&
		    header.sender == state_.self_id) {
			if (state_.self_hw_id.empty() || peer_hw.empty()) {
				identity_state_ = IdentityState::Halted;
				state_.inflight.clear();
				if (on_node_failure_ != nullptr) {
					on_node_failure_(NodeFailure::IdCollision, on_node_failure_ctx_);
				}
				return;
			}
			if (peer_hw != state_.self_hw_id) {
				if (peer_hw < state_.self_hw_id) {
					// Higher HardwareId yields: static halts; dynamic reassigns.
					if (static_assignment_) {
						identity_state_ = IdentityState::Halted;
						state_.inflight.clear();
						if (on_node_failure_ != nullptr) {
							on_node_failure_(NodeFailure::IdCollision, on_node_failure_ctx_);
						}
					}
					else {
						state_.self_id = types::NodeId::solicitation();
						state_.inflight.clear();
						startup_adv_remaining_ = 0u;
						ttl_refresh_armed_ = false;
						pending_bcast_adv_reply_ = false;
						identity_state_ = IdentityState::Probing;
						probe_attempts_ = 0u;
						start_new_probe_candidate(clock_.now_ms());
					}
				}
				else {
					// Lower HardwareId keeps ID and re-advertises.
					(void) advertise(cfg_.advertisement_ttl_s);
				}
				return;
			}
		}

		if (header.sender.is_broadcast()) {
			return;
		}

		if (adv.ttl == 0u) {
			if (state_.peers.remove(header.sender)) {
				clear_inflight_for(header.sender);
				fail_requests_for(header.sender);
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
				state_.subscribers.remove_peer(header.sender);
#endif
				notify_peer_event(header.sender, PeerEvent::Left);
			}
			return;
		}

		const bool was_known = (state_.peers.find(header.sender) != nullptr);
		const bool permanent = (adv.ttl == 0xFFFFu);
		const std::uint32_t ttl_ms = adv.ttl_in_seconds
		                                 ? static_cast<std::uint32_t>(adv.ttl) * 1000u
		                                 : static_cast<std::uint32_t>(adv.ttl);
		if (state_.peers.upsert(header.sender, src, header.epoch, adv.capabilities, ttl_ms,
		                        clock_.now_ms(), permanent, peer_hw) != nullptr &&
		    !was_known) {
			resubscribe_all(header.priority);
			notify_peer_event(header.sender, PeerEvent::Appeared);
		}
	}

	void Node::handle_solicitation(const wire::CommonHeader& header, const state::LinkAddress& src,
	                               const wire::SolicitationSection& sol) {
		if (sol.probe) {
			// Probe is valid only when sender == 0xFFFF and payload is non-empty.
			if (!header.sender.is_broadcast() || sol.payload.empty()) {
				return;
			}
			const types::HardwareId peer_hw = hw_from_span(sol.payload);

			if (identity_state_ == IdentityState::Active && sol.target_id == state_.self_id) {
				// Answer conflicting probe with broadcast ADVERTISEMENT.
				(void) advertise(cfg_.advertisement_ttl_s);
			}
			else if (identity_state_ == IdentityState::Probing &&
			         sol.target_id == probe_candidate_) {
				if (!peer_hw.empty() && !state_.self_hw_id.empty() && peer_hw < state_.self_hw_id) {
					start_new_probe_candidate(clock_.now_ms());
				}
			}
			return;
		}

		// Discovery query (P=0).
		if (identity_state_ != IdentityState::Active) {
			return;
		}
		if (sol.target_id == state_.self_id) {
			if (header.sender.is_broadcast()) {
				(void) advertise(cfg_.advertisement_ttl_s);
			}
			else {
				send_advertisement_to(header.sender, &src, cfg_.advertisement_ttl_s,
				                      header.priority);
			}
		}
		else if (sol.target_id.is_broadcast()) {
			pending_bcast_adv_reply_ = true;
			bcast_adv_reply_at_ms_ = clock_.now_ms() + rand_range(0u, cfg_.startup_jitter_max_ms);
		}
	}

	void Node::handle_request(const wire::CommonHeader& header, const state::LinkAddress& src,
	                          const wire::RequestSection& req,
	                          const state::SectionModifiers& modifiers) {
		if (header.sender.is_broadcast()) {
			return;
		}

		switch (req.srv.raw() & 0x07u) {
			case 0u: // MESSAGE
				dispatch_endpoints(header, src, req, message_endpoints_, modifiers);
				break;
#if LICOM_ENABLE_RPC
			case 1u: // RPC
				dispatch_endpoints(header, src, req, rpc_endpoints_, modifiers);
				break;
#endif
#if LICOM_ENABLE_PARAM
			case 2u: // PARAM
				dispatch_endpoints(header, src, req, param_endpoints_, modifiers);
				break;
#endif
#if LICOM_ENABLE_DIAG
			case 3u: // DIAG
				dispatch_endpoints(header, src, req, diag_endpoints_, modifiers);
				break;
#endif
#if LICOM_ENABLE_LEASE
			case 4u: // LEASE
				dispatch_endpoints(header, src, req, lease_endpoints_, modifiers);
				break;
#endif
#if LICOM_ENABLE_OTA
			case 5u: // OTA
				dispatch_endpoints(header, src, req, ota_endpoints_, modifiers);
				break;
#endif
			default:
				send_nack(header.sender, src, header.sequence, types::NackReason::unsupported(),
				          header.priority);
				break;
		}
	}

	void Node::dispatch_endpoints(const wire::CommonHeader& header, const state::LinkAddress& src,
	                              const wire::RequestSection& req,
	                              helpers::Span<const state::EndpointEntry> table,
	                              const state::SectionModifiers& modifiers) {
		if (table.empty()) {
			send_nack(header.sender, src, header.sequence, types::NackReason::not_found(),
			          header.priority);
			return;
		}

		const state::EndpointEntry* match = nullptr;
		for (std::size_t i = 0u; i < table.size(); ++i) {
			if (table[i].id == req.endpoint_id && table[i].handler != nullptr) {
				match = &table[i];
				break;
			}
		}
		if (match == nullptr) {
			send_nack(header.sender, src, header.sequence, types::NackReason::not_found(),
			          header.priority);
			return;
		}

		if (active_server_requests_ >= kMaxServerConcurrency) {
			send_nack(header.sender, src, header.sequence, types::NackReason::busy(),
			          header.priority);
			return;
		}

		if (match->ack_before_dispatch && header.ack_requested &&
		    !header.destination.is_broadcast() && !header.sender.is_broadcast()) {
			send_ack(header.sender, src, header.sequence, header.priority);
			piggybacked_ack_sent_ = true;
		}

		const std::optional<types::SequenceNumber> piggyback =
			(header.ack_requested && !piggybacked_ack_sent_)
				? std::optional<types::SequenceNumber>(header.sequence)
				: std::nullopt;

		// common header 8, RESPONSE header 5, ACK 4
		const std::size_t overhead = 8u + 5u + (piggyback.has_value() ? 4u : 0u);
		const std::size_t limit = effective_max_rx(header.sender);
		const std::size_t room = limit > overhead ? limit - overhead : 0u;

		++active_server_requests_;
		std::array<std::uint8_t, LICOM_MAX_MESSAGE> resp_buf{};
		std::size_t resp_len = 0u;
		types::ResponseStatus resp_status = match->handler(
			header.sender, req.payload, helpers::Span<std::uint8_t>(resp_buf.data(), room),
			resp_len, modifiers, match->user_ctx);
		--active_server_requests_;
		// Clamp if the user makes a mistake and returns a length larger than the buffer.
		resp_len = std::min(resp_len, resp_buf.size());

		if (response(header.sender, src, req.srv, req.tx_id, resp_status,
		             helpers::Span<const std::uint8_t>(resp_buf.data(), resp_len), piggyback,
		             header.priority) == Status::Ok &&
		    piggyback.has_value()) {
			piggybacked_ack_sent_ = true;
		}
	}

	void Node::handle_response(const wire::CommonHeader& header, const wire::ResponseSection& resp,
	                           const state::SectionModifiers& modifiers) {
		const state::RequestEntry* entry = state_.requests.find(header.sender, resp.tx_id.raw());
		if (entry == nullptr) {
			return;
		}
		const state::ResponseCallback cb = entry->on_response;
		void* ctx = entry->user_ctx;
		(void) state_.inflight.remove(header.sender, entry->seq);
		(void) state_.requests.remove(header.sender, resp.tx_id.raw());
		if (cb != nullptr) {
			cb(header.sender, resp.srv, resp.tx_id, resp.status, resp.payload, modifiers, ctx);
		}
	}

	void Node::enter_active_state(std::uint32_t now_ms) {
		identity_state_ = IdentityState::Active;
		startup_adv_remaining_ = cfg_.startup_adv_count;
		startup_adv_timer_ms_ = now_ms + rand_range(0u, cfg_.startup_jitter_max_ms);
		schedule_ttl_refresh(now_ms);
		if (cfg_.solicit_on_startup) {
			pending_startup_solicit_ = true;
			startup_solicit_at_ms_ = now_ms + rand_range(0u, cfg_.startup_jitter_max_ms);
		}
	}

	void Node::start_new_probe_candidate(std::uint32_t now_ms) {
		if (probe_attempts_ >= cfg_.max_probe_attempts) {
			identity_state_ = IdentityState::ProbeBackoff;
			probe_timer_ms_ = now_ms + cfg_.probe_backoff_ms;
			if (on_node_failure_ != nullptr) {
				on_node_failure_(NodeFailure::IdAssignmentFailed, on_node_failure_ctx_);
			}
			return;
		}
		++probe_attempts_;
		probe_candidate_ = pick_dynamic_candidate();
		probes_sent_ = 0u;
		probe_timer_ms_ = now_ms + rand_range(0u, cfg_.startup_jitter_max_ms);
	}

	void Node::send_probe() {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr =
			make_header(types::NodeId::broadcast(), types::Priority::default_value(), false);
		wire::SolicitationSection sol{};
		sol.probe = true;
		sol.target_id = probe_candidate_;
		sol.payload = state_.self_hw_id.view();

		if (builder.write_header(hdr) != Status::Ok || builder.write_section(sol) != Status::Ok) {
			return;
		}
		(void) transport_.send_broadcast(builder.written(), types::Priority::default_value());
	}

	void Node::fail_request_by_seq(types::NodeId dest, types::SequenceNumber seq,
	                               types::NackReason reason) {
		state::RequestFailureCallback fail_cb = nullptr;
		void* fail_ctx = nullptr;
		std::uint8_t srv = 0u;
		std::uint8_t tx_id = 0u;
		if (const auto* req = state_.requests.find_by_seq(dest, seq); req != nullptr) {
			fail_cb = req->on_failure;
			fail_ctx = req->user_ctx;
			srv = req->srv;
			tx_id = req->tx_id;
			(void) state_.requests.remove(dest, tx_id);
		}
		if (fail_cb != nullptr) {
			fail_cb(dest, types::ApplicationService(srv), types::TransactionId(tx_id), reason,
			        fail_ctx);
		}
	}

	void Node::fail_requests_for(types::NodeId peer) {
		// Collect first, so requests made from inside a callback aren't failed too.
		std::array<types::SequenceNumber, kMaxRequests> seqs{};
		std::size_t count = 0u;
		for (unsigned tx = 0u; tx <= 0xFFu && count < seqs.size(); ++tx) {
			const auto* req = state_.requests.find(peer, static_cast<std::uint8_t>(tx));
			if (req != nullptr) {
				seqs[count++] = req->seq;
			}
		}
		for (std::size_t i = 0u; i < count; ++i) {
			fail_request_by_seq(peer, seqs[i], types::NackReason::unspecified());
		}
	}

	void Node::leave_all_topics() {
		std::array<types::TopicId, decltype(state_.subscriptions)::kCapacity> topics{};
		std::size_t count = 0u;
		state_.subscriptions.for_each([&](types::TopicId t) { topics[count++] = t; });
		for (std::size_t i = 0u; i < count; ++i) {
			(void) transport_.leave_topic(topics[i]);
			(void) state_.subscriptions.remove(topics[i]);
		}
	}

	void Node::send_advertisement_to(types::NodeId dest_id, const state::LinkAddress* dest_addr,
	                                 std::uint16_t ttl_s, types::Priority prio) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(dest_id, prio, false);
		wire::AdvertisementSection adv{};
		adv.ttl_in_seconds = true;
		adv.ttl = ttl_s;
		adv.capabilities = state_.self_caps;
		adv.payload = state_.self_hw_id.view();

		if (builder.write_header(hdr) != Status::Ok || builder.write_section(adv) != Status::Ok) {
			return;
		}
		if (dest_addr != nullptr && !dest_id.is_broadcast()) {
			(void) transport_.send_unicast(*dest_addr, builder.written(), prio);
		}
		else {
			(void) transport_.send_broadcast(builder.written(), prio);
		}
	}

	void Node::send_solicitation_to(types::NodeId dest_id, const state::LinkAddress* dest_addr,
	                                types::NodeId target_id, bool probe, types::Priority prio) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(dest_id, prio, false);
		wire::SolicitationSection sol{};
		sol.probe = probe;
		sol.target_id = target_id;
		if (probe) {
			sol.payload = state_.self_hw_id.view();
		}

		if (builder.write_header(hdr) != Status::Ok || builder.write_section(sol) != Status::Ok) {
			return;
		}
		if (dest_addr != nullptr && !dest_id.is_broadcast()) {
			(void) transport_.send_unicast(*dest_addr, builder.written(), prio);
		}
		else {
			(void) transport_.send_broadcast(builder.written(), prio);
		}
	}

	void Node::send_ack(types::NodeId dest_id, const state::LinkAddress& dest_addr,
	                    types::SequenceNumber ack_seq, types::Priority prio) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(dest_id, prio, false);
		wire::AckSection ack{};
		ack.nack = false;
		ack.reason = types::NackReason::unspecified();
		ack.seq = ack_seq;

		if (builder.write_header(hdr) != Status::Ok || builder.write_section(ack) != Status::Ok) {
			return;
		}
		(void) transport_.send_unicast(dest_addr, builder.written(), prio);
	}

	void Node::send_nack(types::NodeId dest_id, const state::LinkAddress& dest_addr,
	                     types::SequenceNumber ack_seq, types::NackReason reason,
	                     types::Priority prio) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(dest_id, prio, false);
		wire::AckSection nack{};
		nack.nack = true;
		nack.reason = reason;
		nack.seq = ack_seq;

		if (builder.write_header(hdr) != Status::Ok || builder.write_section(nack) != Status::Ok) {
			return;
		}
		(void) transport_.send_unicast(dest_addr, builder.written(), prio);
	}

	wire::CommonHeader Node::make_header(types::NodeId dest, types::Priority prio,
	                                     bool ack_requested) {
		wire::CommonHeader hdr{};
		hdr.destination = dest;
		hdr.sender = state_.self_id;
		hdr.sequence = state_.allocate_seq();
		hdr.epoch = state_.self_epoch;
		// Never allow A=1 on broadcasts or when sender ID is unassigned (0xFFFF).
		hdr.ack_requested = ack_requested && !dest.is_broadcast() && !state_.self_id.is_broadcast();
		hdr.priority = prio;
		return hdr;
	}

	std::uint32_t Node::rand_range(std::uint32_t min_val, std::uint32_t max_val) {
		if (max_val <= min_val) {
			return min_val;
		}
		std::array<std::uint8_t, 4u> bytes{};
		(void) random_.fill(helpers::Span<std::uint8_t>(bytes.data(), bytes.size()));
		const std::uint32_t r = helpers::load_le32(bytes.data());
		return min_val + (r % (max_val - min_val + 1u));
	}

	types::NodeId Node::pick_dynamic_candidate() {
		const std::uint32_t span = static_cast<std::uint32_t>(types::NodeId::kDynamicMaxRaw -
		                                                      types::NodeId::kDynamicMinRaw + 1u);
		const std::uint16_t candidate =
			static_cast<std::uint16_t>(types::NodeId::kDynamicMinRaw + rand_range(0u, span - 1u));
		return types::NodeId(candidate);
	}

	void Node::schedule_ttl_refresh(std::uint32_t now_ms) {
		if (cfg_.advertisement_ttl_s == 0u || cfg_.advertisement_ttl_s == 0xFFFFu) {
			ttl_refresh_armed_ = false;
			return;
		}
		const std::uint32_t ttl_ms = static_cast<std::uint32_t>(cfg_.advertisement_ttl_s) * 1000u;
		const std::uint32_t third = ttl_ms / 3u;
		const std::uint32_t jitter_cap =
			(third > cfg_.startup_jitter_max_ms) ? cfg_.startup_jitter_max_ms : 0u;
		const std::uint32_t interval =
			(jitter_cap > 0u) ? (third - rand_range(0u, jitter_cap)) : (third > 0u ? third : 1u);
		ttl_refresh_armed_ = true;
		ttl_refresh_timer_ms_ = now_ms + interval;
	}

	void Node::notify_peer_event(types::NodeId id, PeerEvent ev) {
		if (on_peer_event_ != nullptr) {
			on_peer_event_(id, ev, on_peer_event_ctx_);
		}
	}

	void Node::clear_inflight_for(types::NodeId id) {
		for (std::size_t i = 0u; i < state::InflightTable::kCapacity; ++i) {
			if (state_.inflight.at(i).occupied && state_.inflight.at(i).dest == id) {
				state_.inflight.at(i) = state::InflightEntry{};
			}
		}
	}

	std::size_t Node::effective_tx_cap() const noexcept {
		const std::size_t buf_sz = tx_buf_.size();
		const std::size_t mtu = transport_.max_datagram_size();
		return (mtu > 0u && mtu < buf_sz) ? mtu : buf_sz;
	}

	std::size_t Node::effective_max_rx(types::NodeId dest) const {
		const std::size_t cap = effective_tx_cap();
		if (dest.is_broadcast())
			return cap; // local limit only

		const state::PeerEntry* peer = state_.peers.find(dest);
		if (peer == nullptr)
			return std::min<std::size_t>(kMinMessageSize, cap);
		if (peer->caps.max_rx < kMinMessageSize)
			return cap; // no explicit limit
		return std::min<std::size_t>(peer->caps.max_rx, cap);
	}

	Status Node::check_tx(Status built, std::size_t size, types::NodeId dest) const {
		if (built != Status::Ok)
			return built; // BufferFull passes through
		return (size <= effective_max_rx(dest)) ? Status::Ok : Status::TooLarge;
	}
} // namespace licom
