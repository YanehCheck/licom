#include "licom/node.hpp"

#include "licom/helpers/endian.hpp"
#include "licom/helpers/extensions.hpp"
#if LICOM_ENABLE_SECURITY
#include "licom/helpers/nonce.hpp"
#if LICOM_ENABLE_SUITE_CRC32
#include "licom/security/crc32.hpp"
#endif
#endif
#include "licom/wire/sections.hpp"

namespace licom {

#if LICOM_ENABLE_DIAG
#define LICOM_DIAG_INC(counter) (++diag_counters_.counter)
#define LICOM_DIAG_TX(expr)                                                                        \
	([&]() -> Status {                                                                             \
		const Status _diag_s = (expr);                                                             \
		if (_diag_s == Status::Ok) {                                                               \
			++diag_counters_.tx_messages;                                                          \
		}                                                                                          \
		else {                                                                                     \
			++diag_counters_.tx_failed;                                                            \
		}                                                                                          \
		return _diag_s;                                                                            \
	}())
#else
#define LICOM_DIAG_INC(counter) ((void) 0)
#define LICOM_DIAG_TX(expr) (expr)
#endif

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

#if LICOM_ENABLE_KEY_PERMISSIONS
		[[nodiscard]] bool is_authorized(bool has_key_perms, security::KeyPermissions key_perms,
		                                 security::KeyPermissions builtin_perm,
		                                 std::uint16_t required_app_perms = 0u) noexcept {
			if (!has_key_perms) {
				// Unauthenticated frame (only reachable under sreq == OPEN / INTEGRITY).
				// Reject only if the endpoint explicitly requires app-level permissions.
				return required_app_perms == 0u;
			}
			const auto required =
				builtin_perm |
				security::KeyPermissions(static_cast<std::uint32_t>(required_app_perms) << 16u);
			return key_perms.satisfies(required);
		}

		[[nodiscard]] security::KeyPermissions
		builtin_perm_for_request(const wire::RequestSection& req) noexcept {
			switch (req.srv.raw() & 0x07u) {
				case 0u: // MESSAGE
					return security::perms::Message;
				case 1u: // RPC
					return (req.endpoint_id.raw() == 0xFFFFu) ? security::perms::RpcIntrospect
					                                          : security::perms::Rpc;
				case 2u: // PARAM
					if (req.endpoint_id.raw() == 0xFFFFu) {
						return security::perms::ParamIntrospect;
					}
					return req.payload.empty() ? security::perms::ParamRead
					                           : security::perms::ParamWrite;
				case 3u: // DIAG
					return (req.endpoint_id.raw() == 0x0004u) ? security::perms::DiagReset
					                                          : security::perms::Diag;
				case 4u: // LEASE
					return req.payload.empty() ? security::perms::LeaseInspect
					                           : security::perms::LeaseAcquire;
				case 5u: // OTA
					return security::perms::Ota;
				default:
					return security::perms::None;
			}
		}
#endif // LICOM_ENABLE_KEY_PERMISSIONS

	} // namespace

	Node::Node(interfaces::ITransport& transport, interfaces::IClock& clock,
	           interfaces::IStorage& storage, interfaces::IRandom& random,
	           interfaces::ICryptoBackend* crypto, interfaces::IKeyStore* key_store)
		: transport_(transport), clock_(clock), storage_(storage), random_(random), crypto_(crypto),
		  key_store_(key_store) {}

	Status Node::init(const NodeConfig& cfg) {
		cfg_ = cfg;
		state_.self_caps = cfg.capabilities;
		state_.self_caps.volatile_only = cfg.volatile_storage;
		// Advertise only the priority levels this build can actually schedule.
		state_.self_caps.plvl = config::kRxQueueSlots > 0 ? types::Priority::own_plvl() : 0u;
		state_.self_hw_id = cfg.hardware_id.empty() ? transport_.hardware_id() : cfg.hardware_id;
		state_.peers.clear();
		state_.inflight.clear();
#if LICOM_RX_QUEUE_SLOTS > 0
		rx_queue_.clear();
#endif
		leave_all_topics();
		state_.requests.clear();
		active_server_requests_ = 0u;
#if LICOM_ENABLE_OTA
		ota_session_ = OtaSessionState{};
		next_ota_session_id_ = 1u;
		ota_client_ = OtaClientTransfer{};
#endif
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		state_.subscribers.clear();
#endif
		state_.next_seq = types::SequenceNumber(0u);
#if LICOM_ENABLE_SECURITY
		crypto_replay_ = {};
		if (crypto_ != nullptr || key_store_ != nullptr ||
		    cfg.capabilities.sreq != types::SecurityPolicy::None ||
		    cfg.capabilities.suite_mask != 0u) {
			std::array<std::uint8_t, 4u> seq_bytes{};
			(void) random_.fill(helpers::Span<std::uint8_t>(seq_bytes.data(), seq_bytes.size()));
			const std::uint32_t raw_seq = helpers::load_le32(seq_bytes.data()) & 0x7FFFFFFFu;
			state_.next_crypto_seq = types::CryptoSequence(raw_seq);
		}
		else {
			state_.next_crypto_seq = types::CryptoSequence(0u);
		}
#endif
#if LICOM_ENABLE_TIMING
		update_watches_ = {};
		timing_nacks_ = {};
#endif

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
#if LICOM_ENABLE_DIAG
		boot_ms_ = now_ms;
		diag_counters_ = {};
#endif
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
#if LICOM_RX_QUEUE_SLOTS > 0
		rx_queue_.clear();
#endif
		state_.requests.drain([](const state::RequestEntry& req) {
			if (req.on_failure != nullptr) {
				RequestFailureContext ctx{ req.dest, types::ApplicationService(req.srv),
					                       types::TransactionId(req.tx_id), req.user_ctx };

				req.on_failure(types::NackReason::unspecified(), ctx);
			}
		});
		leave_all_topics();
#if LICOM_ENABLE_TIMING
		update_watches_ = {};
#endif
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
#if LICOM_RX_QUEUE_SLOTS > 0
		// A callback must not re-enter the queue while one of its slots is being dispatched.
		if (polling_) {
			return Status::Ok;
		}
		polling_ = true;
		const Status status = poll_queued();
		polling_ = false;
		return status;
#else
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

			handle_datagram(helpers::Span<std::uint8_t>(rx_buf_.data(), rx_len), src);
		}
#endif
	}

#if LICOM_RX_QUEUE_SLOTS > 0
	Status Node::poll_queued() {
		std::size_t dispatched = 0u; // Non-REALTIME messages, for the budget.
		Status rx_status = Status::Ok;
		for (;;) {
			// Read before every dispatch, so that a newly arrived urgent message goes next.
			bool idle = false;
			if (rx_status == Status::Ok) {
				rx_status = ingest(idle);
			}
			// After a transport error, still dispatch what was already accepted.
			idle = idle || rx_status != Status::Ok;

			if (identity_state_ == IdentityState::Halted) {
				rx_queue_.clear();
			}
			const bool realtime_only =
				config::kRxDispatchBudget != 0u && dispatched >= config::kRxDispatchBudget;
			RxQueueType::Slot* slot =
				realtime_only ? rx_queue_.take_realtime() : rx_queue_.take_next();
			if (slot == nullptr) {
				if (idle || realtime_only) {
					return rx_status;
				}
				continue;
			}
			if (!RxQueueType::is_realtime_level(slot->level)) {
				++dispatched;
			}
			dispatch_slot(*slot);
		}
	}

	Status Node::ingest(bool& idle) {
		for (unsigned n = 0u; n < config::kRxIngestLimit; ++n) {
			RxQueueType::Slot* slot = rx_queue_.begin_receive();
			if (slot == nullptr) {
				return Status::Ok; // Full: leave the rest in the transport.
			}
			std::size_t rx_len = 0u;
			const Status status = transport_.receive(
				helpers::Span<std::uint8_t>(slot->data.data(), slot->data.size()), rx_len,
				slot->meta.src);
			if (status != Status::Ok) {
				rx_queue_.discard(*slot);
				idle = (status == Status::WouldBlock);
				return idle ? Status::Ok : status;
			}

			slot->length = rx_len;
			slot->meta.rx_ms = clock_.now_ms();
#if LICOM_ENABLE_TIMING
			slot->meta.rx_time_us = now_us();
#endif
			filling_ = slot;
			handle_datagram(helpers::Span<std::uint8_t>(slot->data.data(), rx_len), slot->meta.src);
			filling_ = nullptr;
			rx_queue_.discard(*slot); // No-op if it was queued.
		}
		return Status::Ok;
	}

	void Node::dispatch_slot(RxQueueType::Slot& slot) {
		wire::MessageView view{};
		if (wire::MessageView::parse_with_suite_tag(
				helpers::Span<const std::uint8_t>(slot.data.data(), slot.length), view) ==
		    Status::Ok) {
#if LICOM_ENABLE_KEY_PERMISSIONS
			rx_has_key_perms_ = slot.meta.has_key_perms;
			rx_key_perms_ = slot.meta.key_perms;
#endif
			dispatch_message(view, slot.meta.src, slot.meta.rx_time_us, slot.meta.rx_ms);
		}
		rx_queue_.release(slot);
	}
#endif

	void Node::tick() {
		const std::uint32_t now_ms = clock_.now_ms();

		(void) state_.peers.expire(now_ms, [this](const state::PeerEntry& expired) {
			clear_inflight_for(expired.id);
#if LICOM_RX_QUEUE_SLOTS > 0
			rx_queue_.purge(expired.id);
#endif
#if LICOM_ENABLE_SECURITY
			clear_crypto_replay_for(expired.id);
#endif
			notify_peer_event(expired.id, PeerEvent::Timeout);
			fail_requests_for(expired.id);
#if LICOM_ENABLE_TIMING
			clear_update_watches_for(expired.id);
#endif
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
			state_.subscribers.remove_peer(expired.id);
#endif
		});

		(void) state_.requests.expire(now_ms, [this](const state::RequestEntry& expired) {
			LICOM_DIAG_INC(request_timeouts);
			(void) state_.inflight.remove(expired.dest, expired.seq);
			if (expired.on_failure != nullptr) {
				RequestFailureContext ctx{ expired.dest, types::ApplicationService(expired.srv),
					                       types::TransactionId(expired.tx_id), expired.user_ctx };
				expired.on_failure(types::NackReason::unspecified(), ctx);
			}
		});

#if LICOM_ENABLE_TIMING
		expire_update_watches(now_ms);
#endif
		expire_local_watches(now_ms);
#if LICOM_ENABLE_OTA
		expire_ota_session(now_ms);
#endif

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

		// Retransmit in priority order.
		for (unsigned level = 8u; level-- > 0u;) {
			for (std::size_t i = 0u; i < state::InflightTable::kCapacity; ++i) {
				state::InflightEntry& entry = state_.inflight.at(i);
				if (!entry.occupied || entry.prio.effective().raw() != level ||
				    !state::InflightTable::is_due(entry, now_ms)) {
					continue;
				}

				if (entry.tx_count >= state::InflightTable::kMaxTransmissions) {
					LICOM_DIAG_INC(request_timeouts);
					const types::NodeId dest = entry.dest;
					const types::SequenceNumber seq = entry.seq;
					entry = state::InflightEntry{};
					fail_request_by_seq(dest, seq, types::NackReason::unspecified());
					if (on_delivery_failure_ != nullptr) {
						on_delivery_failure_(types::NackReason::unspecified(), dest, seq,
						                     on_delivery_failure_ctx_);
					}
					continue;
				}

#if LICOM_ENABLE_SECURITY
				if (reprotect_retransmit(entry) != Status::Ok) {
					const types::NodeId dest = entry.dest;
					const types::SequenceNumber seq = entry.seq;
					entry = state::InflightEntry{};
					fail_request_by_seq(dest, seq, types::NackReason::security());
					if (on_delivery_failure_ != nullptr) {
						on_delivery_failure_(types::NackReason::security(), dest, seq,
						                     on_delivery_failure_ctx_);
					}
					continue;
				}
#endif

				state::InflightTable::schedule_next_retry(entry, now_ms);
				LICOM_DIAG_INC(retransmissions);

				(void) LICOM_DIAG_TX(transport_.send_unicast(
					entry.dest_addr,
					helpers::Span<const std::uint8_t>(entry.frame.data(), entry.frame_len),
					entry.prio));
			}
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
	                     state::RequestFailureCallback on_failure, const RequestOptions& opts) {
		return send_request(types::ApplicationService::message(), dest_id, endpoint_id, payload,
		                    on_response, on_failure, opts);
	}

	Status Node::send_request(types::ApplicationService srv, types::NodeId dest_id,
	                          types::EndpointId endpoint_id,
	                          helpers::Span<const std::uint8_t> payload,
	                          state::ResponseCallback on_response,
	                          state::RequestFailureCallback on_failure,
	                          const RequestOptions& opts) {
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
			LICOM_DIAG_INC(resource_drops);
			return Status::NoResources;
		}

		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(dest_id, opts.prio, true);
		wire::RequestSection req{};
		req.srv = srv;
		req.tx_id = types::TransactionId(raw_tx_id);
		req.endpoint_id = endpoint_id;
		req.payload = payload;

#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		Status status = begin_tx_message(builder, hdr, dest_id, opts.key_id, sec_ctx);
#else
		Status status = builder.write_header(hdr);
#endif
		if (status == Status::Ok) {
			status = write_aux_data(builder, opts.aux_data);
		}
#if LICOM_ENABLE_TIMING
		std::optional<std::uint32_t> ts = opts.timestamp_us;
		if (!ts && opts.delivery_deadline) {
			ts = now_us();
		}
		if (status == Status::Ok) {
			status = write_timestamp(builder, ts);
		}
		if (status == Status::Ok) {
			status =
				write_timing(builder, types::TimingType::execution_deadline(), opts.exec_deadline);
		}
		if (status == Status::Ok) {
			status = write_timing(builder, types::TimingType::delivery_deadline(),
			                      opts.delivery_deadline);
		}
#endif
		if (status == Status::Ok) {
			status = builder.write_section(req);
		}
		if (status != Status::Ok) {
			return status;
		}

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		status = finish_tx_message(builder, sec_ctx,
		                           helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                           datagram);
		if (status != Status::Ok) {
			return status;
		}
#else
		datagram = builder.written();
#endif

		const std::uint32_t eff_timeout =
			(opts.timeout_ms > 0u) ? opts.timeout_ms : cfg_.request_timeout_ms;
		status = check_tx(status, datagram.size(), dest_id);
		if (status != Status::Ok) {
			return status;
		}
		status = state_.requests.insert(dest_id, raw_tx_id, hdr.sequence, req.srv.raw(),
		                                clock_.now_ms() + eff_timeout, on_response, on_failure,
		                                opts.user_ctx);
		if (status != Status::Ok) {
			if (status == Status::NoResources) {
				LICOM_DIAG_INC(resource_drops);
			}
			return status;
		}

		status = send_reliable_unicast(dest_id, peer->addr, hdr.sequence, datagram, opts.prio);
		if (status != Status::Ok) {
			(void) state_.requests.remove(dest_id, raw_tx_id);
			return status;
		}

		return Status::Ok;
	}

	Status Node::response(types::NodeId dest_id, const state::LinkAddress& dest_addr,
	                      types::ApplicationService srv, types::TransactionId tx_id,
	                      types::ResponseStatus status, helpers::Span<const std::uint8_t> payload,
	                      std::optional<types::SequenceNumber> ack_seq,
	                      const ResponseOptions& opts) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(dest_id, opts.prio, false);

#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		Status s = begin_tx_message(builder, hdr, dest_id, opts.key_id, sec_ctx);
#else
		Status s = builder.write_header(hdr);
#endif
		if (s == Status::Ok && ack_seq.has_value()) {
			wire::AckSection ack{};
			ack.nack = false;
			ack.reason = types::NackReason::unspecified();
			ack.seq = *ack_seq;
			s = builder.write_section(ack);
		}
		if (s == Status::Ok) {
			s = write_aux_data(builder, opts.aux_data);
		}
#if LICOM_ENABLE_TIMING
		std::optional<std::uint32_t> ts = opts.timestamp_us;
		if (!ts && opts.delivery_deadline) {
			ts = now_us();
		}
		if (s == Status::Ok) {
			s = write_timestamp(builder, ts);
		}
		if (s == Status::Ok) {
			s = write_timing(builder, types::TimingType::delivery_deadline(),
			                 opts.delivery_deadline);
		}
		if (s == Status::Ok) {
			s = write_timing(builder, types::TimingType::validity(), opts.validity);
		}
#endif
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
		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		s = finish_tx_message(builder, sec_ctx,
		                      helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                      datagram);
		if (s != Status::Ok) {
			return s;
		}
#else
		datagram = builder.written();
#endif
		s = check_tx(s, datagram.size(), dest_id);
		if (s != Status::Ok)
			return s;
		return LICOM_DIAG_TX(transport_.send_unicast(dest_addr, datagram, opts.prio));
	}

	Status Node::publish(types::TopicId topic, helpers::Span<const std::uint8_t> payload,
	                     const PublishOptions& options) {
		PublishOptions opts = options;
#if LICOM_ENABLE_TIMING
		if (!opts.timestamp_us && opts.delivery_deadline) {
			opts.timestamp_us = now_us();
		}
#endif
		auto send_pub_unicast = [&](types::NodeId dest_id,
		                            const state::LinkAddress& addr) -> Status {
			wire::MessageBuilder builder(
				helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
			const wire::CommonHeader hdr = make_header(dest_id, opts.prio);
			wire::PublishSection pub{};
			pub.topic_id = topic;
			pub.payload = payload;

#if LICOM_ENABLE_SECURITY
			TxSecurityContext sec_ctx{};
			Status s = begin_tx_message(builder, hdr, dest_id, opts.key_id, sec_ctx);
#else
			Status s = builder.write_header(hdr);
#endif
			if (s == Status::Ok) {
				s = write_aux_data(builder, opts.aux_data);
			}
#if LICOM_ENABLE_TIMING
			if (s == Status::Ok) {
				s = write_publish_timing(builder, opts);
			}
#endif
			if (s == Status::Ok) {
				s = builder.write_section(pub);
			}
			helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
			if (s == Status::Ok) {
				s = finish_tx_message(builder, sec_ctx,
				                      helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
				                      datagram);
			}
#else
			datagram = builder.written();
#endif
			s = check_tx(s, datagram.size(), dest_id);
			if (s == Status::Ok) {
				s = LICOM_DIAG_TX(transport_.send_unicast(addr, datagram, opts.prio));
			}
			return s;
		};

#if LICOM_ENABLE_SUBSCRIBER_TRACKING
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

		if (state_.subscribers.subscriber_count(topic) == 1u &&
		    cfg_.allow_unicast_publish_to_single_subscriber) {
			const types::NodeId sub_id = state_.subscribers.first_subscriber(topic);
			const state::PeerEntry* peer = state_.peers.find(sub_id);
			if (peer != nullptr) {
				return send_pub_unicast(sub_id, peer->addr);
			}
		}
#endif
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
		wire::PublishSection pub{};
		pub.topic_id = topic;
		pub.payload = payload;

#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		Status status =
			begin_tx_message(builder, hdr, types::NodeId::broadcast(), opts.key_id, sec_ctx);
#else
		Status status = builder.write_header(hdr);
#endif
		if (status == Status::Ok) {
			status = write_aux_data(builder, opts.aux_data);
		}
#if LICOM_ENABLE_TIMING
		if (status == Status::Ok) {
			status = write_publish_timing(builder, opts);
		}
#endif
		if (status == Status::Ok) {
			status = builder.write_section(pub);
		}
		if (status != Status::Ok) {
			return status;
		}

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		status = finish_tx_message(builder, sec_ctx,
		                           helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                           datagram);
		if (status != Status::Ok) {
			return status;
		}
#else
		datagram = builder.written();
#endif

		status = check_tx(status, datagram.size(), types::NodeId::broadcast());
		if (status != Status::Ok)
			return status;
		return LICOM_DIAG_TX(transport_.send_topic(topic, datagram, opts.prio));
	}

	Status Node::publish_multiple(helpers::Span<const types::PublishItem> items,
	                              const PublishOptions& options) {
		PublishOptions opts = options;
#if LICOM_ENABLE_TIMING
		if (!opts.timestamp_us && opts.delivery_deadline) {
			opts.timestamp_us = now_us();
		}
#endif
		if (items.empty()) {
			return Status::BadValue;
		}
		Status last_status = Status::Ok;

#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		if (cfg_.always_unicast_publish) {
			for (std::size_t i = 0u; i < items.size(); ++i) {
				const Status s = publish(items[i].topic, items[i].payload, opts);
				if (s != Status::Ok) {
					last_status = s;
				}
			}
			return last_status;
		}
#endif

		constexpr std::size_t kPublishOverhead = 5u;
		constexpr std::size_t kExtOverhead = 4u;
		std::size_t mod_size = opts.aux_data.empty() ? 0u : (kExtOverhead + opts.aux_data.size());
#if LICOM_ENABLE_TIMING
		constexpr std::size_t kTimingSize = 5u;
		mod_size += kTimingSize * (static_cast<std::size_t>(opts.timestamp_us.has_value()) +
		                           static_cast<std::size_t>(opts.delivery_deadline.has_value()) +
		                           static_cast<std::size_t>(opts.update_deadline.has_value()) +
		                           static_cast<std::size_t>(opts.validity.has_value()));
#endif
		const std::size_t cap = effective_tx_cap();
		std::size_t idx = 0u;

		while (idx < items.size()) {
#if LICOM_ENABLE_SECURITY
			TxSecurityContext sec_ctx{};
			const Status prep =
				prepare_tx_security(types::NodeId::broadcast(), opts.key_id, sec_ctx);
			if (prep != Status::Ok) {
				return prep;
			}
			const std::size_t tag_len = sec_ctx.active ? sec_ctx.suite.tag_length() : 0u;
			const std::size_t body_cap = (cap > tag_len) ? (cap - tag_len) : 0u;
			wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), body_cap));
			const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
			Status status = builder.write_header(hdr);
			if (status == Status::Ok && sec_ctx.active) {
				wire::SecuritySection sec{};
				sec.suite = sec_ctx.suite;
				sec.key_id = sec_ctx.key_id;
				sec.crypto_seq = sec_ctx.crypto_seq;
				status = builder.write_security(sec);
			}
#else
			const std::size_t body_cap = cap;
			wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), body_cap));
			const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
			Status status = builder.write_header(hdr);
#endif
			if (status != Status::Ok) {
				return status;
			}

			std::size_t sections_in_frame = 0u;
			while (idx < items.size() && builder.written().size() + mod_size + kPublishOverhead +
			                                     items[idx].payload.size() <=
			                                 body_cap) {
				status = write_aux_data(builder, opts.aux_data);
				if (status != Status::Ok) {
					return status;
				}
#if LICOM_ENABLE_TIMING
				status = write_publish_timing(builder, opts);
				if (status != Status::Ok) {
					return status;
				}
#endif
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

			if (sections_in_frame == 0u) {
				last_status = Status::BufferFull;
				++idx;
				continue;
			}

			helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
			status = finish_tx_message(builder, sec_ctx,
			                           helpers::Span<std::uint8_t>(tx_buf_.data(), cap), datagram);
			if (status != Status::Ok) {
				return status;
			}
#else
			datagram = builder.written();
#endif
			status = LICOM_DIAG_TX(transport_.send_broadcast(datagram, opts.prio));
			if (status != Status::Ok) {
				last_status = status;
			}
		}
		return last_status;
	}

	Status Node::subscribe_topics(const ControlOptions& opts) {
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
			helpers::Span<const types::TopicId>(topics.data(), topic_handlers_.size()), opts);
	}

	void Node::dispatch_publish(types::NodeId sender, const wire::PublishSection& pub,
	                            const state::SectionModifiers& modifiers) {
		if (!state_.subscriptions.contains(pub.topic_id)) {
			return;
		}
		const state::TopicEntry* entry = find_topic_entry(pub.topic_id);

		// Arm everything before any callback, so that unsubscribing from one clears it all.
		bool local_missed = false;
		if (entry != nullptr) {
			local_missed = watch_local_deadline(*entry, sender);
		}
#if LICOM_ENABLE_TIMING
		if (watch_update_deadline(sender, pub.topic_id, modifiers)) {
			report_update_miss(pub.topic_id, sender);
		}
#endif
		if (local_missed && entry->on_violation != nullptr) {
			entry->on_violation(pub.topic_id, sender, state::DeadlineViolation::Local,
			                    entry->user_ctx);
		}

		if (entry != nullptr && entry->handler != nullptr) {
			const PublishRxContext ctx{ pub.topic_id, sender, modifiers, entry->user_ctx };
			entry->handler(pub.payload, ctx);
			return;
		}
		if (on_publish_ != nullptr) {
			const PublishRxContext ctx{ pub.topic_id, sender, modifiers, on_publish_ctx_ };
			on_publish_(pub.payload, ctx);
		}
	}

	const state::TopicEntry* Node::find_topic_entry(types::TopicId topic) const {
		for (std::size_t i = 0u; i < topic_handlers_.size(); ++i) {
			if (topic_handlers_[i].id == topic) {
				return &topic_handlers_[i];
			}
		}
		return nullptr;
	}

	bool Node::watch_local_deadline(const state::TopicEntry& entry, types::NodeId sender) {
		const auto i = static_cast<std::size_t>(&entry - &topic_handlers_[0]);
		if (entry.local_deadline_ms == 0u || i >= local_watches_.size()) {
			return false;
		}
		LocalWatch& w = local_watches_[i];
		const std::uint32_t now_ms = rx_ms_;
		const bool missed = w.armed && time_reached(now_ms, w.due_ms + 1u); // Before tick() saw it.
		const std::uint32_t interval =
			entry.local_deadline_ms > 0x7FFFFFFFu ? 0x7FFFFFFFu : entry.local_deadline_ms;
		w = LocalWatch{ true, sender, now_ms + interval };
		return missed;
	}

	void Node::expire_local_watches(std::uint32_t now_ms) {
		for (std::size_t i = 0u; i < local_watches_.size() && i < topic_handlers_.size(); ++i) {
			LocalWatch& w = local_watches_[i];
			if (!w.armed || !time_reached(now_ms, w.due_ms + 1u)) {
				continue;
			}
			w.armed = false; // Report once; the next sample re-arms.
			const state::TopicEntry& entry = topic_handlers_[i];
			if (entry.on_violation != nullptr) {
				entry.on_violation(entry.id, w.sender, state::DeadlineViolation::Local,
				                   entry.user_ctx);
			}
		}
	}

	void Node::clear_local_watch(types::TopicId topic) {
		for (std::size_t i = 0u; i < local_watches_.size() && i < topic_handlers_.size(); ++i) {
			if (topic_handlers_[i].id == topic) {
				local_watches_[i].armed = false;
			}
		}
	}

	Status Node::subscribe(types::TopicId topic, const ControlOptions& opts) {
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
		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
		wire::SubscribeSection sub{};
		sub.unsubscribe = false;
		sub.topic_id = topic;

#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		Status status =
			begin_tx_message(builder, hdr, types::NodeId::broadcast(), opts.key_id, sec_ctx);
#else
		Status status = builder.write_header(hdr);
#endif
		if (status == Status::Ok) {
			status = write_aux_data(builder, opts.aux_data);
		}
		if (status == Status::Ok) {
			status = builder.write_section(sub);
		}
		if (status != Status::Ok) {
			return status;
		}

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		status = finish_tx_message(builder, sec_ctx,
		                           helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                           datagram);
		if (status != Status::Ok) {
			return status;
		}
#else
		datagram = builder.written();
#endif

		return LICOM_DIAG_TX(transport_.send_broadcast(datagram, opts.prio));
	}

	Status Node::subscribe_multiple(helpers::Span<const types::TopicId> topics,
	                                const ControlOptions& opts) {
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

		std::size_t idx = 0u;
		bool sent_any_frame = false;
		constexpr std::size_t kSubscribeSize = 3u;
		constexpr std::size_t kExtOverhead = 4u;
		const std::size_t mod_size =
			opts.aux_data.empty() ? 0u : (kExtOverhead + opts.aux_data.size());
		const std::size_t cap = effective_tx_cap();

		while (idx < topics.size()) {
#if LICOM_ENABLE_SECURITY
			TxSecurityContext sec_ctx{};
			const Status prep =
				prepare_tx_security(types::NodeId::broadcast(), opts.key_id, sec_ctx);
			if (prep != Status::Ok) {
				if (!sent_any_frame) {
					rollback();
				}
				return prep;
			}
			const std::size_t tag_len = sec_ctx.active ? sec_ctx.suite.tag_length() : 0u;
			const std::size_t body_cap = (cap > tag_len) ? (cap - tag_len) : 0u;
			wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), body_cap));
			const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
			Status status = builder.write_header(hdr);
			if (status == Status::Ok && sec_ctx.active) {
				wire::SecuritySection sec{};
				sec.suite = sec_ctx.suite;
				sec.key_id = sec_ctx.key_id;
				sec.crypto_seq = sec_ctx.crypto_seq;
				status = builder.write_security(sec);
			}
#else
			const std::size_t body_cap = cap;
			wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), body_cap));
			const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
			Status status = builder.write_header(hdr);
#endif
			if (status != Status::Ok) {
				if (!sent_any_frame) {
					rollback();
				}
				return status;
			}

			std::size_t sections_in_frame = 0u;
			while (idx < topics.size() &&
			       builder.written().size() + mod_size + kSubscribeSize <= body_cap) {
				if (write_aux_data(builder, opts.aux_data) != Status::Ok) {
					break;
				}
				wire::SubscribeSection sub{};
				sub.unsubscribe = false;
				sub.topic_id = topics[idx];
				if (builder.write_section(sub) != Status::Ok) {
					break;
				}
				++sections_in_frame;
				++idx;
			}

			if (sections_in_frame == 0u) {
				if (!sent_any_frame) {
					rollback();
				}
				return Status::BufferFull;
			}

			helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
			status = finish_tx_message(builder, sec_ctx,
			                           helpers::Span<std::uint8_t>(tx_buf_.data(), cap), datagram);
			if (status != Status::Ok) {
				if (!sent_any_frame) {
					rollback();
				}
				return status;
			}
#else
			datagram = builder.written();
#endif

			const Status tx_status = LICOM_DIAG_TX(transport_.send_broadcast(datagram, opts.prio));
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

	Status Node::unsubscribe(types::TopicId topic, const ControlOptions& opts) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
		wire::SubscribeSection sub{};
		sub.unsubscribe = true;
		sub.topic_id = topic;

#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		Status status =
			begin_tx_message(builder, hdr, types::NodeId::broadcast(), opts.key_id, sec_ctx);
#else
		Status status = builder.write_header(hdr);
#endif
		if (status == Status::Ok) {
			status = write_aux_data(builder, opts.aux_data);
		}
		if (status == Status::Ok) {
			status = builder.write_section(sub);
		}
		if (status != Status::Ok) {
			return status;
		}

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		status = finish_tx_message(builder, sec_ctx,
		                           helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                           datagram);
		if (status != Status::Ok) {
			return status;
		}
#else
		datagram = builder.written();
#endif

		const Status tx_status = LICOM_DIAG_TX(transport_.send_broadcast(datagram, opts.prio));
		(void) transport_.leave_topic(topic);
		(void) state_.subscriptions.remove(topic);
		clear_local_watch(topic);
#if LICOM_ENABLE_TIMING
		clear_update_watches_for_topic(topic);
#endif
		return tx_status;
	}

	Status Node::unsubscribe_multiple(helpers::Span<const types::TopicId> topics,
	                                  const ControlOptions& opts) {
		if (topics.empty()) {
			return Status::BadValue;
		}

		std::size_t idx = 0u;
		Status last_tx_status = Status::Ok;
		constexpr std::size_t kSubscribeSize = 3u;
		constexpr std::size_t kExtOverhead = 4u;
		const std::size_t mod_size =
			opts.aux_data.empty() ? 0u : (kExtOverhead + opts.aux_data.size());
		const std::size_t cap = effective_tx_cap();

		while (idx < topics.size()) {
#if LICOM_ENABLE_SECURITY
			TxSecurityContext sec_ctx{};
			const Status prep =
				prepare_tx_security(types::NodeId::broadcast(), opts.key_id, sec_ctx);
			if (prep != Status::Ok) {
				return prep;
			}
			const std::size_t tag_len = sec_ctx.active ? sec_ctx.suite.tag_length() : 0u;
			const std::size_t body_cap = (cap > tag_len) ? (cap - tag_len) : 0u;
			wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), body_cap));
			const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
			Status status = builder.write_header(hdr);
			if (status == Status::Ok && sec_ctx.active) {
				wire::SecuritySection sec{};
				sec.suite = sec_ctx.suite;
				sec.key_id = sec_ctx.key_id;
				sec.crypto_seq = sec_ctx.crypto_seq;
				status = builder.write_security(sec);
			}
#else
			const std::size_t body_cap = cap;
			wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), body_cap));
			const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
			Status status = builder.write_header(hdr);
#endif
			if (status != Status::Ok) {
				return status;
			}

			std::size_t sections_in_frame = 0u;
			while (idx < topics.size() &&
			       builder.written().size() + mod_size + kSubscribeSize <= body_cap) {
				if (write_aux_data(builder, opts.aux_data) != Status::Ok) {
					break;
				}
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

			helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
			status = finish_tx_message(builder, sec_ctx,
			                           helpers::Span<std::uint8_t>(tx_buf_.data(), cap), datagram);
			if (status != Status::Ok) {
				return status;
			}
#else
			datagram = builder.written();
#endif

			const Status tx_status = LICOM_DIAG_TX(transport_.send_broadcast(datagram, opts.prio));
			if (tx_status != Status::Ok) {
				last_tx_status = tx_status;
				break;
			}
		}

		for (std::size_t i = 0u; i < topics.size(); ++i) {
			(void) transport_.leave_topic(topics[i]);
			(void) state_.subscriptions.remove(topics[i]);
			clear_local_watch(topics[i]);
#if LICOM_ENABLE_TIMING
			clear_update_watches_for_topic(topics[i]);
#endif
		}

		return last_tx_status;
	}

	Status Node::advertise(std::uint16_t ttl_s, const ControlOptions& opts) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));

		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
		wire::AdvertisementSection adv{};
		adv.ttl_in_seconds = true;
		adv.ttl = ttl_s;
		adv.capabilities = state_.self_caps;
		adv.payload = state_.self_hw_id.view();

#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		Status status =
			begin_tx_message(builder, hdr, types::NodeId::broadcast(), opts.key_id, sec_ctx);
#else
		Status status = builder.write_header(hdr);
#endif
		if (status == Status::Ok) {
			status = write_aux_data(builder, opts.aux_data);
		}
		if (status == Status::Ok) {
			status = builder.write_section(adv);
		}
		if (status != Status::Ok) {
			return status;
		}

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		status = finish_tx_message(builder, sec_ctx,
		                           helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                           datagram);
		if (status != Status::Ok) {
			return status;
		}
#else
		datagram = builder.written();
#endif

		return LICOM_DIAG_TX(transport_.send_broadcast(datagram, opts.prio));
	}

	Status Node::solicit(types::NodeId target_id, const ControlOptions& opts) {
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(types::NodeId::broadcast(), opts.prio);
		wire::SolicitationSection sol{};
		sol.probe = false;
		sol.target_id = target_id;

#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		Status status =
			begin_tx_message(builder, hdr, types::NodeId::broadcast(), opts.key_id, sec_ctx);
#else
		Status status = builder.write_header(hdr);
#endif
		if (status == Status::Ok) {
			status = write_aux_data(builder, opts.aux_data);
		}
		if (status == Status::Ok) {
			status = builder.write_section(sol);
		}
		if (status != Status::Ok) {
			return status;
		}

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		status = finish_tx_message(builder, sec_ctx,
		                           helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                           datagram);
		if (status != Status::Ok) {
			return status;
		}
#else
		datagram = builder.written();
#endif

		return LICOM_DIAG_TX(transport_.send_broadcast(datagram, opts.prio));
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
			if (insert_status == Status::NoResources || insert_status == Status::BufferFull) {
				LICOM_DIAG_INC(resource_drops);
			}
			return insert_status;
		}
		const Status tx_status = LICOM_DIAG_TX(transport_.send_unicast(dest_addr, datagram, prio));
		if (tx_status != Status::Ok) {
			(void) state_.inflight.remove(dest_id, seq);
			return tx_status;
		}
		return Status::Ok;
	}

	void Node::handle_datagram(helpers::Span<std::uint8_t> datagram,
	                           const state::LinkAddress& src) {
		if (identity_state_ == IdentityState::Halted) {
			return;
		}

		// 1. Envelope parse.
		wire::MessageView view{};
		if (wire::MessageView::parse_with_suite_tag(datagram, view) != Status::Ok) {
			LICOM_DIAG_INC(rx_dropped_invalid);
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
						if (adv.ver == config::kProtocolVersionMajor &&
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

		LICOM_DIAG_INC(rx_messages);

		// 3. Security policy + replay check + tag verify before touching peer/dup state.
#if LICOM_ENABLE_SECURITY
		CryptoReplaySlot* replay_slot = nullptr;
#if LICOM_ENABLE_KEY_PERMISSIONS
		bool has_key_perms = false;
		security::KeyPermissions key_perms = security::perms::None;
		if (verify_rx_security(datagram, view, replay_slot, has_key_perms, key_perms) !=
		    Status::Ok) {
#else
		if (verify_rx_security(datagram, view, replay_slot) != Status::Ok) {
#endif
			LICOM_DIAG_INC(rx_dropped_invalid);
			if (!view.header.destination.is_broadcast() && !view.header.sender.is_broadcast()) {
				send_nack(view.header.sender, src, view.header.sequence,
				          types::NackReason::security(), view.header.priority);
			}
			return;
		}
		(void) replay_slot;
#else
		if (view.has_security) {
			LICOM_DIAG_INC(rx_dropped_invalid);
			if (!view.header.destination.is_broadcast() && !view.header.sender.is_broadcast()) {
				send_nack(view.header.sender, src, view.header.sequence,
				          types::NackReason::unsupported(), view.header.priority);
			}
			return;
		}
#endif

		[[maybe_unused]] const bool reliable = view.header.ack_requested &&
		                                       !view.header.destination.is_broadcast() &&
		                                       !view.header.sender.is_broadcast();

#if LICOM_RX_QUEUE_SLOTS > 0
		// A copy of a message still waiting is ignored: it must not be ACKed yet, because
		// dispatch may still NACK it. Unassigned senders (0xFFFF) share sequence numbers.
		if (!view.header.sender.is_broadcast() &&
		    rx_queue_.contains(view.header.sender, view.header.sequence, view.header.epoch)) {
			return;
		}
#endif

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
#if LICOM_RX_QUEUE_SLOTS > 0
				rx_queue_.purge(view.header.sender);
#endif
#if LICOM_ENABLE_SECURITY
				clear_crypto_replay_for(view.header.sender, view.header.epoch);
#endif
			}

			const auto win_res = peer->dup_window.check(view.header.sequence);
			if (win_res == state::WindowResult::Duplicate) {
				LICOM_DIAG_INC(duplicates_suppressed);
				if (view.header.ack_requested && !view.header.destination.is_broadcast() &&
				    !view.header.sender.is_broadcast()) {
#if LICOM_ENABLE_TIMING
					if (was_timing_nacked(view.header)) {
						send_nack(view.header.sender, src, view.header.sequence,
						          types::NackReason::timing(), view.header.priority);
						return;
					}
#endif
					send_ack(view.header.sender, src, view.header.sequence, view.header.priority);
				}
				return;
			}
			if (win_res == state::WindowResult::TooOld) {
				LICOM_DIAG_INC(duplicates_suppressed);
				return;
			}
		}

		// 6. Section validation in wire order; drop whole message and NACK unicast on error.
		bool has_control = false;
		bool has_other = false;
		bool departure = false;
		{
			auto reject = [&](types::NackReason reason) {
				if (!view.header.destination.is_broadcast() && !view.header.sender.is_broadcast()) {
					send_nack(view.header.sender, src, view.header.sequence, reason,
					          view.header.priority);
				}
			};
			wire::SectionIterator it(view.sections);
			wire::ParsedSection section{};
			state::SectionModifiers scope{};
#if LICOM_ENABLE_TIMING
			bool dangling_timing = false;
#endif
			while (!it.done()) {
				const Status sec_status = it.next(section);
				if (sec_status != Status::Ok) {
					LICOM_DIAG_INC(rx_dropped_invalid);
					types::NackReason reason = types::to_nack_reason(sec_status);
					if (reason == types::NackReason::unspecified()) {
						reason = types::NackReason::malformed();
					}
					reject(reason);
					return;
				}

				if (section.type == wire::SectionType::Extension) {
					const auto& ext = section.data.extension;
					if (ext.critical && !helpers::is_extension_supported(ext.vend, ext.etype)) {
						reject(types::NackReason::unsupported());
						return;
					}
					// A critical modifier must not be silently dropped for lack of slots.
					if (helpers::classify_extension(ext.vend, ext.etype) ==
					        helpers::ExtensionKind::Modifier &&
					    !scope.add_extension(ext) && ext.critical) {
						reject(types::NackReason::no_resources());
						return;
					}
				}
				else if (section.type == wire::SectionType::Timing) {
#if LICOM_ENABLE_TIMING
					const auto& timing = section.data.timing;
					if (timing.ttype.raw() > types::TimingType::validity().raw()) {
						reject(types::NackReason::bad_value());
						return;
					}
					scope.apply_timing(timing);
					dangling_timing = true;
#else
					if (view.header.ack_requested) {
						reject(types::NackReason::unsupported());
						return;
					}
#endif
				}
				else {
#if LICOM_ENABLE_TIMING
					dangling_timing = false;
					if (scope.has_modifier(types::TimingType::delivery_deadline()) &&
					    !scope.has_modifier(types::TimingType::timestamp())) {
						reject(types::NackReason::malformed());
						return;
					}
#endif
					scope.reset();
				}

				switch (section.type) {
					case wire::SectionType::Advertisement:
						departure = departure || (section.data.advertisement.ttl == 0u &&
						                          section.data.advertisement.ver ==
						                              config::kProtocolVersionMajor);
						has_control = true;
						break;
					case wire::SectionType::Ack:
					case wire::SectionType::Solicitation:
						has_control = true;
						break;
					case wire::SectionType::Extension:
					case wire::SectionType::Timing:
						break;
					default:
						has_other = true;
						break;
				}
			}

#if LICOM_ENABLE_TIMING
			if (dangling_timing) {
				reject(types::NackReason::malformed());
				return;
			}
#endif
		}

		if (peer != nullptr && peer->addr != src) {
			peer->addr = src;
		}

		const bool has_adv = sections_contain_advertisement(view.sections);
		if (peer_restarted) {
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
			state_.subscribers.remove_peer(view.header.sender);
#endif
#if LICOM_ENABLE_TIMING
			clear_update_watches_for(view.header.sender);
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

#if LICOM_RX_QUEUE_SLOTS > 0
		// A departing peer's waiting messages are dispatched first, in arrival order, so that
		// its last words are not lost and nothing runs for it after it has been removed.
		if (departure && !view.header.sender.is_broadcast()) {
			while (RxQueueType::Slot* queued = rx_queue_.take_oldest_from(view.header.sender)) {
				dispatch_slot(*queued);
			}
		}
		if (identity_state_ == IdentityState::Halted) {
			return;
		}

		const bool immediate = config::kRxImmediateControl && has_control && !has_other;
		if (!immediate && filling_ != nullptr) {
			filling_->meta.sender = view.header.sender;
			filling_->meta.seq = view.header.sequence;
			filling_->meta.epoch = view.header.epoch;
#if LICOM_ENABLE_KEY_PERMISSIONS
			filling_->meta.has_key_perms = has_key_perms;
			filling_->meta.key_perms = key_perms;
#endif
			if (!rx_queue_.commit(*filling_, view.header.priority.local_index(), reliable)) {
				LICOM_DIAG_INC(resource_drops);
				// Not marked as seen, so that a retransmission can still be accepted.
				if (reliable) {
					send_nack(view.header.sender, src, view.header.sequence,
					          types::NackReason::no_resources(), view.header.priority);
				}
				return;
			}
			mark_seen(view.header);
			return;
		}
#else
		(void) has_control;
		(void) has_other;
		(void) departure;
#endif

		mark_seen(view.header);
#if LICOM_ENABLE_KEY_PERMISSIONS
		rx_has_key_perms_ = has_key_perms;
		rx_key_perms_ = key_perms;
#endif
#if LICOM_RX_QUEUE_SLOTS > 0
		if (filling_ != nullptr) {
			dispatch_message(view, src, filling_->meta.rx_time_us, filling_->meta.rx_ms);
		}
#elif LICOM_ENABLE_TIMING
		dispatch_message(view, src, now_us(), clock_.now_ms());
#else
		dispatch_message(view, src, 0u, clock_.now_ms());
#endif
	}

	void Node::mark_seen(const wire::CommonHeader& header) {
		// Looked up again: callbacks run since the first lookup may have changed the table.
		state::PeerEntry* peer =
			header.sender.is_broadcast() ? nullptr : state_.peers.find(header.sender);
		if (peer != nullptr && peer->epoch == header.epoch) {
			(void) peer->dup_window.accept(header.sequence);
		}
	}

	void Node::dispatch_message(const wire::MessageView& view, const state::LinkAddress& src,
	                            std::uint32_t rx_time_us, std::uint32_t rx_ms) {
		rx_ms_ = rx_ms;
		[[maybe_unused]] const bool reliable = view.header.ack_requested &&
		                                       !view.header.destination.is_broadcast() &&
		                                       !view.header.sender.is_broadcast();
#if LICOM_ENABLE_TIMING
		rx_time_us_ = rx_time_us;
		delivery_us_ = now_us();

		// DELIVERY_DEADLINE covers the wait in the queue, so it is judged now.
		bool late = false;
		{
			state::SectionModifiers scope{};
			wire::SectionIterator scan(view.sections);
			wire::ParsedSection scanned{};
			while (!scan.done()) {
				if (scan.next(scanned) != Status::Ok) {
					return;
				}
				if (scanned.type == wire::SectionType::Timing) {
					scope.apply_timing(scanned.data.timing);
				}
				else if (scanned.type != wire::SectionType::Extension) {
					late = late || misses_delivery_deadline(scope);
					scope.reset();
				}
			}
		}
#else
		(void) rx_time_us;
#endif

		piggybacked_ack_sent_ = false;
#if LICOM_ENABLE_TIMING
		// NACK before dispatching the earlier sections, so that none of them can ACK the message.
		if (late && reliable) {
			remember_timing_nack(view.header);
			send_nack(view.header.sender, src, view.header.sequence, types::NackReason::timing(),
			          view.header.priority);
			piggybacked_ack_sent_ = true; // Suppresses every ACK for this message.
		}
#endif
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
				pending.apply_timing(section.data.timing);
#endif
				continue;
			}
#if LICOM_ENABLE_TIMING
			// A late section drops itself and everything after it.
			if (misses_delivery_deadline(pending)) {
				break;
			}
			pending.clock_ = &clock_;
			const std::optional<std::uint32_t> ts = pending.timestamp_us();
			pending.validity_start_us_ = (ts && cfg_.clock_synchronized) ? *ts : rx_time_us_;
#endif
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
				const ControlRxContext ctx{
					section.type,
					header.sender,
					modifiers,
					on_control_modifiers_ctx_,
				};
				on_control_modifiers_(ctx);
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
		LICOM_DIAG_INC(nacks_received);
		if (state_.inflight.find(header.sender, ack.seq) == nullptr ||
		    state::is_transient_nack(ack.reason)) {
			return;
		}

		(void) state_.inflight.remove(header.sender, ack.seq);
		fail_request_by_seq(header.sender, ack.seq, ack.reason);
		if (on_delivery_failure_ != nullptr) {
			on_delivery_failure_(ack.reason, header.sender, ack.seq, on_delivery_failure_ctx_);
		}
	}

void Node::handle_subscribe(const wire::CommonHeader& header, const state::LinkAddress& src,
	                            const wire::SubscribeSection& sub) {
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		if (header.sender.is_broadcast()) {
			return;
		}
		const bool is_unicast = !header.destination.is_broadcast();

#if LICOM_ENABLE_KEY_PERMISSIONS
		if (!is_authorized(rx_has_key_perms_, rx_key_perms_, security::perms::Subscribe)) {
			if (is_unicast) {
				send_nack(header.sender, src, header.sequence, types::NackReason::unauthorized(),
				          header.priority);
			}
			return;
		}
#endif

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
			                          ControlOptions{ prio });
		}
	}

	void Node::handle_advertisement(const wire::CommonHeader& header, const state::LinkAddress& src,
	                                const wire::AdvertisementSection& adv) {
		if (adv.ver != config::kProtocolVersionMajor) {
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
#if LICOM_RX_QUEUE_SLOTS > 0
				rx_queue_.clear();
#endif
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
#if LICOM_RX_QUEUE_SLOTS > 0
						rx_queue_.clear();
#endif
						if (on_node_failure_ != nullptr) {
							on_node_failure_(NodeFailure::IdCollision, on_node_failure_ctx_);
						}
					}
					else {
						state_.self_id = types::NodeId::solicitation();
						state_.inflight.clear();
#if LICOM_RX_QUEUE_SLOTS > 0
						rx_queue_.clear();
#endif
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
#if LICOM_RX_QUEUE_SLOTS > 0
				rx_queue_.purge(header.sender);
#endif
#if LICOM_ENABLE_SECURITY
				clear_crypto_replay_for(header.sender);
#endif
				fail_requests_for(header.sender);
#if LICOM_ENABLE_TIMING
				clear_update_watches_for(header.sender);
#endif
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
				if (req.endpoint_id.raw() <= services::kDiagResetEndpointId) {
					const auto builtins = make_builtin_diag_table(this);
					dispatch_endpoints(
						header, src, req,
						helpers::Span<const state::EndpointEntry>(builtins.data(), builtins.size()),
						modifiers);
					if (pending_diag_reset_) {
						pending_diag_reset_ = false;
						cfg_.diag.reset_cb(cfg_.diag.user_ctx);
					}
				}
				else {
					dispatch_endpoints(header, src, req, diag_endpoints_, modifiers);
				}
				break;
#endif
#if LICOM_ENABLE_LEASE
			case 4u: // LEASE
				dispatch_endpoints(header, src, req, lease_endpoints_, modifiers);
				break;
#endif
#if LICOM_ENABLE_OTA
			case 5u: // OTA
				if (req.endpoint_id.raw() <= services::kOtaAbortEndpointId) {
					const auto builtins = make_builtin_ota_table(this);
					dispatch_endpoints(
						header, src, req,
						helpers::Span<const state::EndpointEntry>(builtins.data(), builtins.size()),
						modifiers);
				}
				else {
					dispatch_endpoints(header, src, req, ota_endpoints_, modifiers);
				}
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

#if LICOM_ENABLE_KEY_PERMISSIONS
		if (!is_authorized(rx_has_key_perms_, rx_key_perms_, builtin_perm_for_request(req),
		                   match->required_app_perms)) {
			send_nack(header.sender, src, header.sequence, types::NackReason::unauthorized(),
			          header.priority);
			return;
		}
#endif

		if (active_server_requests_ >= config::kMaxServerConcurrency) {
			send_nack(header.sender, src, header.sequence, types::NackReason::busy(),
			          header.priority);
			return;
		}

		if (match->ack_before_dispatch && header.ack_requested && !piggybacked_ack_sent_ &&
		    !header.destination.is_broadcast() && !header.sender.is_broadcast()) {
			send_ack(header.sender, src, header.sequence, header.priority);
			piggybacked_ack_sent_ = true;
		}

		const std::optional<types::SequenceNumber> piggyback =
			(header.ack_requested && !piggybacked_ack_sent_)
				? std::optional<types::SequenceNumber>(header.sequence)
				: std::nullopt;

		// common header 8, RESPONSE header 5, ACK 4
		std::size_t overhead = 8u + 5u + (piggyback.has_value() ? 4u : 0u);
		const std::size_t limit = effective_max_rx(header.sender);
		const std::size_t room = limit > overhead ? limit - overhead : 0u;

		++active_server_requests_;
		std::array<std::uint8_t, LICOM_MAX_MESSAGE> resp_buf{};
		std::size_t resp_len = 0u;
		state::SectionModifiers handler_modifiers = modifiers;
#if LICOM_ENABLE_TIMING
		handler_modifiers.handler_start_us_ = now_us();
#endif
		ResponseOptions resp_opts{};
		resp_opts.prio = header.priority;

		RequestRxContext ctx{
			header.sender,
			handler_modifiers,
			resp_opts,
			match->user_ctx,
		};
		types::ResponseStatus resp_status = match->handler(
			req.payload, helpers::Span<std::uint8_t>(resp_buf.data(), room), resp_len, ctx);
		--active_server_requests_;
		// Clamp if the user makes a mistake and returns a length larger than the buffer.
		resp_len = std::min(resp_len, resp_buf.size());

		if (response(header.sender, src, req.srv, req.tx_id, resp_status,
		             helpers::Span<const std::uint8_t>(resp_buf.data(), resp_len), piggyback,
		             resp_opts) == Status::Ok &&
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
		void* user_ctx = entry->user_ctx;
		(void) state_.inflight.remove(header.sender, entry->seq);
		(void) state_.requests.remove(header.sender, resp.tx_id.raw());
		if (cb != nullptr) {
			ResponseRxContext ctx{ header.sender, resp.srv, resp.tx_id, modifiers, user_ctx };
			cb(resp.status, resp.payload, ctx);
		}
	}

#if LICOM_ENABLE_DIAG
	template <std::uint16_t EndpointId>
	types::ResponseStatus Node::diag_trampoline(helpers::Span<const std::uint8_t> payload,
	                                            helpers::Span<std::uint8_t> out_buf,
	                                            std::size_t& out_len, const RequestRxContext& ctx) {
		return static_cast<Node*>(ctx.user_ctx)
		    ->handle_diag_endpoint(types::EndpointId(EndpointId), payload, out_buf, out_len, ctx);
	}

	[[nodiscard]] std::array<state::EndpointEntry, 5u> Node::make_builtin_diag_table(Node* self) {
		return { {
			{ types::EndpointId(services::kDiagEchoEndpointId),
			  &diag_trampoline<services::kDiagEchoEndpointId>, self, false },
			{ types::EndpointId(services::kDiagStatusEndpointId),
			  &diag_trampoline<services::kDiagStatusEndpointId>, self, false },
			{ types::EndpointId(services::kDiagCountersEndpointId),
			  &diag_trampoline<services::kDiagCountersEndpointId>, self, false },
			{ types::EndpointId(services::kDiagVersionEndpointId),
			  &diag_trampoline<services::kDiagVersionEndpointId>, self, false },
			{ types::EndpointId(services::kDiagResetEndpointId),
			  &diag_trampoline<services::kDiagResetEndpointId>, self, false },
		} };
	}

	types::ResponseStatus Node::handle_diag_endpoint(types::EndpointId endpoint_id,
	                                                 helpers::Span<const std::uint8_t> req_payload,
	                                                 helpers::Span<std::uint8_t> resp_buf,
	                                                 std::size_t& resp_len,
	                                                 const RequestRxContext& /*ctx*/) {
		wire::Writer wr(resp_buf.data(), resp_buf.size());
		simpleargs::ArgsWriter w(wr);
		resp_len = 0u;

		switch (endpoint_id.raw()) {
			case services::kDiagEchoEndpointId: { // 0x0000
				if (req_payload.size() > resp_buf.size()) {
					return types::ResponseStatus::error();
				}
				if (!req_payload.empty()) {
					std::memcpy(resp_buf.data(), req_payload.data(), req_payload.size());
				}
				resp_len = req_payload.size();
				return types::ResponseStatus::ok();
			}

			case services::kDiagStatusEndpointId: { // 0x0001
				const std::uint32_t uptime_ms = clock_.now_ms() - boot_ms_;
				services::HealthState health = services::HealthState::ok();
				if (identity_state_ == IdentityState::Halted) {
					health = services::HealthState::fault();
				}
#if LICOM_ENABLE_OTA
				else if (ota_session_.active) {
					health = services::HealthState::maintenance();
				}
#endif
				else if (cfg_.diag.health_cb != nullptr) {
					health = cfg_.diag.health_cb(cfg_.diag.user_ctx);
				}
				else if (identity_state_ != IdentityState::Active) {
					health = services::HealthState::boot();
				}
				const auto peers = static_cast<std::uint16_t>(state_.peers.size());
				w.put(uptime_ms);
				w.put(health.raw());
				w.put(peers);
				if (!w.ok()) {
					return types::ResponseStatus::error();
				}
				resp_len = wr.size();
				return types::ResponseStatus::ok();
			}

			case services::kDiagCountersEndpointId: { // 0x0002
				const auto& c = diag_counters_;
				w.put(c.tx_messages);
				w.put(c.rx_messages);
				w.put(c.tx_failed);
				w.put(c.retransmissions);
				w.put(c.duplicates_suppressed);
				w.put(c.rx_dropped_invalid);
				w.put(c.request_timeouts);
				w.put(c.nacks_sent);
				w.put(c.nacks_received);
				w.put(c.resource_drops);
				if (!w.ok()) {
					return types::ResponseStatus::error();
				}
				resp_len = wr.size();
				return types::ResponseStatus::ok();
			}

			case services::kDiagVersionEndpointId: { // 0x0003
				w.put(config::kProtocolVersionMajor);
				w.put(config::kProtocolVersionMinor);
				w.put(cfg_.diag.firmware_version);
				w.put(cfg_.diag.build_hash);
				if (!w.ok()) {
					return types::ResponseStatus::error();
				}
				resp_len = wr.size();
				return types::ResponseStatus::ok();
			}

			case services::kDiagResetEndpointId: { // 0x0004
				std::uint32_t magic = 0u;
				simpleargs::ArgsReader r(req_payload);
				if (simpleargs::ArgsReader::validate(req_payload) != Status::Ok ||
				    r.read(magic) != Status::Ok || !r.at_end()) {
					return types::ResponseStatus::error();
				}
				if (magic != services::kDiagResetMagic || cfg_.diag.reset_cb == nullptr) {
					return types::ResponseStatus::error();
				}
				pending_diag_reset_ = true;
				return types::ResponseStatus::ok();
			}

			default:
				return types::ResponseStatus::error();
		}
	}
#endif

#if LICOM_ENABLE_OTA
	template <std::uint16_t EndpointId>
	types::ResponseStatus Node::ota_trampoline(helpers::Span<const std::uint8_t> payload,
	                                           helpers::Span<std::uint8_t> out_buf,
	                                           std::size_t& out_len, const RequestRxContext& ctx) {
		return static_cast<Node*>(ctx.user_ctx)
		    ->handle_ota_endpoint(types::EndpointId(EndpointId), payload, out_buf, out_len, ctx);
	}

	[[nodiscard]] std::array<state::EndpointEntry, 4u> Node::make_builtin_ota_table(Node* self) {
		return { {
			{ types::EndpointId(services::kOtaBeginEndpointId),
			  &ota_trampoline<services::kOtaBeginEndpointId>, self, true },
			{ types::EndpointId(services::kOtaChunkEndpointId),
			  &ota_trampoline<services::kOtaChunkEndpointId>, self, true },
			{ types::EndpointId(services::kOtaVerifyEndpointId),
			  &ota_trampoline<services::kOtaVerifyEndpointId>, self, true },
			{ types::EndpointId(services::kOtaAbortEndpointId),
			  &ota_trampoline<services::kOtaAbortEndpointId>, self, false },
		} };
	}

	void Node::clear_ota_session() {
		if (ota_session_.active && cfg_.ota.storage != nullptr) {
			cfg_.ota.storage->abort();
		}
		ota_session_ = OtaSessionState{};
	}

	void Node::expire_ota_session(std::uint32_t now_ms) {
		if (!ota_session_.active || cfg_.ota.session_timeout_ms == 0u) {
			return;
		}
		const std::uint32_t elapsed = now_ms - ota_session_.last_activity_ms;
		if (elapsed >= cfg_.ota.session_timeout_ms) {
			clear_ota_session();
		}
	}

	types::ResponseStatus Node::handle_ota_endpoint(types::EndpointId endpoint_id,
	                                                helpers::Span<const std::uint8_t> req_payload,
	                                                helpers::Span<std::uint8_t> resp_buf,
	                                                std::size_t& resp_len,
	                                                const RequestRxContext& ctx) {
		wire::Writer wr(resp_buf.data(), resp_buf.size());
		simpleargs::ArgsWriter w(wr);
		resp_len = 0u;

		if (simpleargs::ArgsReader::validate(req_payload) != Status::Ok) {
			return types::ResponseStatus::bad_args();
		}
		simpleargs::ArgsReader r(req_payload);

		switch (endpoint_id.raw()) {
			case services::kOtaBeginEndpointId: { // 0x0000
				std::uint32_t image_size = 0u;
				std::uint16_t requested_max_chunk = 0u;
				std::uint32_t target_version = 0u;
				helpers::Span<const std::uint8_t> digest{};
				if (r.read(image_size) != Status::Ok || r.read(requested_max_chunk) != Status::Ok ||
				    r.read(target_version) != Status::Ok || r.read_bytes(digest) != Status::Ok ||
				    !r.at_end()) {
					return types::ResponseStatus::bad_args();
				}
				if (image_size == 0u || requested_max_chunk == 0u ||
				    digest.size() > services::kOtaMaxDigestSize) {
					return types::ResponseStatus::bad_args();
				}
				if (ota_session_.active || cfg_.ota.storage == nullptr) {
					return types::ResponseStatus::error();
				}

				std::uint16_t storage_max_chunk = 0u;
				if (cfg_.ota.storage->begin(image_size, target_version, digest,
				                            storage_max_chunk) != Status::Ok) {
					return types::ResponseStatus::error();
				}

				const std::size_t rx_limit =
					(state_.self_caps.max_rx >= config::kMinMessageSize)
						? std::min<std::size_t>(state_.self_caps.max_rx, config::kMaxMessage)
						: config::kMaxMessage;
				constexpr std::size_t kOtaChunkWireOverhead = 48u;
				const std::size_t rx_chunk_cap =
					rx_limit > kOtaChunkWireOverhead ? rx_limit - kOtaChunkWireOverhead : 0u;

				std::size_t accepted =
					std::min<std::size_t>(requested_max_chunk, storage_max_chunk);
				accepted = std::min<std::size_t>(accepted, rx_chunk_cap);
				if (cfg_.ota.max_chunk_size > 0u) {
					accepted = std::min<std::size_t>(accepted, cfg_.ota.max_chunk_size);
				}
				if (accepted == 0u) {
					cfg_.ota.storage->abort();
					return types::ResponseStatus::error();
				}

				const std::uint16_t sid = next_ota_session_id_++;
				if (next_ota_session_id_ == 0u) {
					next_ota_session_id_ = 1u;
				}

				ota_session_.active = true;
				ota_session_.session_id = sid;
				ota_session_.owner = ctx.sender;
				ota_session_.image_size = image_size;
				ota_session_.target_version = target_version;
				ota_session_.accepted_max_chunk = static_cast<std::uint16_t>(accepted);
				ota_session_.expected_offset = 0u;
				ota_session_.last_activity_ms = clock_.now_ms();
				ota_session_.digest_len = digest.size();
				if (!digest.empty()) {
					std::memcpy(ota_session_.digest.data(), digest.data(), digest.size());
				}

				w.put(ota_session_.session_id);
				w.put(ota_session_.accepted_max_chunk);
				if (!w.ok()) {
					clear_ota_session();
					return types::ResponseStatus::error();
				}
				resp_len = wr.size();
				return types::ResponseStatus::ok();
			}

			case services::kOtaChunkEndpointId: { // 0x0001
				std::uint16_t session_id = 0u;
				std::uint32_t offset = 0u;
				helpers::Span<const std::uint8_t> data{};
				if (r.read(session_id) != Status::Ok || r.read(offset) != Status::Ok ||
				    r.read_bytes(data) != Status::Ok || !r.at_end()) {
					return types::ResponseStatus::bad_args();
				}
				if (!ota_session_.active || session_id != ota_session_.session_id ||
				    ctx.sender != ota_session_.owner) {
					return types::ResponseStatus::error();
				}
				if (data.size() > ota_session_.accepted_max_chunk) {
					return types::ResponseStatus::bad_args();
				}

				ota_session_.last_activity_ms = clock_.now_ms();

				if (offset == ota_session_.expected_offset) {
					if (data.size() > (ota_session_.image_size - offset)) {
						return types::ResponseStatus::bad_args();
					}
					if (!data.empty()) {
						if (cfg_.ota.storage == nullptr ||
						    cfg_.ota.storage->write_chunk(offset, data) != Status::Ok) {
							return types::ResponseStatus::error();
						}
						ota_session_.expected_offset += static_cast<std::uint32_t>(data.size());
					}
				}

				w.put(ota_session_.expected_offset);
				if (!w.ok()) {
					return types::ResponseStatus::error();
				}
				resp_len = wr.size();
				return types::ResponseStatus::ok();
			}

			case services::kOtaVerifyEndpointId: { // 0x0002
				std::uint16_t session_id = 0u;
				if (r.read(session_id) != Status::Ok || !r.at_end()) {
					return types::ResponseStatus::bad_args();
				}
				if (!ota_session_.active || session_id != ota_session_.session_id ||
				    ctx.sender != ota_session_.owner) {
					return types::ResponseStatus::error();
				}

				const helpers::Span<const std::uint8_t> expected_digest(ota_session_.digest.data(),
				                                                        ota_session_.digest_len);
				const bool ok =
					(ota_session_.expected_offset == ota_session_.image_size) &&
					(cfg_.ota.storage != nullptr) &&
					(cfg_.ota.storage->verify(expected_digest) == Status::Ok) &&
					(cfg_.ota.storage->mark_bootable(ota_session_.target_version) == Status::Ok);
				if (!ok) {
					clear_ota_session();
					return types::ResponseStatus::error();
				}
				ota_session_ = OtaSessionState{};
				return types::ResponseStatus::ok();
			}

			case services::kOtaAbortEndpointId: { // 0x0003
				std::uint16_t session_id = 0u;
				if (r.read(session_id) != Status::Ok || !r.at_end()) {
					return types::ResponseStatus::bad_args();
				}
				if (!ota_session_.active || session_id != ota_session_.session_id ||
				    ctx.sender != ota_session_.owner) {
					return types::ResponseStatus::error();
				}
				clear_ota_session();
				return types::ResponseStatus::ok();
			}

			default:
				return types::ResponseStatus::error();
		}
	}

	Status Node::start_ota_update(types::NodeId dest_id, helpers::Span<const std::uint8_t> image,
	                              std::uint32_t target_firmware_version,
	                              helpers::Span<const std::uint8_t> digest,
	                              std::uint16_t requested_max_chunk,
	                              state::ResponseCallback on_done,
	                              state::RequestFailureCallback on_fail, RequestOptions opts) {
		if (ota_client_.phase != OtaClientTransfer::Phase::Idle) {
			return Status::Busy;
		}
		if (image.empty() || digest.size() > services::kOtaMaxDigestSize) {
			return Status::BadValue;
		}
		if (opts.prio == types::Priority::default_value()) {
			opts.prio = types::Priority::lowest();
		}
		if (opts.timeout_ms == 0u) {
			opts.timeout_ms = services::kDefaultOtaRequestTimeoutMs;
		}
		if (requested_max_chunk == 0u) {
			const std::size_t cap = effective_max_rx(dest_id);
			requested_max_chunk =
				static_cast<std::uint16_t>(std::min<std::size_t>(cap > 0u ? cap : 512u, 1024u));
		}

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> arg_buf{};
		wire::Writer wire_out(arg_buf.data(), arg_buf.size());
		simpleargs::ArgsWriter writer(wire_out);
		writer.put(static_cast<std::uint32_t>(image.size()));
		writer.put(requested_max_chunk);
		writer.put(target_firmware_version);
		writer.put_bytes(digest);
		if (!writer.ok()) {
			return Status::NoResources;
		}

		ota_client_.phase = OtaClientTransfer::Phase::BeginSent;
		ota_client_.dest = dest_id;
		ota_client_.image = image;
		ota_client_.session_id = 0u;
		ota_client_.chunk_size = 0u;
		ota_client_.offset = 0u;
		ota_client_.stall_count = 0u;
		ota_client_.user_ctx = opts.user_ctx;
		ota_client_.opts = opts;
		ota_client_.opts.user_ctx = this;
		ota_client_.on_done = on_done;
		ota_client_.on_fail = on_fail;

		const Status s = send_request(
			types::ApplicationService::ota(), dest_id,
			types::EndpointId(services::kOtaBeginEndpointId),
			helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			&Node::on_ota_update_begin_resp, &Node::on_ota_update_fail, ota_client_.opts);
		if (s != Status::Ok) {
			ota_client_ = OtaClientTransfer{};
		}
		return s;
	}

	void Node::finish_ota_update_err(types::ResponseStatus status,
	                                 helpers::Span<const std::uint8_t> payload,
	                                 const ResponseRxContext& ctx) {
		const state::ResponseCallback cb = ota_client_.on_done;
		ResponseRxContext out_ctx = ctx;
		out_ctx.user_ctx = ota_client_.user_ctx;
		ota_client_ = OtaClientTransfer{};
		if (cb != nullptr) {
			cb(status, payload, out_ctx);
		}
	}

	void Node::finish_ota_update_fail(types::NackReason reason, const RequestFailureContext& ctx) {
		const state::RequestFailureCallback cb = ota_client_.on_fail;
		RequestFailureContext out_ctx = ctx;
		out_ctx.user_ctx = ota_client_.user_ctx;
		ota_client_ = OtaClientTransfer{};
		if (cb != nullptr) {
			cb(reason, out_ctx);
		}
	}

	void Node::send_next_ota_update_chunk() {
		const std::size_t remaining =
			ota_client_.image.size() - static_cast<std::size_t>(ota_client_.offset);
		const std::size_t len = std::min<std::size_t>(ota_client_.chunk_size, remaining);
		const helpers::Span<const std::uint8_t> slice(ota_client_.image.data() + ota_client_.offset,
		                                              len);

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> arg_buf{};
		wire::Writer wire_out(arg_buf.data(), arg_buf.size());
		simpleargs::ArgsWriter writer(wire_out);
		writer.put(ota_client_.session_id);
		writer.put(ota_client_.offset);
		writer.put_bytes(slice);
		if (!writer.ok()) {
			const RequestFailureContext fctx{ ota_client_.dest, types::ApplicationService::ota(),
				                              types::TransactionId(0u), ota_client_.user_ctx };
			finish_ota_update_fail(types::NackReason::too_large(), fctx);
			return;
		}

		ota_client_.phase = OtaClientTransfer::Phase::ChunkSent;
		const Status s = send_request(
			types::ApplicationService::ota(), ota_client_.dest,
			types::EndpointId(services::kOtaChunkEndpointId),
			helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			&Node::on_ota_update_chunk_resp, &Node::on_ota_update_fail, ota_client_.opts);
		if (s != Status::Ok) {
			const RequestFailureContext fctx{ ota_client_.dest, types::ApplicationService::ota(),
				                              types::TransactionId(0u), ota_client_.user_ctx };
			finish_ota_update_fail(types::NackReason::no_resources(), fctx);
		}
	}

	void Node::on_ota_update_begin_resp(types::ResponseStatus status,
	                                    helpers::Span<const std::uint8_t> payload,
	                                    const ResponseRxContext& ctx) {
		auto* self = static_cast<Node*>(ctx.user_ctx);
		if (self == nullptr || self->ota_client_.phase != OtaClientTransfer::Phase::BeginSent) {
			return;
		}
		if (status != types::ResponseStatus::ok()) {
			self->finish_ota_update_err(status, payload, ctx);
			return;
		}
		if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
			self->finish_ota_update_err(types::ResponseStatus::bad_args(), payload, ctx);
			return;
		}
		simpleargs::ArgsReader r(payload);
		std::uint16_t sid = 0u;
		std::uint16_t chunk_sz = 0u;
		if (r.read(sid) != Status::Ok || r.read(chunk_sz) != Status::Ok || !r.at_end() ||
		    chunk_sz == 0u) {
			self->finish_ota_update_err(types::ResponseStatus::bad_args(), payload, ctx);
			return;
		}
		self->ota_client_.session_id = sid;
		self->ota_client_.chunk_size = chunk_sz;
		self->ota_client_.offset = 0u;
		self->ota_client_.stall_count = 0u;
		self->send_next_ota_update_chunk();
	}

	void Node::on_ota_update_chunk_resp(types::ResponseStatus status,
	                                    helpers::Span<const std::uint8_t> payload,
	                                    const ResponseRxContext& ctx) {
		auto* self = static_cast<Node*>(ctx.user_ctx);
		if (self == nullptr || self->ota_client_.phase != OtaClientTransfer::Phase::ChunkSent) {
			return;
		}
		if (status != types::ResponseStatus::ok()) {
			self->finish_ota_update_err(status, payload, ctx);
			return;
		}
		if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
			self->finish_ota_update_err(types::ResponseStatus::bad_args(), payload, ctx);
			return;
		}
		simpleargs::ArgsReader r(payload);
		std::uint32_t next_offset = 0u;
		if (r.read(next_offset) != Status::Ok || !r.at_end()) {
			self->finish_ota_update_err(types::ResponseStatus::bad_args(), payload, ctx);
			return;
		}

		if (next_offset < self->ota_client_.image.size()) {
			if (next_offset == self->ota_client_.offset) {
				if (++self->ota_client_.stall_count >= 8u) {
					self->finish_ota_update_err(types::ResponseStatus::error(), payload, ctx);
					return;
				}
			}
			else {
				self->ota_client_.stall_count = 0u;
			}
			self->ota_client_.offset = next_offset;
			self->send_next_ota_update_chunk();
			return;
		}

		// All bytes transferred; send VERIFY.
		std::array<std::uint8_t, simpleargs::encoded_size(simpleargs::Type::u16())> arg_buf{};
		wire::Writer wire_out(arg_buf.data(), arg_buf.size());
		simpleargs::ArgsWriter writer(wire_out);
		writer.put(self->ota_client_.session_id);
		if (!writer.ok()) {
			self->finish_ota_update_err(types::ResponseStatus::error(), payload, ctx);
			return;
		}

		self->ota_client_.phase = OtaClientTransfer::Phase::VerifySent;
		const Status s = self->send_request(
			types::ApplicationService::ota(), self->ota_client_.dest,
			types::EndpointId(services::kOtaVerifyEndpointId),
			helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			&Node::on_ota_update_verify_resp, &Node::on_ota_update_fail, self->ota_client_.opts);
		if (s != Status::Ok) {
			const RequestFailureContext fctx{ self->ota_client_.dest,
				                              types::ApplicationService::ota(),
				                              types::TransactionId(0u),
				                              self->ota_client_.user_ctx };
			self->finish_ota_update_fail(types::NackReason::no_resources(), fctx);
		}
	}

	void Node::on_ota_update_verify_resp(types::ResponseStatus status,
	                                     helpers::Span<const std::uint8_t> payload,
	                                     const ResponseRxContext& ctx) {
		auto* self = static_cast<Node*>(ctx.user_ctx);
		if (self == nullptr || self->ota_client_.phase != OtaClientTransfer::Phase::VerifySent) {
			return;
		}
		self->finish_ota_update_err(status, payload, ctx);
	}

	void Node::on_ota_update_fail(types::NackReason reason, const RequestFailureContext& ctx) {
		auto* self = static_cast<Node*>(ctx.user_ctx);
		if (self == nullptr || self->ota_client_.phase == OtaClientTransfer::Phase::Idle) {
			return;
		}
		self->finish_ota_update_fail(reason, ctx);
	}
#endif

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

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		if (begin_tx_message(builder, hdr, types::NodeId::broadcast(), std::nullopt, sec_ctx) !=
		        Status::Ok ||
		    builder.write_section(sol) != Status::Ok ||
		    finish_tx_message(builder, sec_ctx,
		                      helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                      datagram) != Status::Ok) {
			return;
		}
#else
		if (builder.write_header(hdr) != Status::Ok || builder.write_section(sol) != Status::Ok) {
			return;
		}
		datagram = builder.written();
#endif
		(void) LICOM_DIAG_TX(transport_.send_broadcast(datagram, types::Priority::default_value()));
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
			RequestFailureContext ctx{ dest, types::ApplicationService(srv),
				                       types::TransactionId(tx_id), fail_ctx };
			fail_cb(reason, ctx);
		}
	}

	void Node::fail_requests_for(types::NodeId peer) {
		// Collect first, so requests made from inside a callback aren't failed too.
		std::array<types::SequenceNumber, config::kMaxRequests> seqs{};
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
		local_watches_ = {};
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

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		if (begin_tx_message(builder, hdr, dest_id, std::nullopt, sec_ctx) != Status::Ok ||
		    builder.write_section(adv) != Status::Ok ||
		    finish_tx_message(builder, sec_ctx,
		                      helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                      datagram) != Status::Ok) {
			return;
		}
#else
		if (builder.write_header(hdr) != Status::Ok || builder.write_section(adv) != Status::Ok) {
			return;
		}
		datagram = builder.written();
#endif
		if (dest_addr != nullptr && !dest_id.is_broadcast()) {
			(void) LICOM_DIAG_TX(transport_.send_unicast(*dest_addr, datagram, prio));
		}
		else {
			(void) LICOM_DIAG_TX(transport_.send_broadcast(datagram, prio));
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

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		if (begin_tx_message(builder, hdr, dest_id, std::nullopt, sec_ctx) != Status::Ok ||
		    builder.write_section(sol) != Status::Ok ||
		    finish_tx_message(builder, sec_ctx,
		                      helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                      datagram) != Status::Ok) {
			return;
		}
#else
		if (builder.write_header(hdr) != Status::Ok || builder.write_section(sol) != Status::Ok) {
			return;
		}
		datagram = builder.written();
#endif
		if (dest_addr != nullptr && !dest_id.is_broadcast()) {
			(void) LICOM_DIAG_TX(transport_.send_unicast(*dest_addr, datagram, prio));
		}
		else {
			(void) LICOM_DIAG_TX(transport_.send_broadcast(datagram, prio));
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

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		if (begin_tx_message(builder, hdr, dest_id, std::nullopt, sec_ctx) != Status::Ok ||
		    builder.write_section(ack) != Status::Ok ||
		    finish_tx_message(builder, sec_ctx,
		                      helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                      datagram) != Status::Ok) {
			return;
		}
#else
		if (builder.write_header(hdr) != Status::Ok || builder.write_section(ack) != Status::Ok) {
			return;
		}
		datagram = builder.written();
#endif
		(void) LICOM_DIAG_TX(transport_.send_unicast(dest_addr, datagram, prio));
	}

	void Node::send_nack(types::NodeId dest_id, const state::LinkAddress& dest_addr,
	                     types::SequenceNumber ack_seq, types::NackReason reason,
	                     types::Priority prio) {
		LICOM_DIAG_INC(nacks_sent);
		wire::MessageBuilder builder(helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()));
		const wire::CommonHeader hdr = make_header(dest_id, prio, false);
		wire::AckSection nack{};
		nack.nack = true;
		nack.reason = reason;
		nack.seq = ack_seq;

		helpers::Span<const std::uint8_t> datagram{};
#if LICOM_ENABLE_SECURITY
		TxSecurityContext sec_ctx{};
		if (begin_tx_message(builder, hdr, dest_id, std::nullopt, sec_ctx) != Status::Ok ||
		    builder.write_section(nack) != Status::Ok ||
		    finish_tx_message(builder, sec_ctx,
		                      helpers::Span<std::uint8_t>(tx_buf_.data(), tx_buf_.size()),
		                      datagram) != Status::Ok) {
			return;
		}
#else
		if (builder.write_header(hdr) != Status::Ok || builder.write_section(nack) != Status::Ok) {
			return;
		}
		datagram = builder.written();
#endif
		(void) LICOM_DIAG_TX(transport_.send_unicast(dest_addr, datagram, prio));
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

	Status Node::write_aux_data(wire::MessageBuilder& builder,
	                            helpers::Span<const std::uint8_t> aux_data) const {
		if (aux_data.empty()) {
			return Status::Ok;
		}
		wire::ExtensionSection ext{};
		ext.vend = types::VendorExtensionSet(0u);
		ext.critical = false;
		ext.etype = types::ExtensionType::aux_data();
		ext.payload = aux_data;
		return builder.write_section(ext);
	}

#if LICOM_ENABLE_SECURITY

	Node::CryptoReplaySlot* Node::find_crypto_replay(types::NodeId sender, std::uint8_t key_id,
	                                                 types::RestartEpoch epoch) {
		for (CryptoReplaySlot& slot : crypto_replay_) {
			if (slot.used && slot.sender == sender && slot.key_id == key_id &&
			    slot.epoch == epoch) {
				return &slot;
			}
		}
		return nullptr;
	}

	Node::CryptoReplaySlot* Node::get_or_create_crypto_replay(types::NodeId sender,
	                                                          std::uint8_t key_id,
	                                                          types::RestartEpoch epoch) {
		if (CryptoReplaySlot* existing = find_crypto_replay(sender, key_id, epoch);
		    existing != nullptr) {
			return existing;
		}
		for (CryptoReplaySlot& slot : crypto_replay_) {
			if (!slot.used) {
				slot.used = true;
				slot.sender = sender;
				slot.key_id = key_id;
				slot.epoch = epoch;
				slot.window = {};
				return &slot;
			}
		}
		return nullptr;
	}

	void Node::clear_crypto_replay_for(types::NodeId sender,
	                                   std::optional<types::RestartEpoch> keep_epoch) {
		for (CryptoReplaySlot& slot : crypto_replay_) {
			if (slot.used && slot.sender == sender &&
			    (!keep_epoch.has_value() || slot.epoch != *keep_epoch)) {
				slot = CryptoReplaySlot{};
			}
		}
	}

	bool Node::is_rx_suite_supported(types::SecuritySuite suite) const noexcept {
		if (!suite.is_known()) {
			return false;
		}
		const auto bit = static_cast<std::uint16_t>(1u << suite.raw());
		if ((compiled_suites_mask() & bit) == 0u) {
			return false;
		}
		if (state_.self_caps.suite_mask != 0u && !state_.self_caps.supports_suite(suite)) {
			return false;
		}
		return true;
	}

	Status Node::verify_rx_security(helpers::Span<std::uint8_t> datagram,
	                                const wire::MessageView& view,
	                                CryptoReplaySlot*& out_replay_slot
#if LICOM_ENABLE_KEY_PERMISSIONS
	                                ,
	                                bool& out_has_key_perms, security::KeyPermissions& out_key_perms
#endif
	) {
#if LICOM_ENABLE_KEY_PERMISSIONS
		out_has_key_perms = false;
		out_key_perms = security::perms::None;
#endif
		out_replay_slot = nullptr;

		// 1. Enforce local minimum security policy (sreq).
		const types::SecurityPolicy incoming_policy =
			view.has_security ? view.security.suite.policy() : types::SecurityPolicy::None;
		if (static_cast<std::uint8_t>(incoming_policy) <
		    static_cast<std::uint8_t>(state_.self_caps.sreq)) {
			return Status::Security;
		}

		if (!view.has_security) {
			return Status::Ok;
		}

		const types::SecuritySuite suite = view.security.suite;
		if (!is_rx_suite_supported(suite)) {
			return Status::Security;
		}

		// 2. CRC-32 integrity suite (no key, no crypto_seq replay window).
		if (suite == types::SecuritySuite::crc32_integrity()) {
#if LICOM_ENABLE_SUITE_CRC32
			return security::verify_crc32_tag(view.aad, view.sections, view.tag) ? Status::Ok
			                                                                     : Status::Security;
#else
			return Status::Security;
#endif
		}

		// 3. Keyed suites (0x2..0x5): require backend, key store, and allow_rx permission.
		if (crypto_ == nullptr || !crypto_->supports(suite) || key_store_ == nullptr) {
			return Status::Security;
		}

		interfaces::KeyMetadata meta{};
		std::array<std::uint8_t, config::kMaxSecurityKeyLength> scratch{};
		std::size_t key_len = 0u;
		const Status key_status = key_store_->find_key(
			view.security.key_id, helpers::Span<std::uint8_t>(scratch.data(), scratch.size()),
			key_len, &meta);
		scratch.fill(0u);
		const state::PeerEntry* peer =
			view.header.sender.is_broadcast() ? nullptr : state_.peers.find(view.header.sender);
		const interfaces::KeyPeerContext peer_ctx{
			view.header.sender,
			peer != nullptr ? peer->hw_id : types::HardwareId{},
			peer != nullptr ? peer->caps.tag : std::uint8_t{ 0u },
		};
		if (key_status != Status::Ok || !meta.allows(peer_ctx, suite, /*for_tx=*/false)) {
			return Status::Security;
		}

		// 4. Pre-check anti-replay window before crypto verification (do NOT advance yet).
		if (!view.header.sender.is_broadcast()) {
			CryptoReplaySlot* slot =
				find_crypto_replay(view.header.sender, view.security.key_id, view.header.epoch);
			if (slot != nullptr) {
				const auto win_res = slot->window.check(view.security.crypto_seq);
				if (win_res == state::WindowResult::Duplicate ||
				    win_res == state::WindowResult::TooOld) {
					return Status::Security;
				}
			}
		}

		// 5. Verify tag (and decrypt in place for AEAD).
		const std::size_t tag_len = suite.tag_length();
		if (datagram.size() < helpers::kAadSize + tag_len) {
			return Status::Security;
		}
		const helpers::Span<std::uint8_t> payload_mut(
			datagram.data() + helpers::kAadSize, datagram.size() - helpers::kAadSize - tag_len);
		const auto nonce = helpers::build_nonce96(view.header.sender, view.header.destination,
		                                          view.header.epoch, view.security.crypto_seq);
		const Status open_status =
			crypto_->open(suite, view.security.key_id,
		                  helpers::Span<const std::uint8_t>(nonce.data(), nonce.size()), view.aad,
		                  payload_mut, view.tag);
		if (open_status != Status::Ok) {
			return Status::Security;
		}

#if LICOM_ENABLE_KEY_PERMISSIONS
		out_has_key_perms = true;
		out_key_perms = meta.permissions;
#endif

		// 6. Advance replay window only after verification succeeds.
		if (!view.header.sender.is_broadcast()) {
			CryptoReplaySlot* slot = get_or_create_crypto_replay(
				view.header.sender, view.security.key_id, view.header.epoch);
			if (slot != nullptr) {
				(void) slot->window.accept(view.security.crypto_seq);
				out_replay_slot = slot;
			}
		}
		return Status::Ok;
	}
#endif

#if LICOM_ENABLE_TIMING
	Status Node::write_timing(wire::MessageBuilder& builder, types::TimingType type,
	                          const std::optional<types::Duration>& time) {
		if (!time) {
			return Status::Ok;
		}
		wire::TimingSection timing{};
		timing.time_in_seconds = time->in_seconds;
		timing.ttype = type;
		timing.time = time->value;
		return builder.write_section(timing);
	}

	Status Node::write_timestamp(wire::MessageBuilder& builder,
	                             const std::optional<std::uint32_t>& timestamp_us) {
		if (!timestamp_us) {
			return Status::Ok;
		}
		return write_timing(builder, types::TimingType::timestamp(),
		                    types::Duration::microseconds(*timestamp_us));
	}

	Status Node::write_publish_timing(wire::MessageBuilder& builder,
	                                  const PublishOptions& opts) const {
		Status s = write_timestamp(builder, opts.timestamp_us);
		if (s == Status::Ok) {
			s = write_timing(builder, types::TimingType::delivery_deadline(),
			                 opts.delivery_deadline);
		}
		if (s == Status::Ok) {
			s = write_timing(builder, types::TimingType::update_deadline(), opts.update_deadline);
		}
		if (s == Status::Ok) {
			s = write_timing(builder, types::TimingType::validity(), opts.validity);
		}
		return s;
	}

	bool Node::misses_delivery_deadline(const state::SectionModifiers& mods) const {
		const types::Duration* limit = mods.get_modifier(types::TimingType::delivery_deadline());
		const std::optional<std::uint32_t> ts = mods.timestamp_us();
		if (limit == nullptr || !ts) {
			return false;
		}
		if (!cfg_.clock_synchronized) {
			return true; // Cannot be evaluated.
		}
		// Judged when dispatch starts. Negative transit (clock skew) counts as on time.
		const auto transit = static_cast<std::int32_t>(delivery_us_ - *ts);
		return transit > 0 && static_cast<std::uint32_t>(transit) > limit->to_us();
	}

	void Node::remember_timing_nack(const wire::CommonHeader& header) {
		timing_nacks_[next_timing_nack_] =
			TimingNack{ true, header.sender, header.sequence, header.epoch };
		next_timing_nack_ = (next_timing_nack_ + 1u) % timing_nacks_.size();
	}

	bool Node::was_timing_nacked(const wire::CommonHeader& header) const {
		for (const TimingNack& n : timing_nacks_) {
			if (n.used && n.sender == header.sender && n.seq == header.sequence &&
			    n.epoch == header.epoch) {
				return true;
			}
		}
		return false;
	}

	bool Node::watch_update_deadline(types::NodeId sender, types::TopicId topic,
	                                 const state::SectionModifiers& mods) {
		const std::uint32_t now_ms = rx_ms_;
		UpdateWatch* slot = nullptr;
		bool missed = false;
		for (UpdateWatch& w : update_watches_) {
			if (w.armed && w.sender == sender && w.topic == topic) {
				missed = time_reached(now_ms, w.due_ms + 1u); // Late, but before tick() saw it.
				w.armed = false;
				slot = &w;
				break;
			}
			if (!w.armed && slot == nullptr) {
				slot = &w;
			}
		}

		const types::Duration* d = mods.get_modifier(types::TimingType::update_deadline());
		if (d != nullptr && slot != nullptr) {
			// Round up, and stay within the range time_reached() can compare.
			std::uint64_t ms = (d->to_us() + 999u) / 1000u;
			if (ms > 0x7FFFFFFFu) {
				ms = 0x7FFFFFFFu;
			}
			*slot = UpdateWatch{ true, sender, topic, now_ms + static_cast<std::uint32_t>(ms) };
		}

		return missed;
	}

	void Node::report_update_miss(types::TopicId topic, types::NodeId sender) {
		const state::TopicEntry* entry = find_topic_entry(topic);
		if (entry != nullptr && entry->on_violation != nullptr) {
			entry->on_violation(topic, sender, state::DeadlineViolation::Publisher,
			                    entry->user_ctx);
		}
		else if (on_deadline_miss_ != nullptr) {
			on_deadline_miss_(topic, sender, on_deadline_miss_ctx_);
		}
	}

	void Node::expire_update_watches(std::uint32_t now_ms) {
		for (UpdateWatch& w : update_watches_) {
			if (!w.armed || !time_reached(now_ms, w.due_ms + 1u)) {
				continue;
			}
			w.armed = false; // Report once; the next sample re-arms.
			report_update_miss(w.topic, w.sender);
		}
	}

	void Node::clear_update_watches_for(types::NodeId sender) {
		for (UpdateWatch& w : update_watches_) {
			if (w.sender == sender) {
				w.armed = false;
			}
		}
	}

	void Node::clear_update_watches_for_topic(types::TopicId topic) {
		for (UpdateWatch& w : update_watches_) {
			if (w.topic == topic) {
				w.armed = false;
			}
		}
	}
#endif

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
#if LICOM_ENABLE_OTA
		if (ev != PeerEvent::Appeared && ota_session_.active && ota_session_.owner == id) {
			clear_ota_session();
		}
#endif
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
			return std::min<std::size_t>(config::kMinMessageSize, cap);
		if (peer->caps.max_rx < config::kMinMessageSize)
			return cap; // no explicit limit
		return std::min<std::size_t>(peer->caps.max_rx, cap);
	}

	Status Node::check_tx(Status built, std::size_t size, types::NodeId dest) const {
		if (built != Status::Ok)
			return built; // BufferFull passes through
		return (size <= effective_max_rx(dest)) ? Status::Ok : Status::TooLarge;
	}

#if LICOM_ENABLE_SECURITY
	std::uint16_t Node::compiled_suites_mask() noexcept {
		std::uint16_t mask = 0u;
		if constexpr (config::kSuiteCrc32) {
			mask |= static_cast<std::uint16_t>(1u << 1u);
		}
		if constexpr (config::kSuiteChaCha20Poly1305AuthOnly) {
			mask |= static_cast<std::uint16_t>(1u << 2u);
		}
		if constexpr (config::kSuiteAes128GmacAuthOnly) {
			mask |= static_cast<std::uint16_t>(1u << 3u);
		}
		if constexpr (config::kSuiteChaCha20Poly1305Aead) {
			mask |= static_cast<std::uint16_t>(1u << 4u);
		}
		if constexpr (config::kSuiteAes128GcmAead) {
			mask |= static_cast<std::uint16_t>(1u << 5u);
		}
		return mask;
	}

	bool Node::is_tx_suite_compatible(types::SecuritySuite suite, types::NodeId dest_id,
	                                  const state::PeerEntry* peer,
	                                  types::SecurityPolicy required_policy,
	                                  std::optional<std::uint8_t> key_id_override,
	                                  const interfaces::KeyMetadata* override_meta,
	                                  std::uint8_t& out_key_id) const {
		if (!suite.is_known()) {
			return false;
		}
		const auto bit = static_cast<std::uint16_t>(1u << suite.raw());
		if ((compiled_suites_mask() & bit) == 0u) {
			return false;
		}
		if (static_cast<std::uint8_t>(suite.policy()) <
		    static_cast<std::uint8_t>(required_policy)) {
			return false;
		}
		if (state_.self_caps.suite_mask != 0u && !state_.self_caps.supports_suite(suite)) {
			return false;
		}
		if (peer != nullptr && !peer->caps.supports_suite(suite)) {
			return false;
		}

		if (suite == types::SecuritySuite::crc32_integrity()) {
			if (key_id_override.has_value()) {
				return false;
			}
			out_key_id = 0u;
			return true;
		}

		if (crypto_ == nullptr || !crypto_->supports(suite) || key_store_ == nullptr) {
			return false;
		}

		const interfaces::KeyPeerContext peer_ctx{
			dest_id,
			peer != nullptr ? peer->hw_id : types::HardwareId{},
			peer != nullptr ? peer->caps.tag : std::uint8_t{ 0u },
		};

		if (key_id_override.has_value()) {
			if (override_meta == nullptr || !override_meta->allows(peer_ctx, suite, true)) {
				return false;
			}
			out_key_id = *key_id_override;
			return true;
		}
		return key_store_->select_tx_key(peer_ctx, suite, out_key_id) == Status::Ok;
	}

	Status Node::prepare_tx_security(types::NodeId dest_id,
	                                 std::optional<std::uint8_t> key_id_override,
	                                 TxSecurityContext& out_ctx) {
		out_ctx = TxSecurityContext{};

		const state::PeerEntry* peer = dest_id.is_unicast() ? state_.peers.find(dest_id) : nullptr;
		const types::SecurityPolicy self_sreq = state_.self_caps.sreq;
		const types::SecurityPolicy peer_sreq =
			(peer != nullptr) ? peer->caps.sreq : types::SecurityPolicy::None;
		const types::SecurityPolicy required_policy =
			(static_cast<std::uint8_t>(self_sreq) >= static_cast<std::uint8_t>(peer_sreq))
				? self_sreq
				: peer_sreq;

		const bool must_secure =
			(required_policy != types::SecurityPolicy::None) || key_id_override.has_value();
		const bool prefer_secure =
			(dest_id.is_unicast() ? cfg_.prefer_securing_unicast
		                          : cfg_.prefer_securing_broadcast) &&
			((peer != nullptr && !peer->caps.spref.is_null()) || !state_.self_caps.spref.is_null());

		if (!must_secure && !prefer_secure) {
			return Status::Ok;
		}

		interfaces::KeyMetadata override_meta{};
		const interfaces::KeyMetadata* override_meta_ptr = nullptr;
		if (key_id_override.has_value()) {
			if (key_store_ == nullptr) {
				return Status::Security;
			}
			std::array<std::uint8_t, config::kMaxSecurityKeyLength> scratch{};
			std::size_t key_len = 0u;
			if (key_store_->find_key(*key_id_override,
			                         helpers::Span<std::uint8_t>(scratch.data(), scratch.size()),
			                         key_len, &override_meta) != Status::Ok) {
				scratch.fill(0u);
				return Status::Security;
			}
			scratch.fill(0u);
			override_meta_ptr = &override_meta;
		}

		const types::SecuritySuite peer_spref =
			(peer != nullptr) ? peer->caps.spref : types::SecuritySuite::null();
		const types::SecuritySuite self_spref = state_.self_caps.spref;

		types::SecuritySuite chosen_suite = types::SecuritySuite::null();
		std::uint8_t chosen_key_id = 0u;

		if (!peer_spref.is_null() &&
		    is_tx_suite_compatible(peer_spref, dest_id, peer, required_policy, key_id_override,
		                           override_meta_ptr, chosen_key_id)) {
			chosen_suite = peer_spref;
		}
		else if (!self_spref.is_null() &&
		         is_tx_suite_compatible(self_spref, dest_id, peer, required_policy, key_id_override,
		                                override_meta_ptr, chosen_key_id)) {
			chosen_suite = self_spref;
		}
		else {
			const types::SecuritySuite target_spref =
				!peer_spref.is_null() ? peer_spref : self_spref;
			int best_score = 1000;
			for (std::uint8_t raw = 1u; raw <= 5u; ++raw) {
				const types::SecuritySuite cand(raw);
				std::uint8_t cand_key = 0u;
				if (!is_tx_suite_compatible(cand, dest_id, peer, required_policy, key_id_override,
				                            override_meta_ptr, cand_key)) {
					continue;
				}
				int score = static_cast<int>(raw);
				if (!target_spref.is_null()) {
					const int p_cand = static_cast<int>(cand.policy());
					const int p_pref = static_cast<int>(target_spref.policy());
					const int diff = (p_cand >= p_pref) ? (p_cand - p_pref) : (p_pref - p_cand);
					score = diff * 16 + static_cast<int>(raw);
				}
				if (chosen_suite.is_null() || score < best_score) {
					best_score = score;
					chosen_suite = cand;
					chosen_key_id = cand_key;
				}
			}
		}

		if (chosen_suite.is_null()) {
			// If we do not have to secure, but only just prefer securing, but cannot find a
			// compatible suite, it is still okay.
			return must_secure ? Status::Security : Status::Ok;
		}

		out_ctx.active = true;
		out_ctx.suite = chosen_suite;
		out_ctx.key_id = chosen_key_id;
		out_ctx.dest_id = dest_id;
		out_ctx.epoch = state_.self_epoch;
		out_ctx.crypto_seq = (chosen_suite == types::SecuritySuite::crc32_integrity())
		                         ? types::CryptoSequence(0u)
		                         : state_.allocate_crypto_seq();
		return Status::Ok;
	}

	Status Node::begin_tx_message(wire::MessageBuilder& builder, const wire::CommonHeader& hdr,
	                              types::NodeId dest_id,
	                              std::optional<std::uint8_t> key_id_override,
	                              TxSecurityContext& out_ctx) {
		const Status prep = prepare_tx_security(dest_id, key_id_override, out_ctx);
		if (prep != Status::Ok) {
			return prep;
		}
		Status s = builder.write_header(hdr);
		if (s == Status::Ok && out_ctx.active) {
			wire::SecuritySection sec{};
			sec.suite = out_ctx.suite;
			sec.key_id = out_ctx.key_id;
			sec.crypto_seq = out_ctx.crypto_seq;
			s = builder.write_security(sec);
		}
		return s;
	}

	Status Node::finish_tx_message(const wire::MessageBuilder& builder,
	                               const TxSecurityContext& ctx, helpers::Span<std::uint8_t> buf,
	                               helpers::Span<const std::uint8_t>& out_datagram) {
		if (!builder.ok()) {
			return Status::BufferFull;
		}
		const std::size_t written_len = builder.size();
		if (!ctx.active) {
			out_datagram = builder.written();
			return Status::Ok;
		}

		const std::size_t tag_len = ctx.suite.tag_length();
		if (written_len < helpers::kAadSize || written_len + tag_len > buf.size()) {
			return Status::BufferFull;
		}

		const helpers::Span<const std::uint8_t> aad(buf.data(), helpers::kAadSize);
		const helpers::Span<std::uint8_t> payload(buf.data() + helpers::kAadSize,
		                                          written_len - helpers::kAadSize);
		const helpers::Span<std::uint8_t> tag_out(buf.data() + written_len, tag_len);

		Status s = Status::Ok;
		if (ctx.suite == types::SecuritySuite::crc32_integrity()) {
#if LICOM_ENABLE_SUITE_CRC32
			s = security::write_crc32_tag(
				aad, helpers::Span<const std::uint8_t>(payload.data(), payload.size()), tag_out);
#else
			s = Status::Unsupported;
#endif
		}
		else {
			if (crypto_ == nullptr) {
				return Status::Security;
			}
			const auto nonce =
				helpers::build_nonce96(state_.self_id, ctx.dest_id, ctx.epoch, ctx.crypto_seq);
			s = crypto_->seal(ctx.suite, ctx.key_id,
			                  helpers::Span<const std::uint8_t>(nonce.data(), nonce.size()), aad,
			                  payload, tag_out);
		}
		if (s != Status::Ok) {
			return s;
		}

		out_datagram = helpers::Span<const std::uint8_t>(buf.data(), written_len + tag_len);
		return Status::Ok;
	}

	Status Node::reprotect_retransmit(state::InflightEntry& entry) {
		const helpers::Span<const std::uint8_t> frame_const(entry.frame.data(), entry.frame_len);
		wire::MessageView view{};
		if (wire::MessageView::parse_with_suite_tag(frame_const, view) != Status::Ok) {
			return Status::Security;
		}
		if (!view.has_security || view.security.suite == types::SecuritySuite::crc32_integrity()) {
			return Status::Ok;
		}
		if (crypto_ == nullptr) {
			return Status::Security;
		}

		const std::size_t tag_len = view.security.suite.tag_length();
		const helpers::Span<std::uint8_t> payload_mut(
			entry.frame.data() + helpers::kAadSize, entry.frame_len - helpers::kAadSize - tag_len);
		const helpers::Span<std::uint8_t> tag_mut(entry.frame.data() + entry.frame_len - tag_len,
		                                          tag_len);
		const helpers::Span<const std::uint8_t> aad(entry.frame.data(), helpers::kAadSize);

		if (view.security.suite.is_aead()) {
			const auto old_nonce =
				helpers::build_nonce96(view.header.sender, view.header.destination,
			                           view.header.epoch, view.security.crypto_seq);
			const Status open_s = crypto_->open(
				view.security.suite, view.security.key_id,
				helpers::Span<const std::uint8_t>(old_nonce.data(), old_nonce.size()), aad,
				payload_mut, helpers::Span<const std::uint8_t>(tag_mut.data(), tag_mut.size()));
			if (open_s != Status::Ok) {
				return open_s;
			}
		}

		const types::CryptoSequence new_seq = state_.allocate_crypto_seq();
		helpers::store_le32(entry.frame.data() + 10u, new_seq.raw());
		const auto new_nonce = helpers::build_nonce96(view.header.sender, view.header.destination,
		                                              view.header.epoch, new_seq);
		return crypto_->seal(view.security.suite, view.security.key_id,
		                     helpers::Span<const std::uint8_t>(new_nonce.data(), new_nonce.size()),
		                     aad, payload_mut, tag_mut);
	}
#endif // LICOM_ENABLE_SECURITY

#undef LICOM_DIAG_INC
#undef LICOM_DIAG_TX

} // namespace licom
