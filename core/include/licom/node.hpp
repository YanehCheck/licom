#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

#include "licom/config.hpp"
#include "licom/status.hpp"
#include "licom/helpers/span.hpp"
#include "licom/interfaces/clock.hpp"
#include "licom/interfaces/crypto.hpp"
#include "licom/interfaces/random.hpp"
#include "licom/interfaces/storage.hpp"
#include "licom/interfaces/transport.hpp"
#include "licom/state/endpoints.hpp"
#include "licom/state/link_state.hpp"
#include "licom/state/topics.hpp"
#include "licom/state/modifiers.hpp"
#include "licom/types/base.hpp"
#include "licom/types/capabilities.hpp"
#include "licom/types/priority.hpp"
#include "licom/types/pubsub.hpp"
#include "licom/types/reason.hpp"
#include "licom/wire/message.hpp"

namespace licom {

	/** @brief Plain C-style callback for incoming PUBLISH sections. */
	using PublishCallback = void (*)(types::TopicId topic, types::NodeId sender,
	                                 helpers::Span<const std::uint8_t> payload,
	                                 const state::SectionModifiers& modifiers, void* user_ctx);

	/** @brief Optional observer invoked when a control section carries modifiers. */
	using ControlModifierObserver = void (*)(wire::SectionType target_section, types::NodeId sender,
	                                         const state::SectionModifiers& modifiers,
	                                         void* user_ctx);

	/** @brief Callback invoked when a reliable unicast message permanently fails or times out. */
	using DeliveryFailureCallback = void (*)(types::NodeId dest, types::SequenceNumber seq,
	                                         std::optional<types::NackReason> nack_reason,
	                                         void* user_ctx);

	/** @brief Peer lifecycle events emitted by Node. */
	enum class PeerEvent : std::uint8_t {
		Appeared = 0,  ///< A previously unknown peer was discovered.
		Restarted = 1, ///< An existing peer advertised a newer restart epoch.
		Left = 2,      ///< A peer gracefully departed (ADVERTISEMENT with ttl=0).
		Timeout = 3,   ///< A peer's advertisement TTL expired without refresh.
	};

	/** @brief Callback invoked when a peer appears, restarts, leaves, or times out. */
	using PeerEventCallback = void (*)(types::NodeId peer_id, PeerEvent event, void* user_ctx);

	/** @brief Node-level fatal or dynamic ID assignment failure reasons. */
	enum class NodeFailure : std::uint8_t {
		IdCollision = 0,        ///< Unresolvable static NodeId collision detected.
		IdAssignmentFailed = 1, ///< Dynamic ID probing exhausted max_probe_attempts.
	};

	/** @brief Callback invoked on unresolvable ID collision or repeated probe failure. */
	using NodeFailureCallback = void (*)(NodeFailure reason, void* user_ctx);

	/** @brief Identity lifecycle state for a Node. */
	enum class IdentityState : std::uint8_t {
		Uninitialized = 0, ///< Before init() has succeeded.
		Probing = 1,       ///< Actively probing a candidate dynamic NodeId.
		ProbeBackoff = 2,  ///< Waiting between dynamic ID probe rounds.
		Active = 3,        ///< Node has a valid NodeId and participates normally.
		Halted = 4,        ///< Node has left or encountered a fatal failure.
	};

	/** @brief Runtime configuration for Node (all timing/policy constants overridable). */
	struct NodeConfig {
		/** @brief Explicit NodeId (0xFFFF / solicitation() selects dynamic assignment). */
		types::NodeId node_id = types::NodeId::solicitation();
		/** @brief Optional HardwareId override; if empty, queried from ITransport. */
		types::HardwareId hardware_id{};
		/** @brief True if the node lacks non-volatile epoch storage. */
		bool volatile_storage = (LICOM_USE_VOLATILE_STORAGE != 0);

		/** @brief Capability flags advertised to peers (including max_rx). */
		types::Capabilities capabilities{};
		/** @brief Advertisement TTL in seconds (0xFFFF = permanent, 0 = disabled/manual). */
		std::uint16_t advertisement_ttl_s = 60u;

		// Dynamic ID probing & startup advertisement timing (ms)
		std::uint32_t startup_jitter_max_ms = 50u;
		std::uint32_t probe_interval_min_ms = 50u;
		std::uint32_t probe_interval_max_ms = 150u;
		std::uint8_t probe_count = 3u;
		std::uint8_t max_probe_attempts = 5u;
		std::uint32_t probe_backoff_ms = 500u;

		std::uint8_t startup_adv_count = 3u;
		std::uint32_t startup_adv_min_ms = 50u;
		std::uint32_t startup_adv_max_ms = 150u;

		/** @brief Send initial SOLICITATION(P=0, target=0xFFFF) on entering Active state. */
		bool solicit_on_startup = true;
#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		/** @brief If true, PUBLISH messages are always sent as unicast to known subscribers. */
		bool always_unicast_publish = false;
		/** @brief If true and a topic has a single tracked subscriber, send PUBLISH as unicast. */
		bool allow_unicast_publish_to_single_subscriber = true;
#endif

		/** @brief Default client request timeout in milliseconds. */
		std::uint32_t request_timeout_ms = 2000u;
	};

	/**
	 * @brief Single-threaded, poll-driven protocol node for a single link.
	 */
	class Node {
	public:
		Node(interfaces::ITransport& transport, interfaces::IClock& clock,
		     interfaces::IStorage& storage, interfaces::IRandom& random,
		     interfaces::ICryptoBackend* crypto = nullptr);

		Node(const Node&) = delete;
		Node& operator=(const Node&) = delete;

		// --- Lifecycle ---

		/** @brief Initializes the transport, epoch, and identity state machine. */
		[[nodiscard]] Status init(const NodeConfig& cfg);

		/** @brief Convenience overload for initializing with a NodeId and default config. */
		[[nodiscard]] Status init(types::NodeId node_id = types::NodeId::solicitation()) {
			NodeConfig cfg{};
			cfg.node_id = node_id;
			return init(cfg);
		}

		/** @brief Gracefully departs by broadcasting ADVERTISEMENT(ttl=0) and halting. */
		[[nodiscard]] Status leave();

		/** @brief Drains available datagrams from the transport and dispatches sections. */
		[[nodiscard]] Status poll();

		/** @brief Advances periodic housekeeping (probing, adv refresh, peer TTL, retries). */
		void tick();

		// --- Callbacks ---

		/**
		 * @brief Binds a compile-time topic table. Topics without an entry go to the publish
		 * handler.
		 * @note Prefer the LICOM_DEFINE_TOPICS() macro instead of calling this directly.
		 */
		void set_topic_handlers(helpers::Span<const state::TopicEntry> table) {
			topic_handlers_ = table;
		}

		/**
		 * @brief Subscribes to every topic in the bound table, batched.
		 * @return Status::BadValue if no table is bound, Status::NoResources if it exceeds the
		 *         subscription capacity, otherwise the result of subscribe_multiple().
		 */
		[[nodiscard]] Status
		subscribe_topics(types::Priority prio = types::Priority::default_value());

		/**
		 * @brief Registers a callback for subscribed topics that have no topic table entry.
		 * @note If topics are known at compile time, prefer LICOM_DEFINE_TOPICS() definition.
		 */
		void set_publish_handler(PublishCallback cb, void* user_ctx = nullptr) {
			on_publish_ = cb;
			on_publish_ctx_ = user_ctx;
		}

		/** @brief Registers a callback for reliable unicast delivery failures. */
		void set_delivery_failure_handler(DeliveryFailureCallback cb, void* user_ctx = nullptr) {
			on_delivery_failure_ = cb;
			on_delivery_failure_ctx_ = user_ctx;
		}

		/** @brief Registers a callback for peer lifecycle events. */
		void set_peer_event_handler(PeerEventCallback cb, void* user_ctx = nullptr) {
			on_peer_event_ = cb;
			on_peer_event_ctx_ = user_ctx;
		}

		/** @brief Registers a callback for unresolvable collisions or dynamic ID failures. */
		void set_node_failure_handler(NodeFailureCallback cb, void* user_ctx = nullptr) {
			on_node_failure_ = cb;
			on_node_failure_ctx_ = user_ctx;
		}

		// --- Service endpoint tables ---

		/**
		 * @brief Binds a compile-time endpoint table for the mandatory MESSAGE (srv=0) service.
		 * @note Prefer the LICOM_DEFINE_MESSAGE_ENDPOINTS() macro instead of calling this directly.
		 */
		void set_message_endpoints(helpers::Span<const state::EndpointEntry> table) {
			message_endpoints_ = table;
		}
#if LICOM_ENABLE_RPC
		/**
		 * @brief Binds a compile-time endpoint table for the RPC (srv=1) service.
		 */
		void set_rpc_endpoints(helpers::Span<const state::EndpointEntry> table) {
			rpc_endpoints_ = table;
		}
#endif
#if LICOM_ENABLE_PARAM
		/** @brief Binds a compile-time endpoint table for the PARAM (srv=2) service. */
		void set_param_endpoints(helpers::Span<const state::EndpointEntry> table) {
			param_endpoints_ = table;
		}
#endif
#if LICOM_ENABLE_DIAG
		/** @brief Binds a compile-time endpoint table for the DIAG (srv=3) service. */
		void set_diag_endpoints(helpers::Span<const state::EndpointEntry> table) {
			diag_endpoints_ = table;
		}
#endif
#if LICOM_ENABLE_LEASE
		/** @brief Binds a compile-time endpoint table for the LEASE (srv=4) service. */
		void set_lease_endpoints(helpers::Span<const state::EndpointEntry> table) {
			lease_endpoints_ = table;
		}
#endif
#if LICOM_ENABLE_OTA
		/** @brief Binds a compile-time endpoint table for the OTA (srv=5) service. */
		void set_ota_endpoints(helpers::Span<const state::EndpointEntry> table) {
			ota_endpoints_ = table;
		}
#endif

		// --- Messaging & Pub/Sub ---

		/**
		 * @brief Sends a reliable unicast MESSAGE-service REQUEST and tracks it in the
		 *        client transaction table with per-request callbacks.
		 * @param timeout_ms Per-request timeout override (0 uses NodeConfig::request_timeout_ms).
		 * @return Status::Ok, Status::BadValue on invalid arguments/state, Status::NotFound if
		 *         peer is unknown, Status::NoResources if the request/inflight table is full,
		 *         or an encoding/transport error.
		 */
		[[nodiscard]] Status request(types::NodeId dest_id, types::EndpointId endpoint_id,
		                             helpers::Span<const std::uint8_t> payload,
		                             state::ResponseCallback on_response,
		                             state::RequestFailureCallback on_failure = nullptr,
		                             void* user_ctx = nullptr,
		                             types::TransactionId* out_tx_id = nullptr,
		                             types::Priority prio = types::Priority::default_value(),
		                             std::uint32_t timeout_ms = 0u);

		/**
		 * @brief Sends a single-topic PUBLISH datagram.
		 * @details Uses per-subscriber unicast when configured (or for a single tracked subscriber
		 *          if enabled), otherwise sends via transport_.send_topic().
		 * @return Status::Ok, or an encoding/transport error (with unicast fan-out, the last
		 *         error).
		 */
		[[nodiscard]] Status publish(types::TopicId topic,
		                             helpers::Span<const std::uint8_t> payload,
		                             types::Priority prio = types::Priority::default_value());

		/**
		 * @brief Sends a single-topic PUBLISH datagram.
		 * @details Uses per-subscriber unicast when configured (or for a single tracked subscriber
		 *          if enabled), otherwise sends via transport_.send_topic().
		 * @return Status::Ok, or an encoding/transport error (with unicast fan-out, the last
		 *         error).
		 */
		[[nodiscard]] Status publish(const types::PublishItem& item,
		                             types::Priority prio = types::Priority::default_value()) {
			return publish(item.topic, item.payload, prio);
		}

		[[nodiscard]] Status
		publish_multiple(helpers::Span<const types::PublishItem> items,
		                 types::Priority prio = types::Priority::default_value());

		/**
		 * @brief Records the subscription locally, joins the topic group (if supported), and
		 *        broadcasts SUBSCRIBE.
		 * @note Intended for topics chosen at runtime. For a compile-time set, prefer
		 *       LICOM_DEFINE_TOPICS() with subscribe_topics().
		 * @return Status::NoResources if the local subscription set is full, a transport error
		 *         from join_topic()/send_broadcast(), or an encoding/transport error.
		 */
		[[nodiscard]] Status subscribe(types::TopicId topic,
		                               types::Priority prio = types::Priority::default_value());

		/**
		 * @brief Records multiple subscriptions locally, joins their topic groups (if supported),
		 *        and broadcasts SUBSCRIBE sections sharing @p prio.
		 * @details Rolls back local subscription and group-join changes on failure so state stays
		 *          consistent; splits across multiple datagrams if @p topics exceeds frame/MTU
		 * limits.
		 * @note Intended for topics chosen at runtime. For a compile-time set, prefer
		 *       LICOM_DEFINE_TOPICS() with subscribe_topics().
		 * @return Status::Ok, Status::BadValue if @p topics is empty, Status::NoResources if the
		 *         local subscription set is full, or an encoding/transport error.
		 */
		[[nodiscard]] Status
		subscribe_multiple(helpers::Span<const types::TopicId> topics,
		                   types::Priority prio = types::Priority::default_value());

		/**
		 * @brief Broadcasts SUBSCRIBE(U=1), leaves the topic group, and removes the local
		 *        subscription.
		 * @return Status::Ok, or an encoding/transport error from send_broadcast().
		 */
		[[nodiscard]] Status unsubscribe(types::TopicId topic,
		                                 types::Priority prio = types::Priority::default_value());

		/**
		 * @brief Broadcasts SUBSCRIBE(U=1) sections sharing @p prio, leaves the topic groups,
		 *        and removes the local subscriptions.
		 * @details Splits across multiple datagrams if @p topics exceeds frame/MTU limits.
		 *          Local state and group memberships are left as-is if a broadcast fails after
		 *          partial delivery, and already-joined groups are still left locally.
		 * @return Status::Ok, Status::BadValue if @p topics is empty, or an encoding/transport
		 *         error from send_broadcast().
		 */
		[[nodiscard]] Status
		unsubscribe_multiple(helpers::Span<const types::TopicId> topics,
		                     types::Priority prio = types::Priority::default_value());

		// --- Discovery & Low-level TX ---

		/**
		 * @brief Broadcasts an ADVERTISEMENT with the current node capabilities and epoch.
		 * @note Usually not needed; Node sends startup and periodic TTL refresh advertisements
		 *       automatically when NodeConfig::advertisement_ttl_s is non-zero.
		 */
		[[nodiscard]] Status advertise(std::uint16_t ttl_s,
		                               types::Priority prio = types::Priority::default_value());

		/**
		 * @brief Broadcasts a SOLICITATION(P=0) discovery query.
		 * @note Usually not needed; Node sends an initial solicitation automatically on entering
		 *       Active state when NodeConfig::solicit_on_startup is true.
		 */
		[[nodiscard]] Status solicit(types::NodeId target_id = types::NodeId::broadcast(),
		                             types::Priority prio = types::Priority::default_value());

		/**
		 * @brief Sends a pre-built reliable unicast message (`A=1`) and tracks it for ACK/retry.
		 * @details Rejects broadcast destinations, unassigned `self_id`, or frames exceeding
		 *          `max_rx`.
		 * @note Low-level helper; normal callers should use specific methods.
		 */
		[[nodiscard]] Status send_reliable_unicast(types::NodeId dest_id,
		                                           const state::LinkAddress& dest_addr,
		                                           types::SequenceNumber seq,
		                                           helpers::Span<const std::uint8_t> datagram,
		                                           types::Priority prio);

		/**
		 * @brief Returns the effective maximum datagram size allowed for @p dest.
		 * @note Mainly useful for diagnostics or custom framing alongside send_reliable_unicast().
		 */
		[[nodiscard]] std::size_t effective_max_rx(types::NodeId dest) const;

#if LICOM_ENABLE_SUBSCRIBER_TRACKING
		/**
		 * @brief Registers a topic as being served by this node.
		 * @return Status::Ok (including if already registered), or Status::NoResources if the
		 *         publisher topic table is full.
		 */
		[[nodiscard]] Status register_served_topic(types::TopicId topic);

		/** @brief Unregisters a topic as being served by this node. Returns true if it existed. */
		bool unregister_served_topic(types::TopicId topic);
#endif

		// --- Introspection ---

		[[nodiscard]] IdentityState identity_state() const {
			return identity_state_;
		}

		[[nodiscard]] state::LinkState& state() {
			return state_;
		}
		[[nodiscard]] const state::LinkState& state() const {
			return state_;
		}

	private:
		// Incoming datagram & section dispatch
		void handle_datagram(helpers::Span<const std::uint8_t> datagram,
		                     const state::LinkAddress& src);
		void handle_section(const wire::CommonHeader& header, const state::LinkAddress& src,
		                    const wire::ParsedSection& section,
		                    const state::SectionModifiers& modifiers);
		void handle_ack(const wire::CommonHeader& header, const wire::AckSection& ack);
		void handle_advertisement(const wire::CommonHeader& header, const state::LinkAddress& src,
		                          const wire::AdvertisementSection& adv);
		void handle_solicitation(const wire::CommonHeader& header, const state::LinkAddress& src,
		                         const wire::SolicitationSection& sol);
		void handle_subscribe(const wire::CommonHeader& header, const state::LinkAddress& src,
		                      const wire::SubscribeSection& sub);
		void handle_request(const wire::CommonHeader& header, const state::LinkAddress& src,
		                    const wire::RequestSection& req,
		                    const state::SectionModifiers& modifiers);
		void handle_response(const wire::CommonHeader& header, const wire::ResponseSection& resp,
		                     const state::SectionModifiers& modifiers);

		void dispatch_publish(types::NodeId sender, const wire::PublishSection& pub,
		                      const state::SectionModifiers& modifiers);

		/** @brief Looks up and invokes the handler matching req.endpoint_id in @p table. */
		void dispatch_endpoints(const wire::CommonHeader& header, const state::LinkAddress& src,
		                        const wire::RequestSection& req,
		                        helpers::Span<const state::EndpointEntry> table,
		                        const state::SectionModifiers& modifiers);

		/** @brief Returns true if a registered handler accepts @p ext. */
		[[nodiscard]] bool is_extension_handled(types::NodeId sender,
		                                        const wire::ExtensionSection& ext) const;

		/** @brief Re-broadcasts SUBSCRIBE for all active local subscriptions. */
		void resubscribe_all(types::Priority prio = types::Priority::default_value());

		/** @brief Delivers a subscribed PUBLISH to its topic handler or the publish handler. */
		void dispatch_publish(types::NodeId sender, const wire::PublishSection& pub);

		// Identity state machine & discovery helpers
		void enter_active_state(std::uint32_t now_ms);
		void start_new_probe_candidate(std::uint32_t now_ms);
		void send_probe();
		void send_advertisement_to(types::NodeId dest_id, const state::LinkAddress* dest_addr,
		                           std::uint16_t ttl_s, types::Priority prio);
		void send_solicitation_to(types::NodeId dest_id, const state::LinkAddress* dest_addr,
		                          types::NodeId target_id, bool probe, types::Priority prio);

		// ACK/NACK & request/response TX helpers
		void send_ack(types::NodeId dest_id, const state::LinkAddress& dest_addr,
		              types::SequenceNumber ack_seq, types::Priority prio);
		void send_nack(types::NodeId dest_id, const state::LinkAddress& dest_addr,
		               types::SequenceNumber ack_seq, types::NackReason reason,
		               types::Priority prio);
		/** @brief Removes the pending request matching (dest, seq) and invokes its failure
		 * callback. */
		void fail_request_by_seq(types::NodeId dest, types::SequenceNumber seq,
		                         types::NackReason reason);
		void fail_requests_for(types::NodeId peer);
		void leave_all_topics();

		/**
		 * @brief Sends a unicast RESPONSE (optionally piggybacking an ACK for @p ack_seq).
		 * @details Called internally only for now.
		 * @return Status::Ok or an encoding/transport error.
		 */
		[[nodiscard]] Status response(types::NodeId dest_id, const state::LinkAddress& dest_addr,
		                              types::ApplicationService srv, types::TransactionId tx_id,
		                              types::ResponseStatus status,
		                              helpers::Span<const std::uint8_t> payload,
		                              std::optional<types::SequenceNumber> ack_seq = std::nullopt,
		                              types::Priority prio = types::Priority::default_value());

		// Utility helpers
		[[nodiscard]] wire::CommonHeader make_header(types::NodeId dest, types::Priority prio,
		                                             bool ack_requested = false);
		[[nodiscard]] std::uint32_t rand_range(std::uint32_t min_val, std::uint32_t max_val);
		[[nodiscard]] types::NodeId pick_dynamic_candidate();
		void schedule_ttl_refresh(std::uint32_t now_ms);
		void notify_peer_event(types::NodeId id, PeerEvent ev);
		void clear_inflight_for(types::NodeId id);
		[[nodiscard]] std::size_t effective_tx_cap() const noexcept;
		[[nodiscard]] std::size_t effective_max_rx() const;
		[[nodiscard]] Status check_tx(Status built, std::size_t size, types::NodeId dest) const;

		// Platform dependencies
		interfaces::ITransport& transport_;
		interfaces::IClock& clock_;
		interfaces::IStorage& storage_;
		interfaces::IRandom& random_;
		interfaces::ICryptoBackend* crypto_ = nullptr;

		// Configuration & protocol state
		NodeConfig cfg_{};
		state::LinkState state_{};
		IdentityState identity_state_ = IdentityState::Uninitialized;
		bool static_assignment_ = false;

		// Registered endpoint tables (compiled in only for enabled services)
		helpers::Span<const state::TopicEntry> topic_handlers_{};
		helpers::Span<const state::EndpointEntry> message_endpoints_{};
#if LICOM_ENABLE_RPC
		helpers::Span<const state::EndpointEntry> rpc_endpoints_{};
#endif
#if LICOM_ENABLE_PARAM
		helpers::Span<const state::EndpointEntry> param_endpoints_{};
#endif
#if LICOM_ENABLE_DIAG
		helpers::Span<const state::EndpointEntry> diag_endpoints_{};
#endif
#if LICOM_ENABLE_LEASE
		helpers::Span<const state::EndpointEntry> lease_endpoints_{};
#endif
#if LICOM_ENABLE_OTA
		helpers::Span<const state::EndpointEntry> ota_endpoints_{};
#endif
		helpers::Span<const state::ExtensionEntry> extension_handlers_{};
		std::size_t active_server_requests_ = 0u;
		bool piggybacked_ack_sent_ = false;

		// Dynamic probing state
		types::NodeId probe_candidate_{};
		std::uint8_t probes_sent_ = 0u;
		std::uint8_t probe_attempts_ = 0u;
		std::uint32_t probe_timer_ms_ = 0u;

		// Startup & periodic advertisement state
		std::uint8_t startup_adv_remaining_ = 0u;
		std::uint32_t startup_adv_timer_ms_ = 0u;
		bool ttl_refresh_armed_ = false;
		std::uint32_t ttl_refresh_timer_ms_ = 0u;

		// Delayed all-nodes solicitation reply & startup solicitation
		bool pending_bcast_adv_reply_ = false;
		std::uint32_t bcast_adv_reply_at_ms_ = 0u;
		bool pending_startup_solicit_ = false;
		std::uint32_t startup_solicit_at_ms_ = 0u;

		// User callbacks
		PublishCallback on_publish_ = nullptr;
		void* on_publish_ctx_ = nullptr;
		DeliveryFailureCallback on_delivery_failure_ = nullptr;
		void* on_delivery_failure_ctx_ = nullptr;
		PeerEventCallback on_peer_event_ = nullptr;
		void* on_peer_event_ctx_ = nullptr;
		NodeFailureCallback on_node_failure_ = nullptr;
		void* on_node_failure_ctx_ = nullptr;
		ControlModifierObserver on_control_modifiers_ = nullptr;
		void* on_control_modifiers_ctx_ = nullptr;

		// Reusable static RX/TX datagram buffers
		std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx_buf_{};
		std::array<std::uint8_t, LICOM_MAX_MESSAGE> tx_buf_{};
	};

} // namespace licom
