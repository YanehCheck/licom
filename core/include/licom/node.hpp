#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/interfaces/clock.hpp"
#include "licom/interfaces/crypto.hpp"
#include "licom/interfaces/key_store.hpp"
#include "licom/interfaces/random.hpp"
#include "licom/interfaces/storage.hpp"
#include "licom/interfaces/transport.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/state/endpoints.hpp"
#include "licom/state/link_state.hpp"
#include "licom/state/modifiers.hpp"
#include "licom/state/topics.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/capabilities.hpp"
#include "licom/types/priority.hpp"
#include "licom/types/pubsub.hpp"
#include "licom/types/reason.hpp"
#include "licom/wire/message.hpp"

#if LICOM_RX_QUEUE_SLOTS > 0
#include "licom/state/rx_queue.hpp"
#endif
#if LICOM_ENABLE_RPC
#include "licom/services/rpc_client.hpp"
#endif
#if LICOM_ENABLE_DIAG
#include "licom/services/diag.hpp"
#endif
#if LICOM_ENABLE_OTA
#include "licom/services/ota.hpp"
#include "licom/services/ota_client.hpp"
#endif

namespace licom {
	/** @brief Peer lifecycle events emitted by Node. */
	enum class PeerEvent : std::uint8_t {
		Appeared = 0,  ///< A previously unknown peer was discovered.
		Restarted = 1, ///< An existing peer advertised a newer restart epoch.
		Left = 2,      ///< A peer gracefully departed (ADVERTISEMENT with ttl=0).
		Timeout = 3,   ///< A peer's advertisement TTL expired without refresh.
	};

	/** @brief Node-level fatal or dynamic ID assignment failure reasons. */
	enum class NodeFailure : std::uint8_t {
		IdCollision = 0,        ///< Unresolvable static NodeId collision detected.
		IdAssignmentFailed = 1, ///< Dynamic ID probing exhausted max_probe_attempts.
	};

	/** @brief Identity lifecycle state for a Node. */
	enum class IdentityState : std::uint8_t {
		Uninitialized = 0, ///< Before init() has succeeded.
		Probing = 1,       ///< Actively probing a candidate dynamic NodeId.
		ProbeBackoff = 2,  ///< Waiting between dynamic ID probe rounds.
		Active = 3,        ///< Node has a valid NodeId and participates normally.
		Halted = 4,        ///< Node has left or encountered a fatal failure.
	};

	/** @brief Plain C-style callback for incoming PUBLISH sections. */
	using PublishCallback = void (*)(helpers::Span<const std::uint8_t> payload,
	                                 const PublishRxContext& ctx);

	/** @brief Optional observer invoked when a control section carries modifiers. */
	using ControlModifierObserver = void (*)(const ControlRxContext& ctx);

	/** @brief Callback invoked when a reliable unicast message permanently fails or times out. */
	using DeliveryFailureCallback = void (*)(types::NackReason nack_reason, types::NodeId dest,
	                                         types::SequenceNumber seq, void* user_ctx);

	/** @brief Callback invoked when a peer appears, restarts, leaves, or times out. */
	using PeerEventCallback = void (*)(types::NodeId peer_id, PeerEvent event, void* user_ctx);

#if LICOM_ENABLE_TIMING
	/**
	 * @brief Fallback for a missed publisher UPDATE_DEADLINE on topics whose table entry has
	 *        no violation handler.
	 */
	using DeadlineMissCallback = void (*)(types::TopicId topic, types::NodeId sender,
	                                      void* user_ctx);
#endif

	/** @brief Callback invoked on unresolvable ID collision or repeated probe failure. */
	using NodeFailureCallback = void (*)(NodeFailure reason, void* user_ctx);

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
#if LICOM_ENABLE_SECURITY
		/** @brief If true, unicast messages are secured using preferred suite if there are no
		 * security requirements. */
		bool prefer_securing_unicast = true;
		/** @brief If true, broadcast messages are secured using preferred suite if there are no
		 * security requirements. */
		bool prefer_securing_broadcast = true;
#endif

#if LICOM_ENABLE_TIMING
		/**
		 * @brief True if IClock is synchronised with the peers' clocks. When false, sections
		 *        carrying DELIVERY_DEADLINE are discarded, as the specification requires.
		 */
		bool clock_synchronized = false;
#endif

#if LICOM_ENABLE_DIAG
		services::DiagConfig diag{};
#endif

#if LICOM_ENABLE_OTA
		services::OtaConfig ota{};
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
		     interfaces::ICryptoBackend* crypto = nullptr,
		     interfaces::IKeyStore* key_store = nullptr);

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

		/**
		 * @brief Receives available datagrams and dispatches their sections.
		 * @details With an RX queue, messages are dispatched by priority, and a
		 *		  call made from inside a callback does nothing.
		 */
		[[nodiscard]] Status poll();

		/** @brief Advances periodic housekeeping (probing, adv refresh, peer TTL, retries). */
		void tick();

		// --- Callbacks ---

		/**
		 * @brief Binds a compile-time topic table. Topics without an entry go to the publish
		 * handler.
		 * @note Prefer the LICOM_DEFINE_TOPIC_ENDPOINTS() macro instead of calling this directly.
		 */
		void set_topic_handlers(helpers::Span<const state::TopicEntry> table) {
			topic_handlers_ = table;
			local_watches_ = {};
		}

		/**
		 * @brief Subscribes to every topic in the bound table, batched.
		 * @return Status::BadValue if no table is bound, Status::NoResources if it exceeds the
		 *         subscription capacity, otherwise the result of subscribe_multiple().
		 */
		[[nodiscard]] Status subscribe_topics(const ControlOptions& opts = {});

		/**
		 * @brief Registers a callback for subscribed topics that have no topic table entry.
		 * @note If topics are known at compile time, prefer LICOM_DEFINE_TOPIC_ENDPOINTS() definition.
		 */
		void set_publish_handler(PublishCallback cb, void* user_ctx = nullptr) {
			on_publish_ = cb;
			on_publish_ctx_ = user_ctx;
		}

		/** @brief Observes modifiers attached to control sections (ACK, SUBSCRIBE, ...). */
		void set_control_modifier_handler(ControlModifierObserver cb, void* user_ctx = nullptr) {
			on_control_modifiers_ = cb;
			on_control_modifiers_ctx_ = user_ctx;
		}

#if LICOM_ENABLE_TIMING
		/** @brief Registers a callback for missed publication update deadlines. */
		void set_deadline_miss_handler(DeadlineMissCallback cb, void* user_ctx = nullptr) {
			on_deadline_miss_ = cb;
			on_deadline_miss_ctx_ = user_ctx;
		}

		/** @brief Local time in the TIMESTAMP format: microseconds modulo 2^32. */
		[[nodiscard]] std::uint32_t now_us() const {
			// IClock is millisecond based; the product stays consistent across its wrap.
			return static_cast<std::uint32_t>(clock_.now_ms() * 1000u);
		}
#endif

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

		// --- Service Endpoint Tables ---

		/**
		 * @brief Binds an endpoint table for the mandatory MESSAGE (srv=0) service.
		 * @note Prefer the LICOM_DEFINE_MESSAGE_ENDPOINTS() macro instead of calling this directly.
		 */
		void set_message_endpoints(helpers::Span<const state::EndpointEntry> table) {
			message_endpoints_ = table;
		}
#if LICOM_ENABLE_RPC
		/**
		 * @brief Binds an endpoint table for the RPC (srv=1) service.
		 * @note Prefer the LICOM_DEFINE_RPC_ENDPOINTS() or LICOM_DEFINE_RPC_ENDPOINTS_EMPTY() macro
		 *       instead of calling this directly.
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
		/**
		 * @brief Binds a compile-time endpoint table for custom DIAG (srv=3) endpoints.
		 * @note Avoid reusing official endpoint IDs (`0x0000`–`0x0004`).
		 */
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
		/**
		 * @brief Binds a compile-time endpoint table for custom OTA (srv=5) endpoints.
		 * @note Built-in OTA endpoints (`0x0000`–`0x0003`) are handled automatically.
		 */
		void set_ota_endpoints(helpers::Span<const state::EndpointEntry> table) {
			ota_endpoints_ = table;
		}
#endif

		// --- Pub/Sub ---

		/**
		 * @brief Sends a single-topic PUBLISH datagram.
		 * @details Uses per-subscriber unicast when configured (or for a single tracked subscriber
		 *          if enabled), otherwise sends via transport_.send_topic().
		 * @return Status::Ok, or an encoding/transport error (with unicast fan-out, the last
		 *         error).
		 */
		[[nodiscard]] Status publish(types::TopicId topic,
		                             helpers::Span<const std::uint8_t> payload,
		                             const PublishOptions& opts = {});

		/** @brief Convenience overload sending a single PublishItem. */
		[[nodiscard]] Status publish(const types::PublishItem& item,
		                             const PublishOptions& opts = {}) {
			return publish(item.topic, item.payload, opts);
		}

		/**
		 * @brief Sends multiple PUBLISH items sharing @p opts.
		 * @details Uses per-subscriber unicast when configured (or for a single tracked subscriber
		 *          if enabled), otherwise sends via transport_.send_topic(). Splits across
		 *          multiple datagrams if @p items exceeds frame/MTU limits.
		 * @return Status::Ok, Status::BadValue if @p items is empty, or an encoding/transport
		 *         error (with unicast fan-out, the last error).
		 */
		[[nodiscard]] Status publish_multiple(helpers::Span<const types::PublishItem> items,
		                                      const PublishOptions& opts = {});

		/**
		 * @brief Records the subscription locally, joins the topic group (if supported), and
		 *        broadcasts SUBSCRIBE.
		 * @note Intended for topics chosen at runtime. For a compile-time set, prefer
		 *       LICOM_DEFINE_TOPIC_ENDPOINTS() with subscribe_topics().
		 * @return Status::NoResources if the local subscription set is full, a transport error
		 *         from join_topic()/send_broadcast(), or an encoding/transport error.
		 */
		[[nodiscard]] Status subscribe(types::TopicId topic, const ControlOptions& opts = {});

		/**
		 * @brief Records multiple subscriptions locally, joins their topic groups (if supported),
		 *        and broadcasts SUBSCRIBE sections sharing @p opts.
		 * @details Rolls back local subscription and group-join changes on failure so state stays
		 *          consistent; splits across multiple datagrams if @p topics exceeds frame/MTU
		 *          limits.
		 * @note Intended for topics chosen at runtime. For a compile-time set, prefer
		 *       LICOM_DEFINE_TOPIC_ENDPOINTS() with subscribe_topics().
		 * @return Status::Ok, Status::BadValue if @p topics is empty, Status::NoResources if the
		 *         local subscription set is full, or an encoding/transport error.
		 */
		[[nodiscard]] Status subscribe_multiple(helpers::Span<const types::TopicId> topics,
		                                        const ControlOptions& opts = {});

		/**
		 * @brief Broadcasts SUBSCRIBE(U=1), leaves the topic group, and removes the local
		 *        subscription.
		 * @return Status::Ok, or an encoding/transport error from send_broadcast().
		 */
		[[nodiscard]] Status unsubscribe(types::TopicId topic, const ControlOptions& opts = {});

		/**
		 * @brief Broadcasts SUBSCRIBE(U=1) sections sharing @p opts, leaves the topic groups,
		 *        and removes the local subscriptions.
		 * @details Splits across multiple datagrams if @p topics exceeds frame/MTU limits.
		 *          Local state and group memberships are left as-is if a broadcast fails after
		 *          partial delivery, and already-joined groups are still left locally.
		 * @return Status::Ok, Status::BadValue if @p topics is empty, or an encoding/transport
		 *         error from send_broadcast().
		 */
		[[nodiscard]] Status unsubscribe_multiple(helpers::Span<const types::TopicId> topics,
		                                          const ControlOptions& opts = {});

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

		// --- Messaging (srv=0) ---

		/**
		 * @brief Sends a reliable unicast MESSAGE-service REQUEST and tracks it in the
		 *        client transaction table with per-request callbacks.
		 * @param opts Request options (timeout_ms == 0 uses NodeConfig::request_timeout_ms).
		 * @return Status::Ok, Status::BadValue on invalid arguments/state, Status::NotFound if
		 *         peer is unknown, Status::NoResources if the request/inflight table is full,
		 *         or an encoding/transport error.
		 */
		[[nodiscard]] Status request(types::NodeId dest_id, types::EndpointId endpoint_id,
		                             helpers::Span<const std::uint8_t> payload,
		                             state::ResponseCallback on_response,
		                             state::RequestFailureCallback on_failure = nullptr,
		                             const RequestOptions& opts = {});
		template <auto OnOk, auto OnErr = nullptr, auto OnFail = nullptr>
		[[nodiscard]] Status request(types::NodeId dest_id, types::EndpointId endpoint_id,
		                             helpers::Span<const std::uint8_t> payload,
		                             const RequestOptions& opts = {}) {
			return request(dest_id, endpoint_id, payload, &message_response_thunk<OnOk, OnErr>,
			               &message_failure_thunk<OnFail>, opts);
		}

#if LICOM_ENABLE_RPC
		// --- RPC Service (srv=1) ---

		/**
		 * @brief Calls a remote RPC endpoint with default options.
		 * @tparam OnOk   Happy-path handler: `Fn(Ret...)` or `Fn(Ret..., const
		 * ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler (`ResponseStatus`, `Span`, optional
		 *                `const ResponseRxContext&`) or transport failure callback
		 *                (`RequestFailureCallback`).
		 * @tparam Third  Optional transport failure callback when @p Second is an app-level error
		 *                handler.
		 * @param dest_id     Target peer NodeId.
		 * @param endpoint_id Target RPC endpoint ID.
		 * @param args        Arguments encoded with SimpleArgs.
		 * @return Status::Ok, an encoding error, or any error returned by request dispatch.
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr, typename... Args>
		[[nodiscard]] Status rpc(types::NodeId dest_id, types::EndpointId endpoint_id,
		                              const Args&... args) {
			return rpc_opts<OnOk, Second, Third>(dest_id, endpoint_id, RequestOptions{}, args...);
		}

		/**
		 * @brief Calls a remote RPC (srv=1) endpoint with explicit @p opts.
		 * @details Encodes @p args with SimpleArgs and dispatches a reliable unicast RPC request.
		 *          @p Second and @p Third are disambiguated automatically by signature: app-level
		 *          errors (`status != ok` or malformed reply) invoke the response-error handler,
		 *          while NACKs/timeouts invoke the transport failure callback.
		 * @tparam OnOk   Happy-path handler: `Fn(Ret...)` or `Fn(Ret..., const
		 * ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id     Target peer NodeId.
		 * @param endpoint_id Target RPC endpoint ID.
		 * @param opts        Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @param args        Arguments encoded with SimpleArgs.
		 * @return Status::Ok, an encoding error, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr, typename... Args>
		[[nodiscard]] Status rpc_opts(types::NodeId dest_id, types::EndpointId endpoint_id,
		                         const RequestOptions& opts, const Args&... args) {
			std::array<std::uint8_t, LICOM_MAX_MESSAGE> arg_buf{};
			wire::Writer wire_out(arg_buf.data(), arg_buf.size());
			simpleargs::ArgsWriter writer(wire_out);
			const Status enc = services::detail::encode_args(writer, args...);
			if (enc != Status::Ok) {
				return enc;
			}
			if (!writer.ok()) {
				return Status::NoResources;
			}
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::rpc(), dest_id, endpoint_id,
			                    helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			                    &services::rpc_response_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Queries the remote RPC introspection endpoint (`0xFFFF`) with explicit @p opts.
		 * @tparam OnOk   Happy-path handler: `Fn(const RpcInspectResult&)` or
		 *                `Fn(const RpcInspectResult&, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id     Target peer NodeId.
		 * @param opts        Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @param start_index Zero-based descriptor offset.
		 * @param max_entries Maximum descriptors to return (`0` = no explicit cap).
		 * @return Status::Ok, Status::NoResources, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status rpc_inspect_opts(types::NodeId dest_id, const RequestOptions& opts,
		                                 std::uint16_t start_index = 0u,
		                                 std::uint16_t max_entries = 0u) {
			std::array<std::uint8_t, 8u> arg_buf{};
			wire::Writer wire_out(arg_buf.data(), arg_buf.size());
			simpleargs::ArgsWriter writer(wire_out);

			if (start_index > 0u || max_entries > 0u) {
				writer.put(start_index);
				if (max_entries > 0u) {
					writer.put(max_entries);
				}
			}
			if (!writer.ok()) {
				return Status::NoResources;
			}

			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::rpc(), dest_id,
			                    types::EndpointId(services::kRpcIntrospectionEndpointId),
			                    helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			                    &services::rpc_inspect_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/** @brief Queries the remote RPC introspection endpoint (`0xFFFF`) with default Options. */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status rpc_inspect(types::NodeId dest_id, std::uint16_t start_index = 0u,
		                                      std::uint16_t max_entries = 0u) {
			return rpc_inspect_opts<OnOk, Second, Third>(dest_id, RequestOptions{}, start_index,
			                                        max_entries);
		}
#endif // LICOM_ENABLE_RPC

#if LICOM_ENABLE_PARAM
		// --- PARAM Service (srv=2) ---
		/**
		 * @brief Reads a remote PARAM endpoint with default Options.
		 * @tparam OnOk   Happy-path handler: `Fn(Val)` or `Fn(Val, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler (`ResponseStatus`, `Span`, optional
		 *                `const ResponseRxContext&`) or transport failure callback
		 *                (`RequestFailureCallback`).
		 * @tparam Third  Optional transport failure callback when @p Second is an app-level error
		 *                handler.
		 * @param dest_id     Target peer NodeId.
		 * @param endpoint_id Target PARAM endpoint ID (`0x0000`–`0xFFFE`).
		 * @return Status::Ok, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status param_read(types::NodeId dest_id, types::EndpointId endpoint_id) {
			return param_read_opts<OnOk, Second, Third>(dest_id, endpoint_id, RequestOptions{});
		}

		/**
		 * @brief Reads a remote PARAM endpoint with explicit @p opts.
		 * @details Sends an empty request payload and dispatches a reliable unicast PARAM request.
		 *          @p Second and @p Third are disambiguated automatically by signature: app-level
		 *          errors (`status != ok` or malformed reply) invoke the response-error handler,
		 *          while NACKs/timeouts invoke the transport failure callback.
		 * @tparam OnOk   Happy-path handler: `Fn(Val)` or `Fn(Val, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id     Target peer NodeId.
		 * @param endpoint_id Target PARAM endpoint ID (`0x0000`–`0xFFFE`).
		 * @param opts        Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @return Status::Ok, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status param_read_opts(types::NodeId dest_id, types::EndpointId endpoint_id,
		                                const RequestOptions& opts) {
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::parameters(), dest_id, endpoint_id,
			                    helpers::Span<const std::uint8_t>{},
			                    &services::param_response_thunk<OnOk, Second, Third>, on_fail,
			                    opts);
		}

		/**
		 * @brief Writes a remote PARAM endpoint with default Options.
		 * @tparam OnOk   Happy-path handler receiving the effective value: `Fn(Val)` or
		 *                `Fn(Val, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler (`ResponseStatus`, `Span`, optional
		 *                `const ResponseRxContext&`) or transport failure callback
		 *                (`RequestFailureCallback`).
		 * @tparam Third  Optional transport failure callback when @p Second is an app-level error
		 *                handler.
		 * @param dest_id     Target peer NodeId.
		 * @param endpoint_id Target PARAM endpoint ID (`0x0000`–`0xFFFE`).
		 * @param value       Value encoded with SimpleArgs.
		 * @return Status::Ok, an encoding error, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr, typename Val>
		[[nodiscard]] Status param_write(types::NodeId dest_id, types::EndpointId endpoint_id,
		                                      const Val& value) {
			return param_write_opts<OnOk, Second, Third>(dest_id, endpoint_id, RequestOptions{}, value);
		}

		/**
		 * @brief Writes a remote PARAM endpoint with explicit @p opts.
		 * @details Encodes @p value with SimpleArgs and dispatches a reliable unicast PARAM
		 *          request. @p Second and @p Third are disambiguated automatically by signature:
		 *          app-level errors (`BAD_ARGS`, `UNAUTHORIZED`, or malformed reply) invoke the
		 *          response-error handler, while NACKs/timeouts invoke the transport failure
		 *          callback.
		 * @tparam OnOk   Happy-path handler receiving the effective value: `Fn(Val)` or
		 *                `Fn(Val, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id     Target peer NodeId.
		 * @param endpoint_id Target PARAM endpoint ID (`0x0000`–`0xFFFE`).
		 * @param opts        Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @param value       Value encoded with SimpleArgs.
		 * @return Status::Ok, an encoding error, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr, typename Val>
		[[nodiscard]] Status param_write_opts(types::NodeId dest_id, types::EndpointId endpoint_id,
		                                 const RequestOptions& opts, const Val& value) {
			std::array<std::uint8_t, LICOM_MAX_MESSAGE> arg_buf{};
			wire::Writer wire_out(arg_buf.data(), arg_buf.size());
			simpleargs::ArgsWriter writer(wire_out);
			services::detail::encode_one(writer, value);
			if (!writer.ok()) {
				return Status::NoResources;
			}
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::parameters(), dest_id, endpoint_id,
			                    helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			                    &services::param_response_thunk<OnOk, Second, Third>, on_fail,
			                    opts);
		}

		/**
		 * @brief Queries the remote PARAM introspection endpoint (`0xFFFF`) with explicit @p opts.
		 * @details Requests a paginated list of registered parameter descriptors starting at
		 *          @p start_index. A @p max_entries of `0` leaves the page size uncapped (limited
		 *          only by message size).
		 * @tparam OnOk   Happy-path handler: `Fn(const ParamInspectResult&)` or
		 *                `Fn(const ParamInspectResult&, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id     Target peer NodeId.
		 * @param opts        Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @param start_index Zero-based descriptor offset.
		 * @param max_entries Maximum descriptors to return (`0` = no explicit cap).
		 * @return Status::Ok, Status::NoResources, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status param_inspect_opts(types::NodeId dest_id, const RequestOptions& opts,
		                                   std::uint16_t start_index = 0u,
		                                   std::uint16_t max_entries = 0u) {
			std::array<std::uint8_t, 8u> arg_buf{};
			wire::Writer wire_out(arg_buf.data(), arg_buf.size());
			simpleargs::ArgsWriter writer(wire_out);

			if (start_index > 0u || max_entries > 0u) {
				writer.put(start_index);
				if (max_entries > 0u) {
					writer.put(max_entries);
				}
			}
			if (!writer.ok()) {
				return Status::NoResources;
			}

			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::parameters(), dest_id,
			                    types::EndpointId(services::kParamIntrospectionEndpointId),
			                    helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			                    &services::param_inspect_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Queries the remote PARAM introspection endpoint (`0xFFFF`) with default Options.
		 * @tparam OnOk   Happy-path handler: `Fn(const ParamInspectResult&)` or
		 *                `Fn(const ParamInspectResult&, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id     Target peer NodeId.
		 * @param start_index Zero-based descriptor offset.
		 * @param max_entries Maximum descriptors to return (`0` = no explicit cap).
		 * @return Status::Ok, Status::NoResources, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status param_inspect(types::NodeId dest_id,
		                                        std::uint16_t start_index = 0u,
		                                        std::uint16_t max_entries = 0u) {
			return param_inspect_opts<OnOk, Second, Third>(dest_id, RequestOptions{}, start_index,
			                                          max_entries);
		}
#endif // LICOM_ENABLE_PARAM

#if LICOM_ENABLE_DIAG
		// --- DIAG Service (srv=3) ---

		/** @brief Returns the node's cumulative diagnostic counters. */
		[[nodiscard]] const services::DiagCounters& local_diag_counters() const noexcept {
			return diag_counters_;
		}

		/**
		 * @brief Sends a DIAG ECHO (`0x0000`) request to a remote peer.
		 * @details Echoes @p payload back verbatim in the response. @p Second and @p Third are
		 *          disambiguated automatically by signature: app-level errors (`status != ok`)
		 *          invoke the response-error handler, while NACKs/timeouts invoke the transport
		 *          failure callback.
		 * @tparam OnOk   Happy-path handler: `Fn(helpers::Span<const std::uint8_t>)` or
		 *                `Fn(helpers::Span<const std::uint8_t>, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler (`ResponseStatus`, `Span`, optional
		 *                `const ResponseRxContext&`) or transport failure callback
		 *                (`RequestFailureCallback`).
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id Target peer NodeId.
		 * @param payload Raw byte payload to echo.
		 * @param opts    Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @return Status::Ok, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status diag_echo(types::NodeId dest_id,
		                               helpers::Span<const std::uint8_t> payload,
		                               const RequestOptions& opts = {}) {
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::diagnostics(), dest_id,
			                    types::EndpointId(services::kDiagEchoEndpointId), payload,
			                    &services::diag_echo_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Queries a remote peer's DIAG STATUS (`0x0001`) endpoint.
		 * @details Sends an empty request payload and decodes the returned `DiagStatus`
		 *          (uptime, health state, active peer count). @p Second and @p Third are
		 *          disambiguated automatically by signature: app-level errors (`status != ok`
		 *          or malformed reply) invoke the response-error handler, while NACKs/timeouts
		 *          invoke the transport failure callback.
		 * @tparam OnOk   Happy-path handler: `Fn(const services::DiagStatus&)` or
		 *                `Fn(const services::DiagStatus&, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler (`ResponseStatus`, `Span`, optional
		 *                `const ResponseRxContext&`) or transport failure callback
		 *                (`RequestFailureCallback`).
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id Target peer NodeId.
		 * @param opts    Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @return Status::Ok, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status diag_status(types::NodeId dest_id, const RequestOptions& opts = {}) {
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::diagnostics(), dest_id,
			                    types::EndpointId(services::kDiagStatusEndpointId),
			                    helpers::Span<const std::uint8_t>{},
			                    &services::diag_status_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Queries a remote peer's DIAG COUNTERS (`0x0002`) endpoint.
		 * @details Sends an empty request payload and decodes the returned `DiagCounters`
		 *          (cumulative TX/RX, error, retry, and NACK statistics). @p Second and @p Third
		 *          are disambiguated automatically by signature: app-level errors
		 *          (`status != ok` or malformed reply) invoke the response-error handler, while
		 *          NACKs/timeouts invoke the transport failure callback.
		 * @tparam OnOk   Happy-path handler: `Fn(const services::DiagCounters&)` or
		 *                `Fn(const services::DiagCounters&, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler (`ResponseStatus`, `Span`, optional
		 *                `const ResponseRxContext&`) or transport failure callback
		 *                (`RequestFailureCallback`).
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id Target peer NodeId.
		 * @param opts    Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @return Status::Ok, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status diag_counters(types::NodeId dest_id, const RequestOptions& opts = {}) {
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::diagnostics(), dest_id,
			                    types::EndpointId(services::kDiagCountersEndpointId),
			                    helpers::Span<const std::uint8_t>{},
			                    &services::diag_counters_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Queries a remote peer's DIAG VERSION (`0x0003`) endpoint.
		 * @details Sends an empty request payload and decodes the returned `DiagVersion`
		 *          (protocol major/minor, firmware version, build hash). @p Second and @p Third
		 *          are disambiguated automatically by signature: app-level errors
		 *          (`status != ok` or malformed reply) invoke the response-error handler, while
		 *          NACKs/timeouts invoke the transport failure callback.
		 * @tparam OnOk   Happy-path handler: `Fn(const services::DiagVersion&)` or
		 *                `Fn(const services::DiagVersion&, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler (`ResponseStatus`, `Span`, optional
		 *                `const ResponseRxContext&`) or transport failure callback
		 *                (`RequestFailureCallback`).
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id Target peer NodeId.
		 * @param opts    Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @return Status::Ok, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status diag_version(types::NodeId dest_id, const RequestOptions& opts = {}) {
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::diagnostics(), dest_id,
			                    types::EndpointId(services::kDiagVersionEndpointId),
			                    helpers::Span<const std::uint8_t>{},
			                    &services::diag_version_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Sends a DIAG RESET (`0x0004`) request to a remote peer.
		 * @details Encodes `kDiagResetMagic` (`0x52455354`, ASCII `"REST"`) with SimpleArgs.
		 *          If the peer accepts the token and has a reset callback configured, it sends
		 *          `RESPONSE(OK)` before invoking the reset callback. @p Second and @p Third are
		 *          disambiguated automatically by signature: app-level errors (`status != ok`)
		 *          invoke the response-error handler, while NACKs/timeouts invoke the transport
		 *          failure callback.
		 * @tparam OnOk   Happy-path handler: `Fn()` or `Fn(const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler (`ResponseStatus`, `Span`, optional
		 *                `const ResponseRxContext&`) or transport failure callback
		 *                (`RequestFailureCallback`).
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id Target peer NodeId.
		 * @param opts    Request options (priority, timing, security, timeout_ms, user_ctx).
		 * @return Status::Ok, Status::NoResources, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status diag_reset(types::NodeId dest_id, const RequestOptions& opts = {}) {
			std::array<std::uint8_t, simpleargs::encoded_size(simpleargs::Type::u32())>
				arg_buf{};
			wire::Writer wire_out(arg_buf.data(), arg_buf.size());
			simpleargs::ArgsWriter writer(wire_out);
			writer.put(services::kDiagResetMagic);
			if (!writer.ok()) {
				return Status::NoResources;
			}
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::diagnostics(), dest_id,
			                    types::EndpointId(services::kDiagResetEndpointId),
			                    helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			                    &services::diag_reset_thunk<OnOk, Second, Third>, on_fail, opts);
		}
#endif // LICOM_ENABLE_DIAG

#if LICOM_ENABLE_OTA
		// --- OTA Service (srv=5) ---

		/**
		 * @brief Starts an OTA firmware update session on a remote peer (`BEGIN`, `0x0000`).
		 * @details Defaults to low priority (`Priority::lowest()`) and extended timeout
		 *          (`kDefaultOtaRequestTimeoutMs`) when `opts.timeout_ms == 0`.
		 * @tparam OnOk   Happy-path handler: `Fn(const services::OtaBeginResult&)` or
		 *                `Fn(const services::OtaBeginResult&, const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id                 Target peer NodeId.
		 * @param image_size              Total firmware image size in bytes.
		 * @param requested_max_chunk     Preferred maximum chunk size in bytes.
		 * @param target_firmware_version Target firmware version identifier.
		 * @param digest                  Expected image digest bytes (e.g. SHA-256 or CRC-32).
		 * @param opts                    Request options.
		 * @return Status::Ok, Status::NoResources, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status ota_begin(types::NodeId dest_id, std::uint32_t image_size,
		                               std::uint16_t requested_max_chunk,
		                               std::uint32_t target_firmware_version,
		                               helpers::Span<const std::uint8_t> digest,
		                               RequestOptions opts = {}) {
			if (opts.prio == types::Priority::default_value()) {
				opts.prio = types::Priority::lowest();
			}
			if (opts.timeout_ms == 0u) {
				opts.timeout_ms = services::kDefaultOtaRequestTimeoutMs;
			}
			std::array<std::uint8_t, LICOM_MAX_MESSAGE> arg_buf{};
			wire::Writer wire_out(arg_buf.data(), arg_buf.size());
			simpleargs::ArgsWriter writer(wire_out);
			writer.put(image_size);
			writer.put(requested_max_chunk);
			writer.put(target_firmware_version);
			writer.put_bytes(digest);
			if (!writer.ok()) {
				return Status::NoResources;
			}
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::ota(), dest_id,
			                    types::EndpointId(services::kOtaBeginEndpointId),
			                    helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			                    &services::ota_begin_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Sends a firmware chunk to an active remote OTA session (`CHUNK`, `0x0001`).
		 * @details Defaults to low priority (`Priority::lowest()`) and extended timeout
		 *          (`kDefaultOtaRequestTimeoutMs`) when `opts.timeout_ms == 0`.
		 * @tparam OnOk   Happy-path handler: `Fn(std::uint32_t)` or
		 *                `Fn(std::uint32_t, const ResponseRxContext&)` receiving the next
		 *                expected byte offset.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id    Target peer NodeId.
		 * @param session_id Active OTA session ID returned by `ota_begin()`.
		 * @param offset     Zero-based byte offset of @p data.
		 * @param data       Firmware chunk bytes.
		 * @param opts       Request options.
		 * @return Status::Ok, Status::NoResources, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status ota_chunk(types::NodeId dest_id, std::uint16_t session_id,
		                               std::uint32_t offset,
		                               helpers::Span<const std::uint8_t> data,
		                               RequestOptions opts = {}) {
			if (opts.prio == types::Priority::default_value()) {
				opts.prio = types::Priority::lowest();
			}
			if (opts.timeout_ms == 0u) {
				opts.timeout_ms = services::kDefaultOtaRequestTimeoutMs;
			}
			std::array<std::uint8_t, LICOM_MAX_MESSAGE> arg_buf{};
			wire::Writer wire_out(arg_buf.data(), arg_buf.size());
			simpleargs::ArgsWriter writer(wire_out);
			writer.put(session_id);
			writer.put(offset);
			writer.put_bytes(data);
			if (!writer.ok()) {
				return Status::NoResources;
			}
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::ota(), dest_id,
			                    types::EndpointId(services::kOtaChunkEndpointId),
			                    helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			                    &services::ota_chunk_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Verifies and activates a completed remote OTA image (`VERIFY`, `0x0002`).
		 * @details Defaults to low priority (`Priority::lowest()`) and extended timeout
		 *          (`kDefaultOtaRequestTimeoutMs`) when `opts.timeout_ms == 0`.
		 * @tparam OnOk   Happy-path handler: `Fn()` or `Fn(const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id    Target peer NodeId.
		 * @param session_id Active OTA session ID returned by `ota_begin()`.
		 * @param opts       Request options.
		 * @return Status::Ok, Status::NoResources, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status ota_verify(types::NodeId dest_id, std::uint16_t session_id,
		                                RequestOptions opts = {}) {
			if (opts.prio == types::Priority::default_value()) {
				opts.prio = types::Priority::lowest();
			}
			if (opts.timeout_ms == 0u) {
				opts.timeout_ms = services::kDefaultOtaRequestTimeoutMs;
			}
			std::array<std::uint8_t, simpleargs::encoded_size(simpleargs::Type::u16())> arg_buf{};
			wire::Writer wire_out(arg_buf.data(), arg_buf.size());
			simpleargs::ArgsWriter writer(wire_out);
			writer.put(session_id);
			if (!writer.ok()) {
				return Status::NoResources;
			}
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::ota(), dest_id,
			                    types::EndpointId(services::kOtaVerifyEndpointId),
			                    helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			                    &services::ota_void_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Aborts an active remote OTA session (`ABORT`, `0x0003`).
		 * @details Defaults to low priority (`Priority::lowest()`) and extended timeout
		 *          (`kDefaultOtaRequestTimeoutMs`) when `opts.timeout_ms == 0`.
		 * @tparam OnOk   Happy-path handler: `Fn()` or `Fn(const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id    Target peer NodeId.
		 * @param session_id Active OTA session ID returned by `ota_begin()`.
		 * @param opts       Request options.
		 * @return Status::Ok, Status::NoResources, or any error returned by send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status ota_abort(types::NodeId dest_id, std::uint16_t session_id,
		                               RequestOptions opts = {}) {
			if (opts.prio == types::Priority::default_value()) {
				opts.prio = types::Priority::lowest();
			}
			if (opts.timeout_ms == 0u) {
				opts.timeout_ms = services::kDefaultOtaRequestTimeoutMs;
			}
			std::array<std::uint8_t, simpleargs::encoded_size(simpleargs::Type::u16())> arg_buf{};
			wire::Writer wire_out(arg_buf.data(), arg_buf.size());
			simpleargs::ArgsWriter writer(wire_out);
			writer.put(session_id);
			if (!writer.ok()) {
				return Status::NoResources;
			}
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return send_request(types::ApplicationService::ota(), dest_id,
			                    types::EndpointId(services::kOtaAbortEndpointId),
			                    helpers::Span<const std::uint8_t>(arg_buf.data(), wire_out.size()),
			                    &services::ota_void_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/**
		 * @brief Performs a complete, library-managed OTA firmware update
		 *        (`BEGIN` -> `CHUNK`... -> `VERIFY`) without caller-side chunk orchestration.
		 * @details @p image and @p digest must remain valid until the completion or failure
		 *          callback is invoked. Only one managed `ota_update()` may be active per Node at
		 *          a time (returns `Status::Busy` if already in progress).
		 * @tparam OnOk   Happy-path handler: `Fn()` or `Fn(const ResponseRxContext&)`.
		 * @tparam Second Optional app-level error handler or `RequestFailureCallback`.
		 * @tparam Third  Optional `RequestFailureCallback` when @p Second is an app-level error
		 *                handler.
		 * @param dest_id                 Target peer NodeId.
		 * @param image                   Complete firmware image bytes.
		 * @param target_firmware_version Target firmware version identifier.
		 * @param digest                  Expected image digest bytes (e.g. SHA-256 or CRC-32).
		 * @param requested_max_chunk     Preferred max chunk size (`0` = auto-select from link).
		 * @param opts                    Request options.
		 * @return Status::Ok, Status::Busy, Status::BadValue, or any error from send_request().
		 */
		template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
		[[nodiscard]] Status ota_update(types::NodeId dest_id,
		                                helpers::Span<const std::uint8_t> image,
		                                std::uint32_t target_firmware_version,
		                                helpers::Span<const std::uint8_t> digest,
		                                std::uint16_t requested_max_chunk = 0u,
		                                RequestOptions opts = {}) {
			constexpr state::RequestFailureCallback on_fail =
				services::detail::pick_transport_handler<Second, Third>();
			return start_ota_update(dest_id, image, target_firmware_version, digest,
			                        requested_max_chunk,
			                        &services::ota_void_thunk<OnOk, Second, Third>, on_fail, opts);
		}

		/** @brief Returns true if a managed client `ota_update()` transfer is currently active. */
		[[nodiscard]] bool ota_update_in_progress() const noexcept {
			return ota_client_.phase != OtaClientTransfer::Phase::Idle;
		}
#endif // LICOM_ENABLE_OTA

		// --- Discovery & Low-level TX ---

		/**
		 * @brief Broadcasts an ADVERTISEMENT with the current node capabilities and epoch.
		 * @note Usually not needed; Node sends startup and periodic TTL refresh advertisements
		 *       automatically when NodeConfig::advertisement_ttl_s is non-zero.
		 */
		[[nodiscard]] Status advertise(std::uint16_t ttl_s, const ControlOptions& opts = {});

		/**
		 * @brief Broadcasts a permanent ADVERTISEMENT with the current node capabilities and epoch.
		 * @note Usually not needed; Node sends startup and periodic TTL refresh advertisements
		 *       automatically when NodeConfig::advertisement_ttl_s is non-zero.
		 */
		[[nodiscard]] Status advertise_permanent(const ControlOptions& opts = {}) {
			return advertise(0xFFFFu, opts);
		}

		/**
		 * @brief Sends a SOLICITATION(P=0) discovery query.
		 * @note Usually not needed; Node sends an initial solicitation automatically on entering
		 *       Active state when NodeConfig::solicit_on_startup is true.
		 */
		[[nodiscard]] Status solicit(types::NodeId target_id = types::NodeId::broadcast(),
		                             const ControlOptions& opts = {});

		/**
		 * @brief Broadcasts a SOLICITATION(P=0) discovery query.
		 * @note Usually not needed; Node sends an initial solicitation automatically on entering
		 *       Active state when NodeConfig::solicit_on_startup is true.
		 */
		[[nodiscard]] Status solicit(const ControlOptions& opts = {}) {
			return solicit(types::NodeId::broadcast(), opts);
		}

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

		// --- Introspection ---

		[[nodiscard]] IdentityState identity_state() const {
			return identity_state_;
		}

		/**
		 * @brief Returns the link state. SHALL ONLY BE MODIFIED WHEN DEBUGGING AND FOR ADVANCED USE CASES.
		 */
		[[nodiscard]] state::LinkState& state() {
			return state_;
		}
		[[nodiscard]] const state::LinkState& state() const {
			return state_;
		}

	private:
		// Incoming datagram & section dispatch
		/** @brief Admission: checks and validates, then queues or dispatches. */
		void handle_datagram(helpers::Span<std::uint8_t> datagram, const state::LinkAddress& src);
		/** @brief Dispatches the sections of an admitted message and ACKs it. */
		void dispatch_message(const wire::MessageView& view, const state::LinkAddress& src,
		                      std::uint32_t rx_time_us, std::uint32_t rx_ms);
		/** @brief Records an accepted sequence number in the sender's duplicate window. */
		void mark_seen(const wire::CommonHeader& header);
#if LICOM_RX_QUEUE_SLOTS > 0
		using RxQueueType = state::RxQueue<config::kRxQueueSlots, config::kPriorityLevels,
		                                   config::kRxEvictOnFull ? config::kRxRealtimeReserved : 0u,
		                                   config::kRxEvictOnFull, config::kSchedBurstLimit>;
		[[nodiscard]] Status poll_queued();
		/** @brief Reads up to kRxIngestLimit datagrams; @p idle is set on WouldBlock. */
		[[nodiscard]] Status ingest(bool& idle);
		void dispatch_slot(RxQueueType::Slot& slot);
#endif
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

		/** @brief Delivers a subscribed PUBLISH to its topic handler or the publish handler. */
		void dispatch_publish(types::NodeId sender, const wire::PublishSection& pub,
		                      const state::SectionModifiers& modifiers);

		/** @brief Looks up and invokes the handler matching req.endpoint_id in @p table. */
		void dispatch_endpoints(const wire::CommonHeader& header, const state::LinkAddress& src,
		                        const wire::RequestSection& req,
		                        helpers::Span<const state::EndpointEntry> table,
		                        const state::SectionModifiers& modifiers);

		/** @brief Re-broadcasts SUBSCRIBE for all active local subscriptions. */
		void resubscribe_all(types::Priority prio = types::Priority::default_value());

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

		[[nodiscard]] Status send_request(types::ApplicationService srv, types::NodeId dest_id,
		                                  types::EndpointId endpoint_id,
		                                  helpers::Span<const std::uint8_t> payload,
		                                  state::ResponseCallback on_response,
		                                  state::RequestFailureCallback on_failure,
		                                  const RequestOptions& opts);

		/**
		 * @brief Sends a unicast RESPONSE (optionally piggybacking an ACK for @p ack_seq).
		 * @details Called internally only, at least for now.
		 * @return Status::Ok or an encoding/transport error.
		 */
		[[nodiscard]] Status response(types::NodeId dest_id, const state::LinkAddress& dest_addr,
		                              types::ApplicationService srv, types::TransactionId tx_id,
		                              types::ResponseStatus status,
		                              helpers::Span<const std::uint8_t> payload,
		                              std::optional<types::SequenceNumber> ack_seq = std::nullopt,
		                              const ResponseOptions& opts = {});

		// Utility helpers
		[[nodiscard]] wire::CommonHeader make_header(types::NodeId dest, types::Priority prio,
		                                             bool ack_requested = false);
		[[nodiscard]] std::uint32_t rand_range(std::uint32_t min_val, std::uint32_t max_val);
		[[nodiscard]] types::NodeId pick_dynamic_candidate();
		void schedule_ttl_refresh(std::uint32_t now_ms);
		void notify_peer_event(types::NodeId id, PeerEvent ev);
		void clear_inflight_for(types::NodeId id);
		[[nodiscard]] std::size_t effective_tx_cap() const noexcept;
		[[nodiscard]] Status check_tx(Status built, std::size_t size, types::NodeId dest) const;
		/** @brief Emits an EAUXDATA extension section when @p aux_data is non-empty. */
		[[nodiscard]] Status write_aux_data(wire::MessageBuilder& builder,
		                                    helpers::Span<const std::uint8_t> aux_data) const;
		template <auto OnOk, auto OnErr>
		static void message_response_thunk(types::ResponseStatus status,
		                                   helpers::Span<const std::uint8_t> payload,
		                                   const ResponseRxContext& ctx) {
			if (status == types::ResponseStatus::ok()) {
				OnOk(payload, ctx);
			}
			else if constexpr (!std::is_same_v<decltype(OnErr), std::nullptr_t>) {
				OnErr(status, payload, ctx);
			}
		}

		template <auto OnFail>
		static void message_failure_thunk(types::NackReason reason,
		                                  const RequestFailureContext& ctx) {
			if constexpr (!std::is_same_v<decltype(OnFail), std::nullptr_t>) {
				OnFail(reason, ctx);
			}
		}
#if LICOM_ENABLE_SECURITY
		struct TxSecurityContext {
			bool active = false;
			types::SecuritySuite suite{};
			std::uint8_t key_id = 0u;
			types::NodeId dest_id{};
			types::RestartEpoch epoch{};
			types::CryptoSequence crypto_seq{};
		};

		struct CryptoReplaySlot {
			bool used = false;
			types::NodeId sender{};
			std::uint8_t key_id = 0u;
			types::RestartEpoch epoch{};
			state::ReplayWindow<types::CryptoSequence> window{};
		};

		static constexpr std::size_t kMaxCryptoReplaySlots = config::kMaxPeers * 2u;

		[[nodiscard]] CryptoReplaySlot*
		find_crypto_replay(types::NodeId sender, std::uint8_t key_id, types::RestartEpoch epoch);
		[[nodiscard]] CryptoReplaySlot* get_or_create_crypto_replay(types::NodeId sender,
		                                                            std::uint8_t key_id,
		                                                            types::RestartEpoch epoch);
		void clear_crypto_replay_for(types::NodeId sender,
		                             std::optional<types::RestartEpoch> keep_epoch = std::nullopt);
		[[nodiscard]] bool is_rx_suite_supported(types::SecuritySuite suite) const noexcept;
		[[nodiscard]] Status verify_rx_security(helpers::Span<std::uint8_t> datagram,
		                                        const wire::MessageView& view,
		                                        CryptoReplaySlot*& out_replay_slot
#if LICOM_ENABLE_KEY_PERMISSIONS
											   ,bool& out_has_key_perms,
												security::KeyPermissions& out_key_perms
#endif
		);

		std::array<CryptoReplaySlot, kMaxCryptoReplaySlots> crypto_replay_{};

		[[nodiscard]] static std::uint16_t compiled_suites_mask() noexcept;
		[[nodiscard]] bool is_tx_suite_compatible(types::SecuritySuite suite, types::NodeId dest_id,
		                                          const state::PeerEntry* peer,
		                                          types::SecurityPolicy required_policy,
		                                          std::optional<std::uint8_t> key_id_override,
		                                          const interfaces::KeyMetadata* override_meta,
		                                          std::uint8_t& out_key_id) const;
		[[nodiscard]] Status prepare_tx_security(types::NodeId dest_id,
		                                         std::optional<std::uint8_t> key_id_override,
		                                         TxSecurityContext& out_ctx);
		[[nodiscard]] Status begin_tx_message(wire::MessageBuilder& builder,
		                                      const wire::CommonHeader& hdr, types::NodeId dest_id,
		                                      std::optional<std::uint8_t> key_id_override,
		                                      TxSecurityContext& out_ctx);
		[[nodiscard]] Status finish_tx_message(const wire::MessageBuilder& builder,
		                                       const TxSecurityContext& ctx,
		                                       helpers::Span<std::uint8_t> buf,
		                                       helpers::Span<const std::uint8_t>& out_datagram);
		[[nodiscard]] Status reprotect_retransmit(state::InflightEntry& entry);
#endif

#if LICOM_ENABLE_TIMING
		/** @brief Writes the set TIMING modifiers. Must directly precede the target section. */
		[[nodiscard]] static Status write_timing(wire::MessageBuilder& builder,
		                                         types::TimingType type,
		                                         const std::optional<types::Duration>& time);
		[[nodiscard]] static Status
		write_timestamp(wire::MessageBuilder& builder,
		                const std::optional<std::uint32_t>& timestamp_us);
		[[nodiscard]] Status write_publish_timing(wire::MessageBuilder& builder,
		                                          const PublishOptions& opts) const;
		[[nodiscard]] bool misses_delivery_deadline(const state::SectionModifiers& mods) const;

		// Messages NACKed for TIMING, so their retransmissions are not ACKed as duplicates.
		struct TimingNack {
			bool used = false;
			types::NodeId sender{};
			types::SequenceNumber seq{};
			types::RestartEpoch epoch{};
		};
		void remember_timing_nack(const wire::CommonHeader& header);
		[[nodiscard]] bool was_timing_nacked(const wire::CommonHeader& header) const;

		std::array<TimingNack, config::kMaxInflight> timing_nacks_{};
		std::size_t next_timing_nack_ = 0u;

		// UPDATE_DEADLINE supervision, one slot per (sender, topic).
		struct UpdateWatch {
			bool armed = false;
			types::NodeId sender{};
			types::TopicId topic{};
			std::uint32_t due_ms = 0u;
		};
		/** @brief Re-arms for this sample; true if the previous deadline had already passed. */
		[[nodiscard]] bool watch_update_deadline(types::NodeId sender, types::TopicId topic,
		                                         const state::SectionModifiers& mods);
		void report_update_miss(types::TopicId topic, types::NodeId sender);
		void expire_update_watches(std::uint32_t now_ms);
		void clear_update_watches_for(types::NodeId sender);
		void clear_update_watches_for_topic(types::TopicId topic);

		std::array<UpdateWatch, config::kMaxUpdateDeadlines> update_watches_{};
		std::uint32_t rx_time_us_ = 0u;  // Reception time of the message being dispatched.
		std::uint32_t delivery_us_ = 0u; // Time its dispatch started.
		DeadlineMissCallback on_deadline_miss_ = nullptr;
		void* on_deadline_miss_ctx_ = nullptr;
#endif

#if LICOM_ENABLE_DIAG
		template <std::uint16_t EndpointId>
		static types::ResponseStatus diag_trampoline(helpers::Span<const std::uint8_t> payload,
		                                             helpers::Span<std::uint8_t> out_buf,
		                                             std::size_t& out_len,
		                                             const RequestRxContext& ctx);
		[[nodiscard]] static std::array<state::EndpointEntry, 5u>
		make_builtin_diag_table(Node* self);
		types::ResponseStatus handle_diag_endpoint(types::EndpointId endpoint_id,
		                                           helpers::Span<const std::uint8_t> req_payload,
		                                           helpers::Span<std::uint8_t> resp_buf,
		                                           std::size_t& resp_len,
		                                           const RequestRxContext& ctx);

		std::uint32_t boot_ms_ = 0u;
		services::DiagCounters diag_counters_{};
		bool pending_diag_reset_ = false;
#endif

#if LICOM_ENABLE_OTA
		struct OtaSessionState {
			bool active = false;
			std::uint16_t session_id = 0u;
			types::NodeId owner{};
			std::uint32_t image_size = 0u;
			std::uint32_t target_version = 0u;
			std::uint16_t accepted_max_chunk = 0u;
			std::uint32_t expected_offset = 0u;
			std::uint32_t last_activity_ms = 0u;
			std::array<std::uint8_t, services::kOtaMaxDigestSize> digest{};
			std::size_t digest_len = 0u;
		};

		template <std::uint16_t EndpointId>
		static types::ResponseStatus ota_trampoline(helpers::Span<const std::uint8_t> payload,
		                                            helpers::Span<std::uint8_t> out_buf,
		                                            std::size_t& out_len,
		                                            const RequestRxContext& ctx);
		[[nodiscard]] static std::array<state::EndpointEntry, 4u>
		make_builtin_ota_table(Node* self);
		types::ResponseStatus handle_ota_endpoint(types::EndpointId endpoint_id,
		                                          helpers::Span<const std::uint8_t> req_payload,
		                                          helpers::Span<std::uint8_t> resp_buf,
		                                          std::size_t& resp_len,
		                                          const RequestRxContext& ctx);
		void clear_ota_session();
		void expire_ota_session(std::uint32_t now_ms);

		OtaSessionState ota_session_{};
		std::uint16_t next_ota_session_id_ = 1u;

		struct OtaClientTransfer {
			enum class Phase : std::uint8_t {
				Idle = 0,
				BeginSent = 1,
				ChunkSent = 2,
				VerifySent = 3,
			};

			Phase phase = Phase::Idle;
			types::NodeId dest{};
			helpers::Span<const std::uint8_t> image{};
			std::uint16_t session_id = 0u;
			std::uint16_t chunk_size = 0u;
			std::uint32_t offset = 0u;
			std::uint8_t stall_count = 0u;
			RequestOptions opts{};
			state::ResponseCallback on_done = nullptr;
			state::RequestFailureCallback on_fail = nullptr;
			void* user_ctx = nullptr;
		};

		[[nodiscard]] Status start_ota_update(types::NodeId dest_id,
		                                      helpers::Span<const std::uint8_t> image,
		                                      std::uint32_t target_firmware_version,
		                                      helpers::Span<const std::uint8_t> digest,
		                                      std::uint16_t requested_max_chunk,
		                                      state::ResponseCallback on_done,
		                                      state::RequestFailureCallback on_fail,
		                                      RequestOptions opts);
		void send_next_ota_update_chunk();
		void finish_ota_update_err(types::ResponseStatus status,
		                           helpers::Span<const std::uint8_t> payload,
		                           const ResponseRxContext& ctx);
		void finish_ota_update_fail(types::NackReason reason, const RequestFailureContext& ctx);
		static void on_ota_update_begin_resp(types::ResponseStatus status,
		                                     helpers::Span<const std::uint8_t> payload,
		                                     const ResponseRxContext& ctx);
		static void on_ota_update_chunk_resp(types::ResponseStatus status,
		                                     helpers::Span<const std::uint8_t> payload,
		                                     const ResponseRxContext& ctx);
		static void on_ota_update_verify_resp(types::ResponseStatus status,
		                                      helpers::Span<const std::uint8_t> payload,
		                                      const ResponseRxContext& ctx);
		static void on_ota_update_fail(types::NackReason reason,
		                               const RequestFailureContext& ctx);

		OtaClientTransfer ota_client_{};
#endif

		/** @brief Table entry for @p topic, or nullptr. */
		[[nodiscard]] const state::TopicEntry* find_topic_entry(types::TopicId topic) const;

		// Local update deadlines, indexed like topic_handlers_.
		struct LocalWatch {
			bool armed = false;
			types::NodeId sender{};
			std::uint32_t due_ms = 0u;
		};
		[[nodiscard]] bool watch_local_deadline(const state::TopicEntry& entry,
		                                        types::NodeId sender);
		void expire_local_watches(std::uint32_t now_ms);
		void clear_local_watch(types::TopicId topic);

		std::array<LocalWatch, config::kMaxSubscriptions> local_watches_{};

		// Platform dependencies
		interfaces::ITransport& transport_;
		interfaces::IClock& clock_;
		interfaces::IStorage& storage_;
		interfaces::IRandom& random_;
		interfaces::ICryptoBackend* crypto_ = nullptr;
		interfaces::IKeyStore* key_store_ = nullptr;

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
		std::size_t active_server_requests_ = 0u;
		bool piggybacked_ack_sent_ = false;

#if LICOM_ENABLE_KEY_PERMISSIONS
		bool rx_has_key_perms_ = false;
		security::KeyPermissions rx_key_perms_ = security::perms::None;
#endif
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

		std::uint32_t rx_ms_ = 0u; // Reception time (ms) of the message being dispatched.

		// Reusable static RX/TX datagram buffers
#if LICOM_RX_QUEUE_SLOTS > 0
		RxQueueType rx_queue_{};
		RxQueueType::Slot* filling_ = nullptr; // Slot of the datagram being admitted.
		bool polling_ = false;
#else
		std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx_buf_{};
#endif
		std::array<std::uint8_t, LICOM_MAX_MESSAGE> tx_buf_{};
	};

} // namespace licom
