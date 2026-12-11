// The serial ↔ TCP agent: owns the ports, arbitrates controllers and moves bytes without interpreting them.
#pragma once

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "portgate/arbiter.hpp"
#include "portgate/config.hpp"
#include "portgate/events.hpp"
#include "portgate/link.hpp"
#include "portgate/platform.hpp"
#include "portgate/pq.hpp"
#include "portgate/state.hpp"
#include "portgate/transport.hpp"
#include "portgate/virtual_com.hpp"

namespace portgate {

enum class LogLevel { Debug, Info, Warning, Error };

using Logger = std::function<void(LogLevel, const std::string&)>;
/// Receives every semaphore and security event; returns it with the id and time assigned by the event log.
using EventSink = std::function<Event(Event)>;
/// Receives each captured record (plain CBOR) of a port with capture enabled; the supervisor seals and stores it.
using CaptureSink = std::function<void(const std::string& port_id, const cbor::Value& record)>;

struct PortStatus {
    std::string port_id;
    std::string instrument_id;
    std::string device;
    bool open = false;
    std::string owner;
    std::uint32_t generation = 0;
    std::size_t queued = 0;
    bool closed = false;
    std::uint64_t quarantine_ms = 0;  // remaining
    bool withdrawing = false;
};

class Agent {
public:
    Agent(AgentConfig config, Logger logger, TlsMaterial tls = {}, EventSink sink = {});
    ~Agent();
    Agent(const Agent&) = delete;
    Agent& operator=(const Agent&) = delete;

    /// Opens the listener and starts the port and connection threads.
    bool start(std::string& error);
    /// Housekeeping loop (leases, queue deadlines, handovers, heartbeats) until `stop` becomes true.
    void run(const std::atomic<bool>& stop);
    void shutdown();

    std::uint16_t listen_port() const { return listener_.port(); }
    const Id128& epoch() const { return epoch_; }

    // Administration (called by the supervisor).
    std::vector<PortStatus> status();
    bool revoke_port(const std::string& port_id, const std::string& actor, std::string& error);
    bool reopen_port(const std::string& port_id, const std::string& actor, std::string& error);
    bool prepare_retirement(const std::string& port_id, const std::string& actor, const std::string& reason,
                            bool withdraw, std::string& error);
    bool unblock(const std::string& controller_id, const std::string& actor);
    /// Must be set before start(): durable capture of the ports that enable it.
    void set_capture_sink(CaptureSink sink) { capture_sink_ = std::move(sink); }
    /// Applies a configuration that differs only in devices (serial settings, path, endpoint) without restarting the
    /// Link endpoint: each changed port is reopened by its own thread. Returns false when a restart is required.
    bool reconfigure(const AgentConfig& next);
    /// Serves an outbound connection whose server answered Hello as a controller (`pending` holds that Hello and any
    /// following units already decoded). Blocks until the connection ends.
    void adopt(std::unique_ptr<Transport> transport, std::vector<link::Unit> pending, link::Decoder decoder);

private:
    friend struct AgentTestPeer;
    struct Connection {
        ConnectionId id = 0;
        std::unique_ptr<Transport> transport;
        // Encoded units waiting for the writer thread of the connection: a slow peer never blocks the sender (the port
        // thread, the arbitration or other connections).
        std::mutex outbox_mutex;
        std::condition_variable outbox_changed;
        std::deque<std::vector<std::uint8_t>> outbox;
        std::size_t outbox_bytes = 0;
        bool writing = false;      // the writer is sending a unit taken from the outbox
        bool closing = false;      // no more units are queued; the writer drains and leaves
        bool writer_done = false;
        std::atomic<std::uint64_t> dropped_observed{0};
        std::string controller_id;
        std::string peer;
        bool hello = false;
        bool outbound = false;  // opened by the agent toward the server (agent-initiated mode)
        std::uint16_t local_port = 0;
        std::string local_controller;
        std::atomic<bool> alive{true};
        std::atomic<std::uint64_t> last_rx_ms{0};
        // EDC #712: the post-quantum layer over the TLS transport (null without it), owned by `transport`.
        pq::LayeredTransport* pq = nullptr;
        bool pq_offered = false;
    };

    struct Handover {
        std::uint64_t id = 0;
        ConnectionId requester = 0;
        std::string requester_id;
        std::uint64_t request_id = 0;
        ConnectionId owner = 0;
        std::uint64_t deadline = 0;
    };

    struct Port {
        std::uint16_t index = 0;
        PortConfig config;
        std::unique_ptr<platform::Device> device;
        std::unique_ptr<Arbiter> arbiter;
        std::mutex write_mutex;
        std::mutex read_mutex;
        std::atomic<bool> open{false};
        std::uint64_t rx_seq = 0;
        std::uint64_t rx_offset = 0;
        std::uint64_t tx_version = 0;
        std::uint64_t unowned_rx = 0;
        bool last_write_unknown = false;
        std::thread reader;
        std::optional<Handover> handover;
        std::map<std::string, std::uint64_t> last_handover;  // controller -> monotonic ms
        std::uint32_t logged_generation = 0;
        std::optional<DeviceConfig> pending_device;  // hot reconfiguration applied by the port thread
        std::uint64_t capture_offset[2] = {0, 0};  // all bytes per direction (0 instrument→agent, 1 agent→instrument)
        std::uint64_t observe_seq = 0;
        std::vector<ConnectionId> observers;
        std::map<ConnectionId, std::uint64_t> observation_drops;
        struct SoftTakeover {
            ConnectionId requester = 0, owner = 0;
            std::uint64_t request = 0, token = 0, sequence = 0, tx_version = 0, deadline = 0;
            std::uint32_t generation = 0;
            bool pausing = false;
            std::string reason;
            std::string requester_name, owner_name;
        };
        std::optional<SoftTakeover> soft;
        std::map<std::pair<ConnectionId, std::uint64_t>, std::pair<bool, std::string>> soft_results;
        std::vector<std::uint8_t> observed_state;  // last PortState sent to the observers (encoded map)
    };

    struct KillRecord {
        std::string controller;
        std::uint16_t port = 0;
        std::uint64_t contest_until_utc = 0;
        bool contested = false;
    };

    void accept_loop();
    bool start_virtual_frontends(std::string& error);
    void serve_virtual(std::unique_ptr<Transport> transport, std::uint16_t port, const std::string& controller);
    void serve(platform::Socket socket);
    bool authorize(const std::shared_ptr<Connection>& connection, const std::string& controller_id, std::string& reason) const;
    void connection_loop(std::shared_ptr<Connection> connection, link::Decoder decoder, std::vector<link::Unit> pending);
    void port_loop(Port& port);
    void handle(const std::shared_ptr<Connection>& connection, const link::Unit& unit);
    void accept_post_quantum(const std::shared_ptr<Connection>& connection, const link::Unit& unit, const cbor::Value& map);
    void handle_serial_data(const std::shared_ptr<Connection>& connection, Port& port, const link::Unit& unit);
    void soft_kill(const std::shared_ptr<Connection>& connection, Port& port, const cbor::Value& map, std::uint64_t now);
    void finish_soft(Port& port, bool transferred, const std::string& code);
    void advance_soft(Port& port);
    void virtual_paused(const std::shared_ptr<Connection>& connection, Port& port, const cbor::Value& map);
    void drop(const std::shared_ptr<Connection>& connection, const std::string& reason);

    // Semaphore extensions; all called with `mutex_` held.
    void request_handover(const std::shared_ptr<Connection>& connection, Port& port, const cbor::Value& map, std::uint64_t now);
    void answer_handover(const std::shared_ptr<Connection>& connection, Port& port, const cbor::Value& map, std::uint64_t now);
    void kill_switch(const std::shared_ptr<Connection>& connection, Port& port, const cbor::Value& map, std::uint64_t now);
    void observe(const std::shared_ptr<Connection>& connection, Port& port, const cbor::Value& map);
    /// Copies traffic to the capture and to the observers of the port (called without mutex_).
    void tap(Port& port, std::uint8_t direction, const std::uint8_t* data, std::size_t size);
    void contest(const std::shared_ptr<Connection>& connection, Port& port, const cbor::Value& map, std::uint64_t now,
                 std::vector<std::shared_ptr<Connection>>& to_drop);
    void finish_handover(Port& port, bool yielded, const std::string& code);
    bool has_right(const Port& port, const std::string& controller_id, std::uint32_t right) const;
    bool strongly_authenticated(const Connection& connection) const;
    Event emit(Event event);
    void broadcast(Port& port, const Event& event);

    /// Sends the arbiter decisions. Must be called with `mutex_` held.
    void dispatch(Port& port, const std::vector<ArbiterEvent>& events);

    /// Sends PortState to the observers of the port when it changed (or to `only` unconditionally). Called with `mutex_` held.
    void publish_state(Port& port, const std::shared_ptr<Connection>& only = nullptr);

    /// Queues the unit for the writer thread and returns at once. A droppable unit (observed traffic) is discarded when
    /// the connection is behind by more than kObserverBacklog; any other unit past kOutboxLimit drops the connection.
    void send(const std::shared_ptr<Connection>& connection, const link::Unit& unit, bool droppable = false);
    void start_writer(const std::shared_ptr<Connection>& connection);
    void writer_loop(std::shared_ptr<Connection> connection);
    /// Lets the writer flush what is queued (bounded wait) and closes the transport.
    static void close_writer(Connection& connection, int wait_ms);
    void send_error(const std::shared_ptr<Connection>& connection, const std::string& code, std::uint64_t request_id, const std::string& detail,
                    std::uint16_t channel = 0);
    void send_hello(const std::shared_ptr<Connection>& connection);
    Port* port_for(std::uint16_t channel);
    Port* port_by_id(const std::string& port_id);
    std::shared_ptr<Connection> connection_by_id(ConnectionId id);
    std::string controller_of(ConnectionId id);

    void log(LogLevel level, const std::string& message) const { if (logger_) logger_(level, message); }

    AgentConfig config_;
    Logger logger_;
    TlsMaterial tls_material_;
    EventSink sink_;
    CaptureSink capture_sink_;
    Id128 epoch_{};
    platform::Listener listener_;
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;
    std::vector<std::unique_ptr<VirtualComListener>> virtual_frontends_;
    std::mutex mutex_;  // connections_, port arbitration, port counters and security state
    std::map<ConnectionId, std::shared_ptr<Connection>> connections_;
    std::vector<std::unique_ptr<Port>> ports_;
    ConnectionId next_connection_ = 1;
    std::atomic<int> active_connections_{0};
    std::unique_ptr<TlsServer> tls_;
    std::uint64_t next_local_event_ = 1;
    std::uint64_t next_handover_ = 1;
    std::uint64_t next_soft_ = 1;
    std::map<std::string, std::uint64_t> blocked_;    // controller -> monotonic ms until which Hello is refused
    std::map<std::string, std::uint64_t> last_kill_;  // controller -> monotonic ms of its last kill switch
    std::map<std::uint64_t, KillRecord> kills_;       // kill-switch event id -> record
};

}  // namespace portgate
