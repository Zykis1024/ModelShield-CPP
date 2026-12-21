#include "service.hpp"
#include "admission.hpp"
#include "channel.hpp"
#include "process_stats.hpp"
#ifdef MODELSHIELD_ISOLATION
#include "isolation.hpp"
#include "runtime_watch.hpp"
#endif

#include <cpp-httplib/httplib.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <csignal>
#include <cstdlib>
#ifdef __linux__
#include <link.h>
#endif
#include <iostream>
#include <mutex>
#include <set>
#include <thread>

namespace modelshield::http {
int number(std::string_view value, int low, int high) {
    int n = 0;
    const char* end = value.data() + value.size();
    auto parsed = std::from_chars(value.data(), end, n);
    if (parsed.ec != std::errc{} || parsed.ptr != end || n < low || n > high) {
        throw std::invalid_argument("invalid_number");
    }
    return n;
}

namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Json = nlohmann::json;
using httplib::Request;
using httplib::Response;
using Handled = httplib::Server::HandlerResponse;
constexpr char model_name[] = "modelshield-local";
constexpr char chat_route[] = "/v1/chat/completions";
constexpr std::size_t body_limit = 128 * 1024;
std::atomic_bool stopping{false};
static_assert(std::atomic_bool::is_always_lock_free);
void interrupt(int) { stopping.store(true); }

enum class State { starting, loading, ready, failed, stopping };
const char* label(State state) {
    switch (state) {
        case State::starting: return "starting";
        case State::loading: return "loading";
        case State::ready: return "ready";
        case State::failed: return "failed";
        case State::stopping: return "stopping";
    }
    return "failed";
}

void log_event(const Json& event) {
    static std::mutex lock;
    std::lock_guard guard(lock);
    std::cout << event.dump() << std::endl;
}

// Enabled only by the container acceptance harness. Never expose addresses,
// model paths, or the process environment in HTTP responses or evidence.
void observe_libraries(const char* point) {
#ifdef __linux__
    const auto* enabled = std::getenv("MODELSHIELD_OBSERVE_LIBRARIES");
    if (!enabled || std::string_view(enabled) != "1") return;
    std::set<std::string> names;
    const auto visit = [](dl_phdr_info* info, std::size_t, void* opaque) noexcept -> int {
        try {
            const std::string_view path = info->dlpi_name ? info->dlpi_name : "";
            if (path.empty() || path == "linux-vdso.so.1") return 0;
            if (!path.starts_with("/lib/") && !path.starts_with("/lib64/")) return 1;
            return static_cast<std::set<std::string>*>(opaque)->emplace(path.substr(1)).second ? 0 : 1;
        } catch (...) {
            return 1;
        }
    };
    if (dl_iterate_phdr(visit, &names) != 0) names.clear();
    log_event({{"event", "library_snapshot"}, {"point", point}, {"files", names}});
#else
    (void)point;
#endif
}

void respond(Response& res, int code, const Json& data) {
    res.status = code;
    res.set_header("Cache-Control", "no-store");
    res.set_content(data.dump(-1, ' ', false, Json::error_handler_t::replace), "application/json");
}

void error(Response& res, int status, const char* code, const char* message) {
    respond(res, status, {{"error", {{"code", code}, {"message", message}}}});
}

struct Invalid {};
void require(bool condition) {
    if (!condition) throw Invalid{};
}

std::string content(const Json& value) {
    require(value.is_string());
    const auto& text = value.get_ref<const std::string&>();
    const auto first = text.find_first_not_of(" \t\n\r\f\v");
    require(first != std::string::npos && text.find('\0') == std::string::npos);
    auto trimmed = text.substr(first, text.find_last_not_of(" \t\n\r\f\v") - first + 1);
    // JSON parsing has already validated UTF-8. Count scalar values, not bytes.
    require(std::count_if(trimmed.begin(), trimmed.end(), [](unsigned char c) {
        return (c & 0xc0) != 0x80;
    }) <= 4096);
    return trimmed;
}

std::vector<ChatMessage> parse(const std::string& body, GenerationOptions& options) {
    std::vector<std::set<std::string>> keys;
    auto data = Json::parse(body, [&](int depth, Json::parse_event_t event, Json& v) {
        require(depth <= 6);
        if (event == Json::parse_event_t::object_start) keys.emplace_back();
        if (event == Json::parse_event_t::key) require(keys.back().insert(v.get<std::string>()).second);
        if (event == Json::parse_event_t::object_end) keys.pop_back();
        return true;
    });
    require(data.is_object() && data.contains("model") && data.at("model") == model_name &&
            data.contains("messages") && data.at("messages").is_array());
    for (const auto& item : data.items()) {
        require(item.key() == "model" || item.key() == "messages" ||
                item.key() == "stream" || item.key() == "max_tokens");
    }
    if (data.contains("stream")) require(data.at("stream").is_boolean() && data.at("stream") == false);
    if (data.contains("max_tokens")) {
        const auto& count = data.at("max_tokens");
        require(count.is_number_unsigned());
        const auto limit = count.get<std::uint64_t>();
        require(limit >= 1 && limit <= static_cast<std::uint64_t>(options.max_tokens));
        options.max_tokens = static_cast<int>(limit);
    }
    const auto& messages = data.at("messages");
    require(!messages.empty() && messages.size() <= 32);
    std::vector<ChatMessage> chat;
    bool user = true;
    for (const auto& msg : messages) {
        require(msg.is_object() && msg.size() == 2 && msg.contains("role") &&
                msg.contains("content") && msg.at("role").is_string());
        auto role = msg.at("role").get<std::string>();
        if (!(chat.empty() && role == "system")) {
            require(role == (user ? "user" : "assistant"));
            user = !user;
        }
        chat.push_back({std::move(role), content(msg.at("content"))});
    }
    require(chat.back().role == "user");
    return chat;
}

struct Service {
    explicit Service(const Config& conf) : config(conf), gate(conf.contexts) {}
    Config config;
    std::unique_ptr<Channel> channel;
    std::atomic<State> state{State::starting};
    std::atomic_uint64_t next_id{0}, attempts{0}, loads{0};
    Admission gate;
    std::array<Generator, 2> generators;  // published once by the ready state transition

#ifdef MODELSHIELD_ISOLATION
    runtime::Watch watch;
    std::atomic_bool alerted{false};
    runtime::Snapshot snapshot() {
        auto current = watch.read();
        if (current.reason != "none" && !alerted.exchange(true))
            log_event({{"event", "runtime_watch"}, {"status", current.status()},
                       {"reason", current.reason}, {"checks", current.checks}});
        return current;
    }
    bool quarantined() { return snapshot().reason != "none"; }
#else
    bool quarantined() const { return false; }
#endif

    void complete(const Request& req, Response& res) {
        const auto start = Clock::now();
        Channel::Grant grant;
        const auto deny = [&] { error(res, 503, "runtime_untrusted", "Runtime verification failed."); };
        const auto current = state.load();
        if (quarantined()) return deny();
        if (current != State::ready || stopping) {
            return error(res, 503, "model_not_ready", "Model is not ready.");
        }
        if (config.release) {
            constexpr auto pin = "X-ModelShield-Manifest";
            if (req.get_header_value_count(pin) != 1 ||
                req.get_header_value(pin) != config.release->digest) return deny();
            if (channel && !channel->authorize(req, config.release->digest, grant)) {
                log_event({{"event","grant_denied"}});
                return error(res, 403, "runtime_untrusted", "Request authorization failed.");
            }
            res.set_header(pin, config.release->digest);
        }
        auto options = config.inference;
        int timeout = config.timeout_ms;
        std::vector<ChatMessage> messages;
        try {
            if (req.has_header("X-Timeout-Ms")) {
                require(req.get_header_value_count("X-Timeout-Ms") == 1);
                timeout = number(req.get_header_value("X-Timeout-Ms"), 1, timeout);
            }
            messages = parse(req.body, options);
        } catch (const Json::exception&) {
            return error(res, 400, "invalid_json", "Invalid JSON.");
        } catch (const Invalid&) {
            return error(res, 422, "invalid_request", "Invalid chat request.");
        } catch (const std::invalid_argument&) {
            return error(res, 422, "invalid_request", "Invalid timeout.");
        }
        options.deadline = start + std::chrono::milliseconds(timeout);
        // The handler owns the socket until synchronous generate() has joined
        // all CPU work. Limit socket probes to one per 5 ms inside a batch.
        std::atomic_bool disconnected{false};
        std::atomic<Clock::rep> next_probe{start.time_since_epoch().count()};
        const auto closed = [&] {
            if (stopping || disconnected || quarantined()) return true;
            if (req.is_connection_closed()) disconnected = true;
            return disconnected.load();
        };
        Admission::Lease lease(gate);
        const auto enqueued = Clock::now();
        switch (lease.enter(config.queue_limit, start + std::chrono::milliseconds(timeout), closed)) {
        case Admission::Result::full:
            res.set_header("Retry-After", "1");
            return error(res, 503, "model_busy", "Model is busy.");
        case Admission::Result::timeout:
            return error(res, 504, "generation_timeout", "Generation timed out.");
        case Admission::Result::cancelled:
            return error(res, 503, "generation_cancelled", "Generation cancelled.");
        case Admission::Result::acquired:
            break;
        }
        const auto wait = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - enqueued);
        if (channel && config.queue_limit && !channel->current(req, grant)) {
            return error(res, 403, "runtime_untrusted", "Request authorization failed.");
        }
        options.cancelled = closed;
        options.cpu_cancelled = [&] {
            if (stopping || disconnected) return true;
            const auto now = Clock::now();
            auto next = next_probe.load();
            if (now.time_since_epoch().count() < next ||
                !next_probe.compare_exchange_strong(next, (now + 5ms).time_since_epoch().count())) {
                return false;
            }
            return closed();
        };
        const auto serial = ++attempts;
        Json event = Json::object();
        if (config.contexts > 1) event["slot"] = lease.slot();
        if (config.queue_limit) event["queue_us"] = wait.count();
        const char* outcome = "ok";
        try {
            options.checkpoint();
            const auto output = generators[lease.slot()](messages, options);
            observe_libraries("generated");
            options.checkpoint();
            if (output.text.empty() || (output.finish_reason != "length" && output.finish_reason != "stop")) {
                throw InferenceError("invalid_output");
            }
            if (config.metrics) {
                event["prompt_tokens"] = output.prompt_tokens;
                event["generated_tokens"] = output.generated_tokens;
                event["first_token_ms"] = output.first_token_ms;
                event["decode_ms"] = output.decode_ms;
                event["total_ms"] = output.total_ms;
                event["initial_kv_position"] = output.initial_kv_position;
            }
            Json choice = {{"index", 0}, {"finish_reason", output.finish_reason},
                           {"message", {{"role", "assistant"}, {"content", output.text}}}};
            respond(res, 200, {{"model", model_name}, {"choices", Json::array({choice})}});
        } catch (const InferenceError& ex) {
            const std::string_view reason = ex.what();
            if (reason == "generation_timeout") {
                outcome = "timeout";
                error(res, 504, "generation_timeout", "Generation timed out.");
            } else if (reason == "generation_cancelled") {
                outcome = "cancelled";
                error(res, 503, "generation_cancelled", "Generation cancelled.");
            } else if (reason == "context_overflow" || reason == "invalid_messages") {
                outcome = "invalid_input";
                error(res, 422, "invalid_input", "Input exceeds model limits.");
            } else {
                outcome = "error";
                error(res, 500, "inference_failed", "Inference failed.");
            }
        } catch (...) {
            outcome = "error";
            error(res, 500, "inference_failed", "Inference failed.");
        }
        if (quarantined()) {
            outcome = "runtime_untrusted";
            deny();
        }
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start);
        event.update({{"event", "generation"}, {"serial", serial}, {"status", outcome},
                      {"request_id", res.get_header_value("X-Request-ID")}, {"elapsed_ms", elapsed.count()}});
        if (config.metrics) {
            try {
                event["rss_kib"] = stats::resident_kib();
                event["peak_kib"] = stats::peak_kib();
                event["fds"] = stats::descriptors();
            } catch (const std::exception&) {
                // A failed sample invalidates the experiment, not the client's response.
                event["metrics_error"] = true;
            }
        }
        log_event(event);
    }
};

void routes(httplib::Server& server, Service& service) {
    server.new_task_queue = [] { return new httplib::ThreadPool(4, 4, 16); };
    server.set_payload_max_length(body_limit);
    server.set_read_timeout(5s).set_write_timeout(5s).set_keep_alive_max_count(service.channel ? 32 : 1);
    server.set_pre_routing_handler([&](const Request& req, Response& res) {
        if (service.channel && req.path != "/readyz" && req.path != "/healthz" &&
            !service.channel->gateway(req)) {
            error(res, 403, "runtime_untrusted", "Identity not authorized.");
            return Handled::Handled;
        }
        auto id = req.get_header_value("X-Request-ID");
        if (req.get_header_value_count("X-Request-ID") > 1 || id.size() > 64 ||
            id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
                != std::string::npos) {
            error(res, 422, "invalid_request", "Invalid request ID.");
            return Handled::Handled;
        }
        if (id.empty()) id = "ms-" + std::to_string(++service.next_id);
        res.set_header("X-Request-ID", id);
        if (req.target != req.path) {
            error(res, 400, "invalid_target", "Use a plain endpoint path.");
            return Handled::Handled;
        }
        if (req.path == chat_route && req.method == "POST") {
            const auto type = req.get_header_value("Content-Type");
            if (req.get_header_value_count("Content-Type") != 1 || req.has_header("Content-Encoding") ||
                (type != "application/json" && type != "application/json; charset=utf-8")) {
                error(res, 415, "unsupported_media_type", "Expected application/json.");
                return Handled::Handled;
            }
        }
        return Handled::Unhandled;
    });
    server.set_exception_handler([](const Request&, Response& res, std::exception_ptr) {
        error(res, 500, "internal_error", "Internal service error.");
    });
    server.set_error_handler([](const Request&, Response& res) {
        if (res.body.empty()) {
            if (res.status == 413) error(res, 413, "body_too_large", "Request body is too large.");
            else if (res.status == 404) error(res, 404, "not_found", "Unknown endpoint.");
            else error(res, res.status, "http_error", "HTTP request failed.");
        }
    });
    server.Get("/healthz", [](const Request&, Response& res) {
        respond(res, 200, {{"status", "live"}});
    });
#ifdef MODELSHIELD_ISOLATION
    server.Get("/runtimez", [&](const Request&, Response& res) {
        const auto sample = service.snapshot();
        respond(res, 200, {{"status", sample.status()}, {"reason", sample.reason},
                           {"checks", sample.checks}});
    });
#endif
    if (service.config.release) {
        server.Get("/releasez", [&](const Request&, Response& res) {
            if (service.state != State::ready || stopping || service.quarantined())
                return error(res, 503, "model_not_ready", "Replica unavailable.");
            const auto& release = *service.config.release;
            const auto& pkg = release.package;
            const auto& publication = pkg.publication.value();
            Json data = {{"model", pkg.model_id}, {"version", pkg.model_version},
                               {"sequence", publication.sequence}, {"key_id", publication.key_id},
                               {"publisher", publication.publisher}, {"manifest", release.digest},
                               {"busy", service.gate.busy()}};
            if (service.channel) data["boot"] = service.channel->boot();
            respond(res, 200, data);
        });
    }
    if (service.channel) {
        server.Get("/workloadz", [&](const Request&, Response& res) {
            res.set_content(service.channel->status().dump(), "application/json");
        });
    }
    server.Get("/readyz", [&](const Request&, Response& res) {
        const auto current = service.state.load();
        const auto state = stopping ? State::stopping :
                           service.quarantined() ? State::failed : current;
        const auto [active, queued] = service.gate.snapshot();
        Json data = {{"status", label(state)}, {"busy", active == service.config.contexts},
                     {"loads", service.loads.load()}, {"attempts", service.attempts.load()}};
        if (service.config.contexts > 1) data["active"] = active;
        if (service.config.shared_weights) data["shared_weights"] = true;
        if (service.config.queue_limit) data["queued"] = queued;
        respond(res, state == State::ready ? 200 : 503, data);
    });
    server.Post(chat_route, [&](const Request& req, Response& res) { service.complete(req, res); });
}
}  // namespace

int probe(std::string_view kind, int port, bool secure) {
    if (kind != "live" && kind != "ready") return 2;
    httplib::Client client(secure ? "https://127.0.0.1:" + std::to_string(port)
                                  : "http://127.0.0.1:" + std::to_string(port),
                           secure ? "/channel/probe.crt" : "", secure ? "/channel/probe.key" : "");
    if (secure) client.set_ca_cert_path("/channel/servers.crt");
    client.set_connection_timeout(1, 0);
    client.set_read_timeout(1, 0);
    client.set_write_timeout(1, 0);
    const auto response = client.Get(kind == "live" ? "/healthz" : "/readyz");
    if (!response || response->status != 200) return 1;
    const auto body = Json::parse(response->body, nullptr, false);
    return body.is_object() && body.contains("status") && body["status"] == kind ? 0 : 1;
}

int serve(const Config& config, const Loader& load) {
    // Preserve a worker for probes even when every engine and queue slot is occupied.
    if (config.shared_weights && config.contexts != 2)
        throw std::invalid_argument("invalid_weight_mode");
    if (!config.contexts || config.contexts > 2 || config.contexts + config.queue_limit > 3 ||
        (config.contexts > 1 && (config.internal_network || config.release || config.metrics ||
                                config.inference.threads > 16 || config.inference.context > 4096)))
        throw std::invalid_argument("invalid_context_budget");
#ifdef MODELSHIELD_ISOLATION
    if (config.contexts != 1) throw std::invalid_argument("invalid_isolation_profile");
#endif
    if (config.queue_limit > 2) throw std::invalid_argument("invalid_queue_limit");
#ifdef MODELSHIELD_ISOLATION
    isolation::preflight();
#endif
    std::signal(SIGPIPE, SIG_IGN);
    std::signal(SIGTERM, interrupt);
    std::signal(SIGINT, interrupt);
    Service service(config);
    std::unique_ptr<httplib::Server> listener_server;
    if (!config.data_slot.empty()) {
        service.channel = std::make_unique<Channel>(config.data_slot);
        listener_server = std::make_unique<httplib::SSLServer>(
            [&](httplib::tls::ctx_t raw) { return service.channel->setup(raw); });
    } else {
        listener_server = std::make_unique<httplib::Server>();
    }
    auto& server = *listener_server;
    if (!server.is_valid()) throw std::runtime_error("invalid_listener");
    routes(server, service);
    const char* host = config.internal_network ? "0.0.0.0" : "127.0.0.1";
    int port = config.port;
    if (port == 0) port = server.bind_to_any_port(host);
    else if (!server.bind_to_port(host, port)) port = -1;
    if (port <= 0) {
        log_event({{"event", "bind_failed"}});
        return 1;
    }

#ifdef MODELSHIELD_ISOLATION
    runtime::Sources sources;
    isolation::restrict_calls(true);
    log_event({{"event", "isolation"}, {"phase", "loading"}, {"profile", 1},
               {"cpu_millis", 2000}, {"memory_mib", 2048}, {"swap", 0}, {"pids", 128},
               {"nofile", 256}, {"core", 0}, {"dumpable", false}, {"capabilities", 0},
               {"no_new_privileges", true}, {"readonly", true}, {"scratch_mib", 544},
               {"socket_denied", true}, {"exec_memory_denied", true}});
#endif
    std::atomic_bool finished{false};
    bool ok = false;
    std::thread listener([&] {
        try {
            ok = server.listen_after_bind();
        } catch (...) {
            ok = false;
        }
        finished = true;
    });
    while (!server.is_running() && !finished) std::this_thread::sleep_for(1ms);
    if (!finished) {
        service.state = State::loading;
        log_event({{"event", "listening"}, {"port", port}});
        try {
            observe_libraries("startup");
            std::array<Generator, 2> staged;
            for (std::size_t i = 0; i < config.contexts; ++i) {
                // Copy the closure holding a shared_ptr<const SecureModel>.
                // Generation state, cancellation probes and sampler are per call.
                staged[i] = (i && config.shared_weights) ? staged[0] : load();
                if (!staged[i]) throw InferenceError("no_engine");
            }
            service.generators = std::move(staged);
            observe_libraries("loaded");
            service.loads = config.shared_weights ? 1 : config.contexts;
        } catch (...) {
            // Keep probes available. Never retry with unverified weights.
            observe_libraries("failed");
        }
#ifdef MODELSHIELD_ISOLATION
        isolation::restrict_calls(false);
        log_event({{"event", "isolation"}, {"phase", "sealed"}, {"profile", 1},
                   {"socket_denied", true}, {"exec_memory_denied", true}, {"open_denied", true}});
        const auto first = sources.poll(service.watch);
        if (first.trusted()) {
            log_event({{"event", "runtime_watch"}, {"status", first.status()},
                       {"reason", first.reason}, {"checks", first.checks}});
        } else {
            service.snapshot();
        }
        auto next = Clock::now() + runtime::interval;
#endif
        service.state = service.loads.load() && !service.quarantined()
            ? (stopping ? State::stopping : State::ready) : State::failed;
        Json event = {{"event", "state"}, {"status", label(service.state)}};
        if (const auto* stats = config.metrics) {
            event["engine_calls"] = stats->engine_calls;
            event["manifest_ms"] = stats->manifest_ms;
            event["stream_ms"] = stats->stream_ms;
            event["verify_decrypt_ms"] = stats->verify_decrypt_ms;
            event["engine_ms"] = stats->engine_ms;
        }
        log_event(event);
        while (!stopping && !finished) {
#ifdef MODELSHIELD_ISOLATION
            if (Clock::now() >= next) {
                if (!service.quarantined() && !sources.poll(service.watch).trusted())
                    service.snapshot();
                next = Clock::now() + runtime::interval;
            }
#endif
            std::this_thread::sleep_for(10ms);
        }
    }
    service.state = State::stopping;
    stopping = true;
    server.stop();
    listener.join(); // HTTP workers exit before the last model owner is destroyed.
    log_event({{"event", "stopped"}, {"loads", service.loads.load()}, {"attempts", service.attempts.load()}});
    return ok ? 0 : 1;
}
}  // namespace modelshield::http
