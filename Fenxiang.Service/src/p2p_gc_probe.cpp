#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include "fenxiang/service/p2p_gc_probe.h"

#include "fenxiang/auth.h"
#include "fenxiang/config.h"
#include "fenxiang/identity.h"
#include "fenxiang/protocol/ble_adv.h"
#include "fenxiang/protocol/ccmp.h"
#include "fenxiang/protocol/control_crypto.h"
#include "fenxiang/protocol/error.h"
#include "fenxiang/protocol/handshake.h"
#include "fenxiang/protocol/p2p_codec.h"
#include "fenxiang/radio/adaptive_ble.h"
#include "fenxiang/radio/ble_gatt_client.h"
#include "fenxiang/radio/ble_gatt_server.h"
#include "fenxiang/radio/ble_scanner.h"
#include "fenxiang/radio/bluetooth_adapter.h"
#include "fenxiang/radio/error.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fenxiang {
namespace service {

namespace {

namespace fs = std::filesystem;

constexpr int32_t DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE = 0x0AE5;
constexpr int32_t DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE = 3;

std::wstring wide_from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string trim_copy(const std::string& s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) b++;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) e--;
    return s.substr(b, e - b);
}

bool eq_ignore_ascii_case(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); i++) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::vector<uint8_t> random_bytes(std::size_t len) {
    std::vector<uint8_t> out(len);
    if (len > 0) {
        NTSTATUS st = ::BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(len),
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st != 0) {
            throw ServiceEngineError::internal("BCryptGenRandom failed");
        }
    }
    return out;
}

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key,
                                 const std::vector<uint8_t>& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                      BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        throw ServiceEngineError::auth("BCryptOpenAlgorithmProvider(HMAC) failed");
    }
    std::vector<uint8_t> out(32);
    NTSTATUS st = ::BCryptCreateHash(alg, &hash, nullptr, 0, const_cast<PUCHAR>(key.data()),
                                     static_cast<ULONG>(key.size()), 0);
    if (st == 0) {
        if (!data.empty()) {
            st = ::BCryptHashData(hash, const_cast<PUCHAR>(data.data()),
                                  static_cast<ULONG>(data.size()), 0);
        }
        if (st == 0) {
            st = ::BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
        }
        ::BCryptDestroyHash(hash);
    }
    ::BCryptCloseAlgorithmProvider(alg, 0);
    if (st != 0) {
        throw ServiceEngineError::auth("HMAC-SHA256 failed");
    }
    return out;
}

// Mirrors `fenxiang_core::auth::AuthKeyLoader::transform_summary`.
std::vector<uint8_t> transform_summary(const std::vector<uint8_t>& mac6,
                                       const fenxiang::AuthKeyBundle& keys) {
    if (mac6.size() != 6) {
        throw ServiceEngineError::auth("Summary input must contain exactly six MAC bytes");
    }
    std::vector<uint8_t> mixed(fenxiang::AuthKeyLoader::KEY_LENGTH);
    for (std::size_t i = 0; i < fenxiang::AuthKeyLoader::KEY_LENGTH; i++) {
        mixed[i] = keys.seed1[(i + 3) % 16] ^ keys.seed2[i];
    }
    std::vector<uint8_t> rotated(fenxiang::AuthKeyLoader::KEY_LENGTH);
    for (std::size_t i = 0; i < 5; i++) rotated[i] = mixed[11 + i];
    for (std::size_t i = 0; i < 11; i++) rotated[5 + i] = mixed[i];
    std::vector<uint8_t> root(fenxiang::AuthKeyLoader::KEY_LENGTH);
    for (std::size_t i = 0; i < fenxiang::AuthKeyLoader::KEY_LENGTH; i++) {
        root[i] = rotated[i] ^ keys.auth3[i];
    }
    std::vector<uint8_t> digest = hmac_sha256(root, keys.base_key);
    std::vector<uint8_t> key(digest.begin(), digest.begin() + 16);
    std::vector<uint8_t> iv(digest.begin() + 16, digest.begin() + 32);
    return fenxiang::protocol::aes_cfb128(mac6, key, iv, false);
}

void parse_variant(int32_t variant) {
    if (variant < 1 || variant > 7) {
        throw ServiceEngineError::argument_out_of_range(
            "variant is outside the supported range 1..7 (Parameter 'variant')");
    }
}

std::string describe_error(const ServiceEngineError& err) {
    return err.type_name() + ": " + err.message();
}

bool is_radio_timeout(const ServiceEngineError& err) noexcept {
    return err.kind() == ServiceEngineError::Kind::Radio &&
           err.radio_reason() == fenxiang::radio::RadioFailureReason::Timeout;
}

uint8_t hex_digit(char ch) {
    if (ch >= '0' && ch <= '9') return static_cast<uint8_t>(ch - '0');
    if (ch >= 'a' && ch <= 'f') return static_cast<uint8_t>(ch - 'a' + 10);
    if (ch >= 'A' && ch <= 'F') return static_cast<uint8_t>(ch - 'A' + 10);
    throw ServiceEngineError::invalid_operation("The input is not a valid Hex string");
}

std::vector<uint8_t> decode_hex_u8(const std::string& text) {
    if (text.size() % 2 != 0) {
        throw ServiceEngineError::invalid_operation("Hex string has an odd length");
    }
    std::vector<uint8_t> out;
    out.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((hex_digit(text[i]) << 4) | hex_digit(text[i + 1])));
    }
    return out;
}

std::vector<uint8_t> exchange_ct(fenxiang::radio::BleGattShareClient& gatt,
                                 const std::vector<uint8_t>& request,
                                 std::chrono::milliseconds timeout, const CancellationToken& ct) {
    if (ct.is_cancelled()) throw ServiceEngineError::cancelled();
    std::vector<uint8_t> reply = gatt.exchange(request, timeout);
    if (ct.is_cancelled()) throw ServiceEngineError::cancelled();
    return reply;
}

std::vector<uint8_t> receive_next_ct(fenxiang::radio::BleGattShareClient& gatt,
                                     std::chrono::milliseconds timeout,
                                     const CancellationToken& ct) {
    if (ct.is_cancelled()) throw ServiceEngineError::cancelled();
    std::vector<uint8_t> reply = gatt.receive_next(timeout);
    if (ct.is_cancelled()) throw ServiceEngineError::cancelled();
    return reply;
}

void delay_ct(std::chrono::milliseconds duration, const CancellationToken& ct) {
    if (ct.wait_for(duration)) {
        throw ServiceEngineError::cancelled();
    }
}

struct AdvertiserGuard {
    std::optional<fenxiang::radio::AdaptiveBleAdvertiser> adv;
    ~AdvertiserGuard() {
        if (adv.has_value()) {
            adv->stop();
            adv->dispose();
        }
    }
};

struct GattClientGuard {
    std::optional<fenxiang::radio::BleGattShareClient> client;
    ~GattClientGuard() {
        if (client.has_value()) {
            client->dispose();
        }
    }
};

struct GattServerGuard {
    std::optional<fenxiang::radio::BleGattShareServer> server;
    ~GattServerGuard() {
        if (server.has_value()) {
            server->stop();
            server->dispose();
        }
    }
};

}  // namespace

ProbeTargetSelection select_probe_target_indices(const std::vector<bool>& fe35_flags) noexcept {
    ProbeTargetSelection result;
    result.all_count = fe35_flags.size();
    std::vector<std::size_t> matches;
    for (std::size_t index = 0; index < fe35_flags.size(); index++) {
        if (fe35_flags[index]) {
            matches.push_back(index);
        }
    }
    if (matches.empty() && result.all_count == 1) {
        matches.push_back(0);
    }
    result.fe35_count = matches.size();
    if (matches.size() == 1) {
        result.selected_index = matches[0];
    }
    return result;
}

bool is_initial_query(const fenxiang::protocol::CcmpControlFrame& frame) {
    if (frame.header != 0 || frame.metadata.kind != 0 || !frame.metadata.body.empty()) {
        return false;
    }
    std::vector<fenxiang::protocol::CcmpFrame> records;
    try {
        records = fenxiang::protocol::decode_records(frame.payload);
    } catch (...) {
        return false;
    }
    bool has_type1 = false;
    bool has_type3 = false;
    bool has_type5 = false;
    for (const auto& record : records) {
        if (record.kind == 1) has_type1 = true;
        else if (record.kind == 3) has_type3 = true;
        else if (record.kind == 5) has_type5 = true;
    }
    return has_type1 && has_type3 && has_type5;
}

std::vector<uint8_t> build_candidate(int32_t variant, const std::vector<uint8_t>& summary6,
                                     const std::vector<uint8_t>& peer_summary6,
                                     const std::vector<uint8_t>& context32) {
    parse_variant(variant);
    std::vector<uint8_t> seed16 = random_bytes(16);
    try {
        switch (variant) {
            case 1:
            case 6:
                return fenxiang::protocol::encode_wifi_ability_request(
                    summary6, peer_summary6, 2, 1, 1, 0x80, context32, seed16,
                    DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE, DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE);
            case 2:
            case 5:
                return fenxiang::protocol::encode_wifi_ability_request(
                    summary6, peer_summary6, 0, 0, 1, 0x80, context32, seed16,
                    DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE, DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE);
            case 3:
                return fenxiang::protocol::encode_wifi_ability_request(
                    summary6, peer_summary6, 2, 1, 1, 0xE0, context32, seed16,
                    DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE, DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE);
            case 4:
                return fenxiang::protocol::encode_ap_conflict_ack(context32, seed16);
            case 7:
                return fenxiang::protocol::encode_wifi_ability_request(
                    summary6, peer_summary6, 0, 0, 1, 0xE0, context32, seed16,
                    DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE, DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE);
            default:
                throw ServiceEngineError::argument_out_of_range(
                    "variant is outside the supported range 1..7 (Parameter 'variant')");
        }
    } catch (const fenxiang::protocol::ProtocolError& e) {
        throw ServiceEngineError::from_protocol(e);
    }
}

int32_t run_probe(const fenxiang::AppConfig& config,
                  const std::optional<std::string>& data_directory, const std::string& mode,
                  int32_t variant, int32_t timeout_seconds,
                  const std::function<void(const std::string&)>& write_line,
                  const CancellationToken& ct) {
    auto emit = [&write_line](const std::string& line) {
        if (write_line) write_line(line);
    };

    std::string auth3_path =
        config.auth3_key_path.has_value() ? trim_copy(*config.auth3_key_path) : std::string();
    std::error_code ec;
    if (auth3_path.empty() || !fs::is_regular_file(fs::path(wide_from_utf8(auth3_path)), ec) ||
        ec) {
        emit("probe_err: missing_auth3");
        return 2;
    }

    try {
        fenxiang::LocalIdentityStore identity =
            fenxiang::LocalIdentityStore::load_or_create(data_directory);
        fenxiang::AuthKeyBundle auth3 = fenxiang::AuthKeyLoader::load_key_bundle(auth3_path);
        std::array<uint8_t, 6> mac6_arr = fenxiang::radio::get_local_bluetooth_mac6();
        std::vector<uint8_t> mac6(mac6_arr.begin(), mac6_arr.end());
        std::vector<uint8_t> summary6 = transform_summary(mac6, auth3);
        std::string device_name = fenxiang::AppConfig::sanitize_device_name(
            config.device_name, fenxiang::MAX_DEVICE_NAME_UTF8_BYTES);

        if (eq_ignore_ascii_case(mode, "send")) {
            AdvertiserGuard adv_guard;
            GattClientGuard gatt_guard;

            auto advert = fenxiang::protocol::build_config(
                summary6, device_name, identity.public_spki(), true);
            adv_guard.adv.emplace();
            adv_guard.adv->start(advert);

            delay_ct(std::chrono::milliseconds(400), ct);

            std::vector<fenxiang::radio::DiscoveredShareDevice> devices;
            {
                fenxiang::radio::BleShareScanner scanner;
                std::atomic<bool> cancel_flag{false};
                std::thread cancel_watcher([&ct, &cancel_flag]() {
                    while (!cancel_flag.load(std::memory_order_relaxed)) {
                        if (ct.is_cancelled()) {
                            cancel_flag.store(true, std::memory_order_seq_cst);
                            break;
                        }
                        if (ct.wait_for(std::chrono::milliseconds(25))) {
                            cancel_flag.store(true, std::memory_order_seq_cst);
                            break;
                        }
                    }
                });
                try {
                    devices = scanner.scan_with_timeout(std::chrono::seconds(8), true, &cancel_flag);
                } catch (...) {
                    cancel_flag.store(true, std::memory_order_seq_cst);
                    cancel_watcher.join();
                    throw;
                }
                cancel_flag.store(true, std::memory_order_seq_cst);
                cancel_watcher.join();
                if (ct.is_cancelled()) {
                    throw ServiceEngineError::cancelled();
                }
            }

            adv_guard.adv->stop();

            std::vector<bool> flags;
            flags.reserve(devices.size());
            for (const auto& d : devices) {
                flags.push_back(d.has_fe35);
            }
            ProbeTargetSelection sel = select_probe_target_indices(flags);
            if (!sel.selected_index.has_value()) {
                emit("probe_scan: fe35=" + std::to_string(sel.fe35_count) +
                     ", all=" + std::to_string(sel.all_count));
                return 1;
            }
            const auto& target = devices[*sel.selected_index];
            emit("probe_target: " + target.summary_hex);

            gatt_guard.client.emplace();
            gatt_guard.client->connect_by_summary(target.summary_hex, std::chrono::seconds(30));
            if (ct.is_cancelled()) throw ServiceEngineError::cancelled();
            auto& gatt = *gatt_guard.client;

            fenxiang::protocol::SendHandshake handshake(
                identity.private_pkcs8(), identity.public_spki(), auth3, summary6, true,
                std::nullopt);

            auto reply1 = exchange_ct(gatt, handshake.initial_query(), std::chrono::seconds(30), ct);
            (void)handshake.consume_initial_response(reply1);

            auto reply2 = exchange_ct(
                gatt, handshake.version_offer(std::vector<uint8_t>{0x04}),
                std::chrono::seconds(30), ct);
            (void)handshake.consume_version_response(reply2);

            auto reply3 =
                exchange_ct(gatt, handshake.local_public_key_message(), std::chrono::seconds(30), ct);
            (void)handshake.consume_peer_public(reply3);

            auto reply4 =
                exchange_ct(gatt, handshake.challenge_message(), std::chrono::seconds(30), ct);
            (void)handshake.consume_challenge_response(reply4);

            if (!handshake.context32().has_value()) {
                throw ServiceEngineError::invalid_operation("no_context32");
            }
            std::vector<uint8_t> context32 = *handshake.context32();
            emit("ble_handshake_ok");

            if (variant >= 5 && variant <= 7) {
                if (target.summary_hex.size() != 12) {
                    throw ServiceEngineError::invalid_operation("invalid target summary");
                }
                std::vector<uint8_t> peer_summary6 = decode_hex_u8(target.summary_hex);
                std::vector<uint8_t> candidate =
                    build_candidate(variant, summary6, peer_summary6, context32);
                try {
                    auto reply = exchange_ct(gatt, candidate, std::chrono::seconds(15), ct);
                    std::string first_desc =
                        fenxiang::protocol::describe_control_frame(reply, context32);
                    emit("direct_" + std::to_string(variant) + "_reply: " + first_desc);
                    if (first_desc.find("GoInfo(") == std::string::npos) {
                        for (int extra_idx = 1; extra_idx <= 3; extra_idx++) {
                            try {
                                auto extra =
                                    receive_next_ct(gatt, std::chrono::seconds(5), ct);
                                std::string desc =
                                    fenxiang::protocol::describe_control_frame(
                                        extra, context32);
                                emit("direct_" + std::to_string(variant) + "_extra_" +
                                     std::to_string(extra_idx) + ": " + desc);
                                if (desc.find("GoInfo(") != std::string::npos) {
                                    break;
                                }
                            } catch (const fenxiang::radio::RadioError& re) {
                                ServiceEngineError se = ServiceEngineError::from_radio(re);
                                if (is_radio_timeout(se)) {
                                    emit("direct_" + std::to_string(variant) + "_extra_timeout");
                                } else {
                                    emit("direct_" + std::to_string(variant) +
                                         "_err: " + describe_error(se));
                                }
                                break;
                            }
                        }
                    }
                } catch (const ServiceEngineError& se) {
                    if (se.is_cancelled()) throw;
                    emit("direct_" + std::to_string(variant) + "_err: " + describe_error(se));
                } catch (const fenxiang::radio::RadioError& re) {
                    ServiceEngineError se = ServiceEngineError::from_radio(re);
                    emit("direct_" + std::to_string(variant) + "_err: " + describe_error(se));
                }
                return 0;
            }

            std::vector<uint8_t> notify_req =
                fenxiang::protocol::encode_notify_start_p2p_request(
                    summary6, context32, random_bytes(16));
            auto gc_reply = exchange_ct(gatt, notify_req, std::chrono::seconds(15), ct);
            emit("gc_reply: " +
                 fenxiang::protocol::describe_control_frame(gc_reply, context32));

            if (variant == 0) {
                return 0;
            }

            if (variant >= 1 && variant <= 4) {
                if (target.summary_hex.size() != 12) {
                    throw ServiceEngineError::invalid_operation("invalid target summary");
                }
                std::vector<uint8_t> peer_summary6 = decode_hex_u8(target.summary_hex);
                std::vector<uint8_t> candidate =
                    build_candidate(variant, summary6, peer_summary6, context32);
                try {
                    auto variant_reply =
                        exchange_ct(gatt, candidate, std::chrono::seconds(8), ct);
                    emit("variant_" + std::to_string(variant) + "_reply: " +
                         fenxiang::protocol::describe_control_frame(variant_reply,
                                                                               context32));
                    for (int extra_idx = 1; extra_idx <= 3; extra_idx++) {
                        try {
                            auto extra = receive_next_ct(gatt, std::chrono::seconds(5), ct);
                            std::string desc =
                                fenxiang::protocol::describe_control_frame(extra,
                                                                                      context32);
                            emit("variant_" + std::to_string(variant) + "_extra_" +
                                 std::to_string(extra_idx) + ": " + desc);
                            if (desc.find("GoInfo(") != std::string::npos) {
                                break;
                            }
                        } catch (const fenxiang::radio::RadioError& re) {
                            ServiceEngineError se = ServiceEngineError::from_radio(re);
                            if (is_radio_timeout(se)) {
                                emit("variant_" + std::to_string(variant) + "_extra_timeout");
                            } else {
                                emit("variant_" + std::to_string(variant) +
                                     "_extra_err: " + describe_error(se));
                            }
                        }
                    }
                } catch (const ServiceEngineError& se) {
                    if (se.is_cancelled()) throw;
                    emit("variant_" + std::to_string(variant) + "_err: " + describe_error(se));
                } catch (const fenxiang::radio::RadioError& re) {
                    ServiceEngineError se = ServiceEngineError::from_radio(re);
                    emit("variant_" + std::to_string(variant) + "_err: " + describe_error(se));
                }
            }
            return 0;
        }

        if (eq_ignore_ascii_case(mode, "recv")) {
            AdvertiserGuard adv_guard;
            GattServerGuard server_guard;

            std::mutex msg_mutex;
            std::condition_variable msg_cv;
            std::deque<std::string> msg_queue;
            bool completed = false;

            auto push_msg = [&](std::string line) {
                {
                    std::lock_guard<std::mutex> lk(msg_mutex);
                    msg_queue.push_back(std::move(line));
                }
                msg_cv.notify_all();
            };

            std::mutex gate;
            std::optional<fenxiang::protocol::ReceiveHandshake> handshake_slot;

            server_guard.server.emplace();
            server_guard.server->set_on_write_received(
                [&](const std::vector<uint8_t>& packet) -> std::optional<std::vector<uint8_t>> {
                    std::lock_guard<std::mutex> lk(gate);
                    fenxiang::protocol::CcmpControlFrame frame(
                        0, fenxiang::protocol::CcmpFrame(0, {}), {});
                    try {
                        frame = fenxiang::protocol::decode_control_frame(packet);
                    } catch (const fenxiang::protocol::ProtocolError& pe) {
                        ServiceEngineError se = ServiceEngineError::from_protocol(pe);
                        push_msg("rx_err: " + describe_error(se));
                        return std::nullopt;
                    }

                    if (is_initial_query(frame)) {
                        try {
                            handshake_slot.emplace(identity.private_pkcs8(), identity.public_spki(),
                                                   auth3, summary6, true, std::nullopt);
                        } catch (const fenxiang::protocol::ProtocolError& pe) {
                            ServiceEngineError se = ServiceEngineError::from_protocol(pe);
                            push_msg("rx_err: " + describe_error(se));
                            handshake_slot.reset();
                        }
                    }

                    std::optional<std::vector<uint8_t>> ctx32 =
                        handshake_slot.has_value() ? handshake_slot->context32() : std::nullopt;
                    if (ctx32.has_value() && frame.header != 0) {
                        if (frame.header == fenxiang::protocol::WIFI_ABILITY_HEADER) {
                            push_msg("rx_wifi_ability: " +
                                     fenxiang::protocol::describe_control_frame(packet,
                                                                                           *ctx32));
                            if (variant == 0) {
                                {
                                    std::lock_guard<std::mutex> mlk(msg_mutex);
                                    completed = true;
                                }
                                msg_cv.notify_all();
                                return std::nullopt;
                            }
                            try {
                                return build_candidate(variant, summary6, std::vector<uint8_t>(6, 0),
                                                       *ctx32);
                            } catch (const ServiceEngineError& se) {
                                push_msg("rx_err: " + describe_error(se));
                                return std::nullopt;
                            }
                        }
                        push_msg("rx_followup: " +
                                 fenxiang::protocol::describe_control_frame(packet,
                                                                                       *ctx32));
                        {
                            std::lock_guard<std::mutex> mlk(msg_mutex);
                            completed = true;
                        }
                        msg_cv.notify_all();
                        return std::nullopt;
                    }

                    if (!handshake_slot.has_value()) {
                        return std::nullopt;
                    }
                    try {
                        std::vector<uint8_t> response =
                            handshake_slot->respond(packet, random_bytes(8));
                        push_msg("rx_ble_phase: " + handshake_slot->phase());
                        return response;
                    } catch (const fenxiang::protocol::ProtocolError& pe) {
                        ServiceEngineError se = ServiceEngineError::from_protocol(pe);
                        push_msg("rx_err: " + describe_error(se));
                        return std::nullopt;
                    }
                });

            server_guard.server->start();
            if (ct.is_cancelled()) throw ServiceEngineError::cancelled();

            auto advert = fenxiang::protocol::build_config(
                summary6, device_name, identity.public_spki(), false);
            adv_guard.adv.emplace();
            adv_guard.adv->start(advert);

            int32_t clamped = std::clamp(timeout_seconds, 5, 120);
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(clamped);

            for (;;) {
                std::deque<std::string> batch;
                bool is_done = false;
                {
                    std::unique_lock<std::mutex> lk(msg_mutex);
                    msg_cv.wait_until(lk, deadline, [&]() {
                        return !msg_queue.empty() || completed || ct.is_cancelled();
                    });
                    batch.swap(msg_queue);
                    is_done = completed;
                }

                for (const auto& line : batch) {
                    emit(line);
                }
                if (ct.is_cancelled()) {
                    throw ServiceEngineError::cancelled();
                }
                if (is_done) {
                    break;
                }
                if (std::chrono::steady_clock::now() >= deadline) {
                    emit("rx_timeout");
                    break;
                }
            }
            return 0;
        }

        return 0;
    } catch (const fenxiang::AuthError& e) {
        throw ServiceEngineError::from_auth(e);
    } catch (const fenxiang::IdentityError& e) {
        throw ServiceEngineError::from_identity(e);
    } catch (const fenxiang::protocol::ProtocolError& e) {
        throw ServiceEngineError::from_protocol(e);
    } catch (const fenxiang::radio::RadioError& e) {
        throw ServiceEngineError::from_radio(e);
    }
}

}  // namespace service
}  // namespace fenxiang
