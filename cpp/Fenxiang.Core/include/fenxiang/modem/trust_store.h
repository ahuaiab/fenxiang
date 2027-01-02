#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace fenxiang {
namespace modem {

// Persisted trust state created by a one-time PIN bind with a HarmonyOS phone.
// Its `to_string()` deliberately redacts every key, credential, UDID and MAC.
struct ModemTrustState {
    std::string updated_at_utc;
    std::string local_udid;
    std::string local_device_name = "FenxiangPC";
    std::string local_account_id = "ohosAnonymousUid";
    int64_t local_token_id = 100001;
    int32_t local_user_id = 100;
    std::string local_lnn_cred_id = "fenxiang_lnn_cred_001";
    std::string local_tx_cred_id = "fenxiang_tx_cred_001";

    std::string peer_device_name;
    std::string peer_udid;
    std::string peer_network_id;
    std::string peer_last_lan_ip;
    int32_t peer_last_lan_port = 0;
    std::string peer_bt_mac;
    std::string peer_p2p_mac;
    std::string peer_lnn_cred_id;
    std::string peer_tx_cred_id;
    int32_t peer_access_user_sk_id = 0;
    int32_t peer_access_app_sk_id = 0;

    std::string pin_session_key_hex;
    std::string lnn_psk_hex;
    std::string tx_psk_hex;

    // True when all fields required for router-less Classic BT RFCOMM reconnect
    // are present.
    bool is_complete_for_br_connect() const;

    // True when all fields required for LAN TCP SKId reconnect are present.
    bool is_complete_for_lan_connect() const;

    // Parses a colon/dash/bare 48-bit Bluetooth MAC string into a u64.
    static std::optional<uint64_t> try_parse_mac48(
        const std::optional<std::string>& mac_text);

    // Redacted description; never contains secrets.
    std::string to_string() const;
};

// Atomic JSON store for ModemTrustState.
class ModemTrustStore {
public:
    // Throws ModemError (Argument) when `file_path` is empty or whitespace.
    explicit ModemTrustStore(std::string file_path);

    const std::string& file_path() const { return file_path_; }

    bool exists() const;

    // Loads the persisted trust state, or returns nullopt when missing/invalid.
    std::optional<ModemTrustState> load() const;

    // Atomically saves `state` (writing updatedAtUtc). Throws ModemError (Io) on
    // filesystem failure.
    void save(ModemTrustState& state) const;

    // Deletes the trust state file if present. Throws ModemError (Io) on failure.
    void remove() const;

    // Generates a unique 64-char uppercase hex UDID prefixed with "FE00".
    static std::string generate_local_udid();

private:
    std::string file_path_;
};

}  // namespace modem
}  // namespace fenxiang
