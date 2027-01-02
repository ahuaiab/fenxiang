#pragma once

#include "fenxiang/auth.h"
#include "fenxiang/protocol/ccmp.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace fenxiang {
namespace protocol {

inline constexpr int EA1_CANDIDATE_UNVERIFIED = 1;

using BytesFactory = std::function<std::vector<uint8_t>()>;

// Validated intermediate result2 acknowledgment; not authentication.
struct SocketAck {
    int result_code = 0;
    int protocol = 0;
    std::vector<uint8_t> tag;

    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
};

// Validated result0 with a bound listener port; not authentication.
struct SocketReady {
    int result_code = 0;
    int protocol = 0;
    std::vector<uint8_t> tag;
    int port = 0;

    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
};

// Decoded header-4 kind-3 business request; not authentication.
struct SocketRequest {
    int field0 = 0;
    int protocol = 0;
    std::vector<uint8_t> tag;
    std::vector<uint8_t> tail;

    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }
};

// Strict initiator-side header-4 kind-3 business-socket codec.
class SocketRequestExchange {
public:
    explicit SocketRequestExchange(AuthKeyBundle keys);

    static SocketRequestExchange with_options(
        AuthKeyBundle keys, int ea1, const std::optional<BytesFactory>& sender8_factory,
        const std::optional<std::vector<uint8_t>>& context32);

    const std::string& phase() const { return phase_; }
    bool authenticated() const { return false; }
    bool identity_bound() const { return false; }
    bool paired() const { return false; }

    // Encodes one request; one exchange instance serves one tag.
    std::vector<uint8_t> build_request(const std::vector<uint8_t>& tag, const std::string& mode);

    // Consumes the captured plaintext result2 acknowledgment.
    SocketAck consume_ack(const std::vector<uint8_t>& packet);

    // Consumes result0. When a Mode-2 context is configured, the direct Mode-2
    // result0 is accepted from `await_ack` as well.
    SocketReady consume_ready(const std::vector<uint8_t>& packet);

private:
    struct ResultFields {
        int result_code = 0;
        int second = 0;
        int third = 0;
        int protocol = 0;
        std::vector<uint8_t> tag;
        int flag = 0;
        int sixth = 0;
        std::vector<int> tail;
        bool has_tail = false;
    };

    AuthKeyBundle keys_;
    int ea1_ = 0;
    BytesFactory sender8_factory_;
    std::optional<std::vector<uint8_t>> context32_;
    std::string phase_;
    std::optional<std::vector<uint8_t>> tag_;

    ResultFields parse_result(const std::vector<uint8_t>& packet, int expected_code) const;
    ResultFields parse_mode_two_result(const CcmpControlFrame& frame, int expected_code) const;
    void check_common(int result_code, int expected_code, int protocol,
                      const std::vector<uint8_t>& tag) const;
    void require_phase(const std::string& allowed, const std::string& action) const;
    std::vector<uint8_t> next_sender8() const;
};

// Strict receiver-side responder for a phone header-4 kind-3 business request.
class SocketRequestResponder {
public:
    explicit SocketRequestResponder(AuthKeyBundle keys);

    static SocketRequestResponder with_options(
        AuthKeyBundle keys, const std::optional<std::vector<uint8_t>>& context32,
        const std::optional<BytesFactory>& seed16_factory, bool allow_initiator_field0_zero);

    // Decodes one received header-4 kind-3 request envelope.
    SocketRequest consume_request(const std::vector<uint8_t>& packet) const;

    // Builds the plaintext header-4 result2 acknowledgment.
    std::vector<uint8_t> build_ack_reply(const SocketRequest& request) const;

    // Builds the result0 reply publishing the already-bound listener port.
    std::vector<uint8_t> build_ready_reply(const SocketRequest& request, int port,
                                           const std::string& mode) const;

private:
    AuthKeyBundle keys_;
    std::optional<std::vector<uint8_t>> context32_;
    BytesFactory seed16_factory_;
    bool allow_initiator_field0_zero_ = false;
};

}  // namespace protocol
}  // namespace fenxiang
