#include "fenxiang/protocol/socket_exchange.h"

#include "fenxiang/protocol/ccmp.h"
#include "fenxiang/protocol/control_crypto.h"
#include "fenxiang/protocol/error.h"
#include "protocol_internal.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fenxiang {
namespace protocol {

namespace {

constexpr int HEADER = 4;
constexpr std::size_t MAX_TAG = 64;

const std::vector<uint8_t> DTCP_CMD = {'D', 'T', 'C', 'P', ':', 'C', 'm', 'd'};
const std::vector<uint8_t> DTCP_DATA = {'D', 'T', 'C', 'P', ':', 'D', 'a', 't', 'a'};
const std::vector<uint8_t> CAPTURED_PHONE_TAIL = {0x81, 0x81, 0x81, 0x82};
const std::vector<uint8_t> INITIATOR_TAIL = {0x81};

int take_ea(const std::vector<uint8_t>& body, std::size_t& cursor, const std::string& kind) {
    int value = 0;
    for (int index = 0; index < 4; index++) {
        if (cursor >= body.size()) {
            throw ccmp_error("Truncated socket " + kind + " EA");
        }
        uint8_t b = body[cursor];
        cursor++;
        value |= (b & 0x7f) << (7 * index);
        if ((b & 0x80) != 0) return value;
    }
    throw ccmp_error("Socket " + kind + " EA has no terminator within four bytes");
}

void append_ea_to(std::vector<uint8_t>& body, int value) {
    std::vector<uint8_t> e = encode_ea(value);
    body.insert(body.end(), e.begin(), e.end());
}

std::vector<uint8_t> build_request_body(int ea1, const std::vector<uint8_t>& tag) {
    std::vector<uint8_t> body;
    body.reserve(5 + tag.size());
    append_ea_to(body, 0);
    append_ea_to(body, ea1);
    append_ea_to(body, static_cast<int>(tag.size()));
    body.insert(body.end(), tag.begin(), tag.end());
    append_ea_to(body, 1);
    return body;
}

bool is_captured_tail(const std::vector<int>& tail) {
    return (tail.size() == 2 && tail[0] == 1 && tail[1] == 0) ||
           (tail.size() == 4 && tail[0] == 1 && tail[1] == 1 && tail[2] == 1 && tail[3] == 2);
}

void check_tag(const std::vector<uint8_t>& tag) {
    if (tag.empty() || tag.size() > MAX_TAG) {
        throw argument_error("Socket request tag must contain 1..64 bytes", "tag");
    }
}

void append_reply_prefix(std::vector<uint8_t>& body, int result_code, int port, int shadow,
                         const SocketRequest& request) {
    append_ea_to(body, result_code);
    append_ea_to(body, port);
    append_ea_to(body, shadow);
    append_ea_to(body, request.protocol);
    append_ea_to(body, static_cast<int>(request.tag.size()));
    body.insert(body.end(), request.tag.begin(), request.tag.end());
}

void check_business_socket(const SocketRequest& request, bool allow_initiator_field0_zero) {
    if (request.field0 != 3 || request.protocol != 1) {
        if (!allow_initiator_field0_zero || request.field0 != 0 || request.protocol != 1) {
            throw unsupported_error("Socket request field0/protocol is not the captured 3/1 shape");
        }
    }
    if (request.tag != DTCP_CMD && request.tag != DTCP_DATA) {
        throw unsupported_error("Socket request tag is not DTCP:Cmd or DTCP:Data");
    }
    if (request.tail != CAPTURED_PHONE_TAIL && request.tail != INITIATOR_TAIL) {
        throw unsupported_error("Socket request opaque tail is not a known captured shape");
    }
}

}  // namespace

SocketRequestExchange::SocketRequestExchange(AuthKeyBundle keys)
    : keys_(std::move(keys)),
      ea1_(EA1_CANDIDATE_UNVERIFIED),
      sender8_factory_([] { return detail::random_bytes(8); }),
      phase_("idle") {}

SocketRequestExchange SocketRequestExchange::with_options(
    AuthKeyBundle keys, int ea1, const std::optional<BytesFactory>& sender8_factory,
    const std::optional<std::vector<uint8_t>>& context32) {
    if (ea1 < 0 || ea1 > MAX_EA) {
        throw argument_error("Socket request EA1 candidate must be an integer in 0..0x0fffffff",
                             "ea1");
    }
    if (context32 && context32->size() != 32) {
        throw argument_error("context32 must contain 32 bytes", "context32");
    }

    SocketRequestExchange exchange(std::move(keys));
    exchange.ea1_ = ea1;
    if (sender8_factory) exchange.sender8_factory_ = *sender8_factory;
    exchange.context32_ = context32;
    return exchange;
}

void SocketRequestExchange::require_phase(const std::string& allowed,
                                          const std::string& action) const {
    if (phase_ == "failed") {
        throw unsupported_error("Socket exchange already failed; use a new exchange");
    }
    if (phase_ != allowed) {
        throw unsupported_error(action + " is not allowed in socket exchange phase " + phase_);
    }
}

std::vector<uint8_t> SocketRequestExchange::next_sender8() const {
    std::vector<uint8_t> sender8 = sender8_factory_();
    if (sender8.size() != 8) {
        throw argument_plain_error("Mode-1 sender must contain eight bytes");
    }
    return sender8;
}

void SocketRequestExchange::check_common(int result_code, int expected_code, int protocol,
                                         const std::vector<uint8_t>& tag) const {
    if (!tag_) throw unsupported_error("No socket request tag was recorded");
    if (result_code != expected_code) {
        throw unsupported_error("Socket result code " + std::to_string(result_code) +
                                " is not the expected " + std::to_string(expected_code));
    }
    if (tag != *tag_) {
        throw unsupported_error("Socket result tag does not match the request tag");
    }
    if (protocol != ea1_) {
        throw unsupported_error("Socket result protocol does not match the request EA1");
    }
}

SocketRequestExchange::ResultFields SocketRequestExchange::parse_mode_two_result(
    const CcmpControlFrame& frame, int expected_code) const {
    std::vector<uint8_t> plain;
    try {
        plain = decrypt_control_payload(frame, keys_, context32_);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed Mode-2 socket result: " + std::string(e.what()));
    }

    std::vector<CcmpFrame> incoming;
    try {
        incoming = decode_records(plain);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed socket result TLV records: " + std::string(e.what()));
    }

    if (incoming.size() != 1 || incoming[0].kind != 4) {
        throw unsupported_error("Socket result must contain one outer kind-4 record");
    }

    const std::vector<uint8_t>& body = incoming[0].body;
    std::size_t cursor = 0;
    int values[5];
    for (int i = 0; i < 5; i++) values[i] = take_ea(body, cursor, "result");

    int result_code = values[0];
    int port = values[1];
    int third = values[2];
    int protocol = values[3];
    int tag_size = values[4];
    if (tag_size < 1 || tag_size > static_cast<int>(MAX_TAG) ||
        cursor + static_cast<std::size_t>(tag_size) > body.size()) {
        throw ccmp_error("Socket result tag exceeds its local bound or is truncated");
    }
    std::vector<uint8_t> tag(body.begin() + static_cast<std::ptrdiff_t>(cursor),
                             body.begin() + static_cast<std::ptrdiff_t>(cursor) +
                                 static_cast<std::ptrdiff_t>(tag_size));
    cursor += static_cast<std::size_t>(tag_size);

    std::vector<int> tail;
    while (cursor < body.size()) {
        tail.push_back(take_ea(body, cursor, "result"));
    }

    if (expected_code != 0 || result_code != 0) {
        throw unsupported_error("Mode-2 socket result must be a direct result0");
    }
    if (port < 1 || port > 65535) {
        throw unsupported_error("Socket result0 port must be 1..65535");
    }
    check_common(result_code, expected_code, protocol, tag);
    if (!is_captured_tail(tail)) {
        throw unsupported_error("Mode-2 socket result tail EAs are not the captured shape");
    }

    ResultFields r;
    r.result_code = result_code;
    r.second = port;
    r.third = third;
    r.protocol = protocol;
    r.tag = std::move(tag);
    r.flag = 0;
    r.sixth = 0;
    r.tail = std::move(tail);
    r.has_tail = true;
    return r;
}

SocketRequestExchange::ResultFields SocketRequestExchange::parse_result(
    const std::vector<uint8_t>& packet, int expected_code) const {
    if (!tag_) {
        throw unsupported_error("No socket request tag was recorded");
    }

    CcmpControlFrame frame = decode_control_frame(packet);
    if (frame.header != HEADER) {
        throw unsupported_error("Socket result must use the captured header-4 envelope");
    }

    if (context32_ && frame.metadata.kind == 2) {
        return parse_mode_two_result(frame, expected_code);
    }

    if (frame.metadata.kind != 0 || !frame.metadata.body.empty()) {
        throw unsupported_error("Socket result must stay plaintext header-4");
    }

    std::vector<CcmpFrame> incoming;
    try {
        incoming = decode_records(frame.payload);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed socket result TLV records: " + std::string(e.what()));
    }

    if (incoming.size() != 1 || incoming[0].kind != 4) {
        throw unsupported_error("Socket result must contain one outer kind-4 record");
    }

    const std::vector<uint8_t>& body = incoming[0].body;
    std::size_t cursor = 0;
    int values[5];
    for (int i = 0; i < 5; i++) values[i] = take_ea(body, cursor, "result");

    int result_code = values[0];
    int second = values[1];
    int third = values[2];
    int protocol = values[3];
    int tag_size = values[4];
    if (tag_size < 1 || tag_size > static_cast<int>(MAX_TAG) ||
        cursor + static_cast<std::size_t>(tag_size) > body.size()) {
        throw ccmp_error("Socket result tag exceeds its local bound or is truncated");
    }
    std::vector<uint8_t> tag(body.begin() + static_cast<std::ptrdiff_t>(cursor),
                             body.begin() + static_cast<std::ptrdiff_t>(cursor) +
                                 static_cast<std::ptrdiff_t>(tag_size));
    cursor += static_cast<std::size_t>(tag_size);

    int flag = take_ea(body, cursor, "result");
    int sixth = take_ea(body, cursor, "result");
    if (cursor != body.size()) {
        throw ccmp_error("Trailing bytes after socket result fields");
    }

    check_common(result_code, expected_code, protocol, tag);

    ResultFields r;
    r.result_code = result_code;
    r.second = second;
    r.third = third;
    r.protocol = protocol;
    r.tag = std::move(tag);
    r.flag = flag;
    r.sixth = sixth;
    r.has_tail = false;
    return r;
}

std::vector<uint8_t> SocketRequestExchange::build_request(const std::vector<uint8_t>& tag,
                                                          const std::string& mode) {
    if (phase_ != "idle") {
        throw unsupported_error("Socket exchange already started; use a new exchange per tag");
    }
    check_tag(tag);
    if (mode != "plaintext" && mode != "mode1") {
        throw argument_error("Unsupported socket request mode", "mode");
    }

    std::vector<uint8_t> body = build_request_body(ea1_, tag);
    std::vector<uint8_t> plain = encode_frame(CcmpFrame(3, std::move(body)));

    std::vector<uint8_t> wire;
    if (mode == "plaintext") {
        wire = encode_control_frame(CcmpControlFrame(HEADER, CcmpFrame(0, {}), std::move(plain)));
    } else {
        std::vector<uint8_t> sender8 = next_sender8();
        wire = encode_mode_one_control(plain, keys_, sender8, HEADER);
    }

    tag_ = tag;
    phase_ = "await_ack";
    return wire;
}

SocketAck SocketRequestExchange::consume_ack(const std::vector<uint8_t>& packet) {
    try {
        require_phase("await_ack", "Socket result2");
        ResultFields result = parse_result(packet, 2);
        if (result.second != 0 || result.third != 0 || result.flag != 0 || result.sixth != 0) {
            throw unsupported_error(
                "Intermediate socket acknowledgment fields are not the captured zeros");
        }

        phase_ = "await_ready";
        SocketAck ack;
        ack.result_code = 2;
        ack.protocol = result.protocol;
        ack.tag = std::move(result.tag);
        return ack;
    } catch (...) {
        phase_ = "failed";
        throw;
    }
}

SocketReady SocketRequestExchange::consume_ready(const std::vector<uint8_t>& packet) {
    try {
        if (phase_ == "failed") {
            throw unsupported_error("Socket exchange already failed; use a new exchange");
        }
        if (!context32_) {
            require_phase("await_ready", "Socket result0");
        } else if (phase_ != "await_ack" && phase_ != "await_ready") {
            throw unsupported_error("Socket result0 is not allowed in socket exchange phase " +
                                    phase_);
        }

        ResultFields result = parse_result(packet, 0);
        if (!result.has_tail) {
            if (result.second < 1 || result.second > 65535) {
                throw unsupported_error("Socket result0 port must be 1..65535");
            }
            if (result.third != 0 || result.flag != 1 || result.sixth != 0) {
                throw unsupported_error("Socket result0 fields are not the captured shape");
            }
        }

        phase_ = "ready";
        SocketReady ready;
        ready.result_code = 0;
        ready.protocol = result.protocol;
        ready.tag = std::move(result.tag);
        ready.port = result.second;
        return ready;
    } catch (...) {
        phase_ = "failed";
        throw;
    }
}

SocketRequestResponder::SocketRequestResponder(AuthKeyBundle keys)
    : keys_(std::move(keys)),
      seed16_factory_([] { return detail::random_bytes(16); }),
      allow_initiator_field0_zero_(false) {}

SocketRequestResponder SocketRequestResponder::with_options(
    AuthKeyBundle keys, const std::optional<std::vector<uint8_t>>& context32,
    const std::optional<BytesFactory>& seed16_factory, bool allow_initiator_field0_zero) {
    if (context32 && context32->size() != 32) {
        throw argument_error("context32 must contain 32 bytes", "context32");
    }

    SocketRequestResponder responder(std::move(keys));
    responder.context32_ = context32;
    if (seed16_factory) responder.seed16_factory_ = *seed16_factory;
    responder.allow_initiator_field0_zero_ = allow_initiator_field0_zero;
    return responder;
}

SocketRequest SocketRequestResponder::consume_request(const std::vector<uint8_t>& packet) const {
    CcmpControlFrame frame = decode_control_frame(packet);
    if (frame.header != HEADER) {
        throw unsupported_error("Socket request must use the captured header-4 envelope");
    }

    std::vector<uint8_t> plain;
    try {
        plain = decrypt_control_payload(frame, keys_, context32_);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed socket request payload: " + std::string(e.what()));
    }

    std::vector<CcmpFrame> incoming;
    try {
        incoming = decode_records(plain);
    } catch (const ProtocolError& e) {
        throw unsupported_error("Malformed socket request TLV records: " + std::string(e.what()));
    }

    if (incoming.size() != 1 || incoming[0].kind != 3) {
        throw unsupported_error("Expected one socket request kind3");
    }

    const std::vector<uint8_t>& payload = incoming[0].body;
    std::size_t cursor = 0;
    int first = take_ea(payload, cursor, "request");
    int protocol = take_ea(payload, cursor, "request");
    int tag_size = take_ea(payload, cursor, "request");
    if (tag_size < 1 || tag_size > static_cast<int>(MAX_TAG) ||
        cursor + static_cast<std::size_t>(tag_size) > payload.size()) {
        throw ccmp_error("Socket request tag exceeds its local bound or is truncated");
    }
    std::vector<uint8_t> tag(payload.begin() + static_cast<std::ptrdiff_t>(cursor),
                             payload.begin() + static_cast<std::ptrdiff_t>(cursor) +
                                 static_cast<std::ptrdiff_t>(tag_size));
    cursor += static_cast<std::size_t>(tag_size);
    std::vector<uint8_t> tail(payload.begin() + static_cast<std::ptrdiff_t>(cursor),
                              payload.end());
    if (tail.size() > 32) {
        throw ccmp_error("Socket request opaque tail exceeds its local bound");
    }

    SocketRequest r;
    r.field0 = first;
    r.protocol = protocol;
    r.tag = std::move(tag);
    r.tail = std::move(tail);
    return r;
}

std::vector<uint8_t> SocketRequestResponder::build_ack_reply(const SocketRequest& request) const {
    check_business_socket(request, allow_initiator_field0_zero_);

    std::vector<uint8_t> body;
    body.reserve(16 + request.tag.size());
    append_reply_prefix(body, 2, 0, 0, request);
    append_ea_to(body, 0);
    append_ea_to(body, 0);

    std::vector<uint8_t> plain = encode_frame(CcmpFrame(4, std::move(body)));
    return encode_control_frame(CcmpControlFrame(HEADER, CcmpFrame(0, {}), std::move(plain)));
}

std::vector<uint8_t> SocketRequestResponder::build_ready_reply(const SocketRequest& request,
                                                               int port,
                                                               const std::string& mode) const {
    check_business_socket(request, allow_initiator_field0_zero_);
    if (port < 1 || port > 65535) {
        throw argument_error("Business listener port must be 1..65535", "port");
    }
    if (mode != "plaintext" && mode != "mode2") {
        throw argument_error("Unsupported socket ready reply mode", "mode");
    }

    std::vector<uint8_t> body;
    body.reserve(16 + request.tag.size());
    append_reply_prefix(body, 0, port, 0, request);
    append_ea_to(body, 1);
    append_ea_to(body, 0);

    std::vector<uint8_t> plain = encode_frame(CcmpFrame(4, std::move(body)));
    if (mode == "plaintext") {
        return encode_control_frame(CcmpControlFrame(HEADER, CcmpFrame(0, {}), std::move(plain)));
    }

    if (!context32_) {
        throw unsupported_error("Mode-2 ready reply requires a negotiated 32-byte context");
    }
    std::vector<uint8_t> seed16 = seed16_factory_();
    if (seed16.size() != 16) {
        throw argument_plain_error("Mode-2 seed must contain sixteen bytes");
    }
    return encode_mode_two_control(plain, *context32_, seed16, HEADER);
}

}  // namespace protocol
}  // namespace fenxiang
