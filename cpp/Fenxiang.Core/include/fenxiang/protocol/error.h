#pragma once

#include <stdexcept>
#include <string>

namespace fenxiang {
namespace protocol {

// Error hierarchy mirroring the Rust `fenxiang_core::protocol::ProtocolError`
// and, transitively, the C# protocol exception family. The Kind value maps to
// the concrete exception type callers would have caught on the C# side.
class ProtocolError : public std::runtime_error {
public:
    enum class Kind {
        Ccmp,        // CcmpException
        Incomplete,  // CcmpIncompleteFrameException
        Unsupported, // UnsupportedControlExchangeException
        Argument,    // ArgumentException
        Crypto,      // CryptographicException
        OutOfRange,  // ArgumentOutOfRangeException

        // DTCP exception family (mirrors dtcp.rs).
        Dtcp,           // DtcpException
        DtcpCodec,      // DtcpCodecException
        DtcpProtocol,   // DtcpProtocolException
        DtcpState,      // DtcpStateException
        DtcpEof,        // DtcpEofException
        DtcpTimeout,    // DtcpTimeoutException
        DtcpPeerRejected,  // DtcpPeerRejectedException

        // DFile exception family (mirrors dfile.rs).
        Dfile,             // DfileException
        DfileProtocol,     // DfileProtocolException
        DfileSetting,      // DfileSettingException
        DfileState,        // DfileStateException
        DfileTimeout,      // DfileTimeoutException
        DfileTransport,    // DfileTransportException
        DfileSecurity,     // DfileSecurityException
        DfileFileNotFound, // FileNotFoundException
        DfileIo,           // IOException
    };

    ProtocolError(Kind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    Kind kind() const { return kind_; }

    // Equivalent of `ex.GetType()` being catchable as `ArgumentException`
    // (which, in C#, also covers CcmpException and its subclasses).
    bool is_argument_exception() const {
        return kind_ == Kind::Ccmp || kind_ == Kind::Incomplete ||
               kind_ == Kind::Unsupported || kind_ == Kind::Argument ||
               kind_ == Kind::OutOfRange;
    }

private:
    Kind kind_;
};

inline ProtocolError ccmp_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::Ccmp, message);
}

inline ProtocolError incomplete_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::Incomplete, message);
}

inline ProtocolError unsupported_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::Unsupported, message);
}

// `new ArgumentException(message, paramName)`; .NET appends the parameter name.
inline ProtocolError argument_error(const std::string& message, const std::string& param_name) {
    return ProtocolError(ProtocolError::Kind::Argument,
                         message + " (Parameter '" + param_name + "')");
}

// `new ArgumentException(message)` without a parameter name.
inline ProtocolError argument_plain_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::Argument, message);
}

inline ProtocolError crypto_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::Crypto, message);
}

// `new ArgumentOutOfRangeException(paramName, message)`.
inline ProtocolError out_of_range_error(const std::string& param_name,
                                        const std::string& message) {
    return ProtocolError(ProtocolError::Kind::OutOfRange,
                         message + " (Parameter '" + param_name + "')");
}

// ---------------------------------------------------------------------------
// DTCP exception factory helpers.
// ---------------------------------------------------------------------------

inline ProtocolError dtcp_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::Dtcp, message);
}

inline ProtocolError dtcp_codec_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DtcpCodec, message);
}

inline ProtocolError dtcp_protocol_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DtcpProtocol, message);
}

inline ProtocolError dtcp_state_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DtcpState, message);
}

inline ProtocolError dtcp_eof_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DtcpEof, message);
}

inline ProtocolError dtcp_timeout_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DtcpTimeout, message);
}

inline ProtocolError dtcp_peer_rejected_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DtcpPeerRejected, message);
}

// ---------------------------------------------------------------------------
// DFile exception factory helpers.
// ---------------------------------------------------------------------------

inline ProtocolError dfile_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::Dfile, message);
}

inline ProtocolError dfile_protocol_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DfileProtocol, message);
}

inline ProtocolError dfile_setting_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DfileSetting, message);
}

inline ProtocolError dfile_state_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DfileState, message);
}

inline ProtocolError dfile_timeout_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DfileTimeout, message);
}

inline ProtocolError dfile_transport_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DfileTransport, message);
}

inline ProtocolError dfile_security_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DfileSecurity, message);
}

inline ProtocolError dfile_file_not_found_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DfileFileNotFound, message);
}

inline ProtocolError dfile_io_error(const std::string& message) {
    return ProtocolError(ProtocolError::Kind::DfileIo, message);
}

}  // namespace protocol
}  // namespace fenxiang
