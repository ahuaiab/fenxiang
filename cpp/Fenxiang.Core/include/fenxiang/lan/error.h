#pragma once

#include <stdexcept>
#include <string>

namespace fenxiang {
namespace lan {

// Error hierarchy mirroring the Rust `fenxiang_core::lan::LanError` and,
// transitively, the C# LAN helper exception family.
class LanError : public std::runtime_error {
public:
    enum class Kind {
        Argument,           // ArgumentException
        ArgumentOutOfRange, // ArgumentOutOfRangeException
        InvalidData,        // InvalidDataException
        EndOfStream,        // EndOfStreamException
        ObjectDisposed,     // ObjectDisposedException
        Io,                 // IOException
        Socket,             // SocketException
    };

    LanError(Kind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    Kind kind() const { return kind_; }

private:
    Kind kind_;
};

// `new ArgumentException(message, paramName)`; .NET appends the parameter name.
inline LanError argument_error(const std::string& message, const std::string& param_name) {
    return LanError(LanError::Kind::Argument,
                    message + " (Parameter '" + param_name + "')");
}

// `new ArgumentException(message)` without a parameter name.
inline LanError argument_plain_error(const std::string& message) {
    return LanError(LanError::Kind::Argument, message);
}

// `new ArgumentOutOfRangeException(message, paramName, actualValue)`.
inline LanError argument_out_of_range_error(const std::string& message,
                                            const std::string& param_name,
                                            const std::string& actual) {
    return LanError(LanError::Kind::ArgumentOutOfRange,
                    message + " (Parameter '" + param_name + "')\nActual value was " + actual +
                        ".");
}

inline LanError invalid_data_error(const std::string& message) {
    return LanError(LanError::Kind::InvalidData, message);
}

inline LanError end_of_stream_error(const std::string& message) {
    return LanError(LanError::Kind::EndOfStream, message);
}

inline LanError object_disposed_error(const std::string& message) {
    return LanError(LanError::Kind::ObjectDisposed, message);
}

inline LanError io_error(const std::string& message) {
    return LanError(LanError::Kind::Io, message);
}

inline LanError socket_error(const std::string& message) {
    return LanError(LanError::Kind::Socket, message);
}

}  // namespace lan
}  // namespace fenxiang
