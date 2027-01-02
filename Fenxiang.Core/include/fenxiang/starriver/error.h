#pragma once

#include <stdexcept>
#include <string>

namespace fenxiang {
namespace starriver {

// Error hierarchy mirroring the Rust `fenxiang_core::starriver::StarRiverError`
// and, transitively, the C# StarRiver exception family.
class StarRiverError : public std::runtime_error {
public:
    enum class Kind {
        Argument,           // ArgumentException
        ArgumentOutOfRange, // ArgumentOutOfRangeException
        InvalidData,        // InvalidDataException
        Cryptographic,      // CryptographicException
        InvalidOperation,   // InvalidOperationException
        Timeout,            // TimeoutException
        Io,                 // IOException
        OperationCanceled,  // OperationCanceledException
        NotSupported,       // NotSupportedException
        Json,               // JsonException
        Format,             // FormatException
    };

    StarRiverError(Kind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    Kind kind() const { return kind_; }

    // The .NET exception type name, e.g. "InvalidDataException".
    const char* exception_name() const {
        switch (kind_) {
            case Kind::Argument: return "ArgumentException";
            case Kind::ArgumentOutOfRange: return "ArgumentOutOfRangeException";
            case Kind::InvalidData: return "InvalidDataException";
            case Kind::Cryptographic: return "CryptographicException";
            case Kind::InvalidOperation: return "InvalidOperationException";
            case Kind::Timeout: return "TimeoutException";
            case Kind::Io: return "IOException";
            case Kind::OperationCanceled: return "OperationCanceledException";
            case Kind::NotSupported: return "NotSupportedException";
            case Kind::Json: return "JsonException";
            case Kind::Format: return "FormatException";
        }
        return "StarRiverException";
    }

private:
    Kind kind_;
};

inline StarRiverError argument_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::Argument, message);
}

inline StarRiverError argument_out_of_range_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::ArgumentOutOfRange, message);
}

inline StarRiverError invalid_data_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::InvalidData, message);
}

inline StarRiverError cryptographic_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::Cryptographic, message);
}

inline StarRiverError invalid_operation_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::InvalidOperation, message);
}

inline StarRiverError timeout_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::Timeout, message);
}

inline StarRiverError io_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::Io, message);
}

inline StarRiverError operation_canceled_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::OperationCanceled, message);
}

inline StarRiverError not_supported_error() {
    return StarRiverError(StarRiverError::Kind::NotSupported,
                          "Specified method is not supported.");
}

inline StarRiverError json_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::Json, message);
}

inline StarRiverError format_error(const std::string& message) {
    return StarRiverError(StarRiverError::Kind::Format, message);
}

}  // namespace starriver
}  // namespace fenxiang
