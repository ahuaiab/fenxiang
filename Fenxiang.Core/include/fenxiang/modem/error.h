#pragma once

#include <stdexcept>
#include <string>

namespace fenxiang {
namespace modem {

// Error hierarchy mirroring the Rust `fenxiang_core::modem::ModemError` and,
// transitively, the C# Modem helper exception family.
class ModemError : public std::runtime_error {
public:
    enum class Kind {
        Argument,           // ArgumentException
        ArgumentOutOfRange, // ArgumentOutOfRangeException
        InvalidData,        // InvalidDataException
        InvalidOperation,   // InvalidOperationException
        Cryptographic,      // CryptographicException
        Io,                 // IOException
    };

    ModemError(Kind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind) {}

    Kind kind() const { return kind_; }

private:
    Kind kind_;
};

// `new ArgumentException(message, paramName)`; .NET appends the parameter name.
inline ModemError argument_error(const std::string& message, const std::string& param_name) {
    return ModemError(ModemError::Kind::Argument,
                      message + " (Parameter '" + param_name + "')");
}

// `new ArgumentException(message)` without a parameter name.
inline ModemError argument_plain_error(const std::string& message) {
    return ModemError(ModemError::Kind::Argument, message);
}

// `new ArgumentOutOfRangeException(message, paramName, actualValue)`.
inline ModemError argument_out_of_range_error(const std::string& message,
                                              const std::string& param_name,
                                              const std::string& actual) {
    return ModemError(ModemError::Kind::ArgumentOutOfRange,
                      message + " (Parameter '" + param_name + "')\nActual value was " + actual +
                          ".");
}

inline ModemError invalid_data_error(const std::string& message) {
    return ModemError(ModemError::Kind::InvalidData, message);
}

inline ModemError invalid_operation_error(const std::string& message) {
    return ModemError(ModemError::Kind::InvalidOperation, message);
}

inline ModemError crypto_error(const std::string& message) {
    return ModemError(ModemError::Kind::Cryptographic, message);
}

inline ModemError io_error(const std::string& message) {
    return ModemError(ModemError::Kind::Io, message);
}

}  // namespace modem
}  // namespace fenxiang
