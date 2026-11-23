#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace rageauth_device_key {

inline constexpr wchar_t kPersistedKeyPrefix[] =
    L"RageAuth.Device.v2.software.ecdsa-p256.v1.";

struct PublicIdentity {
    std::string algorithm = "ecdsa-p256-sha256";
    std::string key_id;
    std::string x;
    std::string y;
    std::string storage;
};

struct SignedProof {
    PublicIdentity identity;
    std::string signature;
};

class CreationMutex {
public:
    explicit CreationMutex(const std::wstring& name) {
        handle_ = CreateMutexW(nullptr, FALSE, name.c_str());
        if (handle_ == nullptr) {
            throw std::runtime_error(
                "Unable to create the device-key initialization lock"
            );
        }
        const DWORD wait_result = WaitForSingleObject(handle_, 15'000);
        if (wait_result != WAIT_OBJECT_0 &&
            wait_result != WAIT_ABANDONED) {
            CloseHandle(handle_);
            handle_ = nullptr;
            throw std::runtime_error(
                "Timed out waiting for device-key initialization"
            );
        }
        acquired_ = true;
    }

    CreationMutex(const CreationMutex&) = delete;
    CreationMutex& operator=(const CreationMutex&) = delete;

    ~CreationMutex() {
        if (acquired_) {
            ReleaseMutex(handle_);
        }
        if (handle_ != nullptr) {
            CloseHandle(handle_);
        }
    }

private:
    HANDLE handle_ = nullptr;
    bool acquired_ = false;
};

class DeviceKey {
public:
    explicit DeviceKey(const std::string& application_id) {
        if (application_id.empty() || application_id.size() > 64) {
            throw std::invalid_argument("application_id has an invalid length");
        }
        const std::wstring wide_application_id =
            ascii_to_wide(application_id);
        CreationMutex creation_lock(
            L"Local\\RageAuth.Device.v2.initialize." +
            wide_application_id
        );
        const std::wstring key_name =
            std::wstring(kPersistedKeyPrefix) + wide_application_id;

        Provider software = open_provider(MS_KEY_STORAGE_PROVIDER, "software");

        if (software.handle && open_existing(software, key_name)) {
            adopt(std::move(software));
            return;
        }
        if (software.handle && create_key(software, key_name)) {
            adopt(std::move(software));
            return;
        }
        throw std::runtime_error("Unable to open or create the RageAuth device key");
    }

    DeviceKey(const DeviceKey&) = delete;
    DeviceKey& operator=(const DeviceKey&) = delete;

    DeviceKey(DeviceKey&& other) noexcept
        : provider_(std::exchange(other.provider_, 0)),
          key_(std::exchange(other.key_, 0)),
          storage_(std::move(other.storage_)) {}

    DeviceKey& operator=(DeviceKey&& other) noexcept {
        if (this != &other) {
            close();
            provider_ = std::exchange(other.provider_, 0);
            key_ = std::exchange(other.key_, 0);
            storage_ = std::move(other.storage_);
        }
        return *this;
    }

    ~DeviceKey() {
        close();
    }

    PublicIdentity public_identity() const {
        require_key();
        DWORD blob_size = 0;
        SECURITY_STATUS status = NCryptExportKey(
            key_,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            nullptr,
            nullptr,
            0,
            &blob_size,
            NCRYPT_SILENT_FLAG
        );
        if (status != ERROR_SUCCESS ||
            blob_size != sizeof(BCRYPT_ECCKEY_BLOB) + 64) {
            throw std::runtime_error("Unable to size the device public key");
        }

        std::vector<unsigned char> blob(blob_size);
        status = NCryptExportKey(
            key_,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            nullptr,
            blob.data(),
            static_cast<DWORD>(blob.size()),
            &blob_size,
            NCRYPT_SILENT_FLAG
        );
        if (status != ERROR_SUCCESS || blob_size != blob.size()) {
            throw std::runtime_error("Unable to export the device public key");
        }

        BCRYPT_ECCKEY_BLOB header{};
        std::memcpy(&header, blob.data(), sizeof(header));
        if (header.dwMagic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC ||
            header.cbKey != 32 ||
            blob.size() != sizeof(header) + (2 * header.cbKey)) {
            throw std::runtime_error("The device public key has an invalid format");
        }

        const auto coordinate_begin = blob.begin() +
            static_cast<std::ptrdiff_t>(sizeof(header));
        std::vector<unsigned char> x(coordinate_begin, coordinate_begin + 32);
        std::vector<unsigned char> y(coordinate_begin + 32, coordinate_begin + 64);
        std::vector<unsigned char> uncompressed;
        uncompressed.reserve(65);
        uncompressed.push_back(0x04);
        uncompressed.insert(uncompressed.end(), x.begin(), x.end());
        uncompressed.insert(uncompressed.end(), y.begin(), y.end());
        const auto key_digest = sha256(uncompressed);

        PublicIdentity identity{
            "ecdsa-p256-sha256",
            bytes_to_hex(key_digest),
            base64url_encode(x),
            base64url_encode(y),
            storage_,
        };
        SecureZeroMemory(blob.data(), blob.size());
        return identity;
    }

    SignedProof sign_challenge(const std::string& challenge) const {
        require_key();
        if (challenge.size() < 32 || challenge.size() > 16 * 1024) {
            throw std::invalid_argument("Login challenge has an invalid length");
        }
        const std::string transcript =
            "rageauth-v2-device-proof/v1\n" + challenge;
        auto digest = sha256(
            std::vector<unsigned char>(transcript.begin(), transcript.end())
        );

        DWORD signature_size = 0;
        SECURITY_STATUS status = NCryptSignHash(
            key_,
            nullptr,
            digest.data(),
            static_cast<DWORD>(digest.size()),
            nullptr,
            0,
            &signature_size,
            NCRYPT_SILENT_FLAG
        );
        if (status != ERROR_SUCCESS || signature_size != 64) {
            SecureZeroMemory(digest.data(), digest.size());
            throw std::runtime_error("Unable to size the device proof signature");
        }

        std::vector<unsigned char> signature(signature_size);
        status = NCryptSignHash(
            key_,
            nullptr,
            digest.data(),
            static_cast<DWORD>(digest.size()),
            signature.data(),
            static_cast<DWORD>(signature.size()),
            &signature_size,
            NCRYPT_SILENT_FLAG
        );
        SecureZeroMemory(digest.data(), digest.size());
        if (status != ERROR_SUCCESS ||
            signature_size != 64 ||
            signature.size() != signature_size) {
            SecureZeroMemory(signature.data(), signature.size());
            throw std::runtime_error("Unable to sign the device proof");
        }

        SignedProof proof{
            public_identity(),
            base64url_encode(signature),
        };
        SecureZeroMemory(signature.data(), signature.size());
        return proof;
    }

    NCRYPT_KEY_HANDLE borrowed_native_handle_for_attestation() const {
        require_key();
        return key_;
    }

private:
    struct BCryptAlgorithmScope {
        BCRYPT_ALG_HANDLE handle = nullptr;

        ~BCryptAlgorithmScope() noexcept {
            if (handle) {
                BCryptCloseAlgorithmProvider(handle, 0);
            }
        }
    };

    struct BCryptHashScope {
        BCRYPT_HASH_HANDLE handle = nullptr;

        ~BCryptHashScope() noexcept {
            if (handle) {
                BCryptDestroyHash(handle);
            }
        }
    };

    template <typename Container>
    struct SecureBytesScope {
        Container& value;

        explicit SecureBytesScope(Container& target) noexcept
            : value(target) {}

        ~SecureBytesScope() noexcept {
            if (!value.empty()) {
                SecureZeroMemory(value.data(), value.size());
            }
        }
    };

    struct Provider {
        NCRYPT_PROV_HANDLE handle = 0;
        NCRYPT_KEY_HANDLE key = 0;
        std::string label;

        Provider() = default;
        Provider(const Provider&) = delete;
        Provider& operator=(const Provider&) = delete;

        Provider(Provider&& other) noexcept
            : handle(std::exchange(other.handle, 0)),
              key(std::exchange(other.key, 0)),
              label(std::move(other.label)) {}

        Provider& operator=(Provider&& other) noexcept {
            if (this != &other) {
                close();
                handle = std::exchange(other.handle, 0);
                key = std::exchange(other.key, 0);
                label = std::move(other.label);
            }
            return *this;
        }

        ~Provider() {
            close();
        }

        void close() noexcept {
            if (key) {
                NCryptFreeObject(key);
                key = 0;
            }
            if (handle) {
                NCryptFreeObject(handle);
                handle = 0;
            }
        }
    };

    static Provider open_provider(const wchar_t* name, std::string label) {
        Provider provider;
        provider.label = std::move(label);
        if (NCryptOpenStorageProvider(
                &provider.handle,
                name,
                0
            ) != ERROR_SUCCESS) {
            provider.handle = 0;
        }
        return provider;
    }

    static bool is_missing_key(SECURITY_STATUS status) {
        return status == NTE_BAD_KEYSET ||
            status == NTE_NOT_FOUND ||
            status == NTE_NO_KEY;
    }

    static bool open_existing(
        Provider& provider,
        const std::wstring& key_name
    ) {
        const SECURITY_STATUS status = NCryptOpenKey(
            provider.handle,
            &provider.key,
            key_name.c_str(),
            0,
            NCRYPT_SILENT_FLAG
        );
        if (status == ERROR_SUCCESS) {
            if (!validate_key(provider.key)) {
                throw std::runtime_error(
                    "The persisted RageAuth device key has an unexpected algorithm"
                );
            }
            return true;
        }
        if (is_missing_key(status)) {
            provider.key = 0;
            return false;
        }
        throw std::runtime_error("Unable to open the persisted device key");
    }

    static bool create_key(
        Provider& provider,
        const std::wstring& key_name
    ) {
        SECURITY_STATUS status = NCryptCreatePersistedKey(
            provider.handle,
            &provider.key,
            NCRYPT_ECDSA_P256_ALGORITHM,
            key_name.c_str(),
            0,
            NCRYPT_SILENT_FLAG
        );
        if (status != ERROR_SUCCESS) {
            provider.key = 0;
            if (status == NTE_EXISTS) {
                return open_existing(provider, key_name);
            }
            return false;
        }

        DWORD key_usage = NCRYPT_ALLOW_SIGNING_FLAG;
        status = NCryptSetProperty(
            provider.key,
            NCRYPT_KEY_USAGE_PROPERTY,
            reinterpret_cast<PBYTE>(&key_usage),
            sizeof(key_usage),
            NCRYPT_PERSIST_FLAG | NCRYPT_SILENT_FLAG
        );
        DWORD export_policy = 0;
        if (status == ERROR_SUCCESS) {
            status = NCryptSetProperty(
                provider.key,
                NCRYPT_EXPORT_POLICY_PROPERTY,
                reinterpret_cast<PBYTE>(&export_policy),
                sizeof(export_policy),
                NCRYPT_PERSIST_FLAG | NCRYPT_SILENT_FLAG
            );
        }
        if (status == ERROR_SUCCESS) {
            status = NCryptFinalizeKey(provider.key, NCRYPT_SILENT_FLAG);
        }
        if (status != ERROR_SUCCESS || !validate_key(provider.key)) {
            NCryptDeleteKey(provider.key, NCRYPT_SILENT_FLAG);
            provider.key = 0;
            return false;
        }
        return true;
    }

    static bool validate_key(NCRYPT_KEY_HANDLE key) {
        wchar_t algorithm[64]{};
        DWORD written = 0;
        const SECURITY_STATUS status = NCryptGetProperty(
            key,
            NCRYPT_ALGORITHM_PROPERTY,
            reinterpret_cast<PBYTE>(algorithm),
            sizeof(algorithm),
            &written,
            NCRYPT_SILENT_FLAG
        );
        if (status != ERROR_SUCCESS ||
            written < sizeof(wchar_t) ||
            written > sizeof(algorithm)) {
            return false;
        }

        std::wstring algorithm_name;
        if (!decodeWideProperty(
                algorithm,
                std::size(algorithm),
                written,
                algorithm_name
            )) {
            return false;
        }
        if (algorithm_name != NCRYPT_ECDSA_P256_ALGORITHM &&
            algorithm_name != NCRYPT_ECDSA_ALGORITHM) {
            return false;
        }

        DWORD key_length = 0;
        written = 0;
        if (NCryptGetProperty(
            key,
            NCRYPT_LENGTH_PROPERTY,
            reinterpret_cast<PBYTE>(&key_length),
            sizeof(key_length),
            &written,
            NCRYPT_SILENT_FLAG
        ) != ERROR_SUCCESS ||
            written != sizeof(key_length) ||
            key_length != 256) {
            return false;
        }

        DWORD key_usage = 0;
        written = 0;
        if (NCryptGetProperty(
            key,
            NCRYPT_KEY_USAGE_PROPERTY,
            reinterpret_cast<PBYTE>(&key_usage),
            sizeof(key_usage),
            &written,
            NCRYPT_SILENT_FLAG
        ) != ERROR_SUCCESS ||
            written != sizeof(key_usage) ||
            key_usage != NCRYPT_ALLOW_SIGNING_FLAG) {
            return false;
        }

        DWORD export_policy = 0;
        written = 0;
        if (NCryptGetProperty(
            key,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            reinterpret_cast<PBYTE>(&export_policy),
            sizeof(export_policy),
            &written,
            NCRYPT_SILENT_FLAG
        ) != ERROR_SUCCESS ||
            written != sizeof(export_policy) ||
            export_policy != 0) {
            return false;
        }

        if (algorithm_name == NCRYPT_ECDSA_P256_ALGORITHM) {
            return true;
        }

        wchar_t curve[64]{};
        written = 0;
        const SECURITY_STATUS curve_status = NCryptGetProperty(
            key,
            NCRYPT_ECC_CURVE_NAME_PROPERTY,
            reinterpret_cast<PBYTE>(curve),
            sizeof(curve),
            &written,
            NCRYPT_SILENT_FLAG
        );
        std::wstring curve_name;
        return curve_status == ERROR_SUCCESS &&
            decodeWideProperty(
                curve,
                std::size(curve),
                written,
                curve_name
            ) &&
            curve_name == BCRYPT_ECC_CURVE_NISTP256;
    }

    void adopt(Provider&& source) {
        provider_ = std::exchange(source.handle, 0);
        key_ = std::exchange(source.key, 0);
        storage_ = source.label;

        DWORD implementation = 0;
        DWORD written = 0;
        if (NCryptGetProperty(
                provider_,
                NCRYPT_IMPL_TYPE_PROPERTY,
                reinterpret_cast<PBYTE>(&implementation),
                sizeof(implementation),
                &written,
                NCRYPT_SILENT_FLAG
            ) == ERROR_SUCCESS &&
            written == sizeof(implementation) &&
            (implementation & NCRYPT_IMPL_HARDWARE_FLAG) != 0) {
            storage_ = "hardware";
        }
    }

    void require_key() const {
        if (!provider_ || !key_) {
            throw std::runtime_error("The RageAuth device key is unavailable");
        }
    }

    void close() noexcept {
        if (key_) {
            NCryptFreeObject(key_);
            key_ = 0;
        }
        if (provider_) {
            NCryptFreeObject(provider_);
            provider_ = 0;
        }
    }

    static std::wstring ascii_to_wide(const std::string& value) {
        if (!std::all_of(value.begin(), value.end(), [](unsigned char ch) {
                return (ch >= '0' && ch <= '9') ||
                    (ch >= 'A' && ch <= 'Z') ||
                    (ch >= 'a' && ch <= 'z') ||
                    ch == '-' ||
                    ch == '_';
            })) {
            throw std::invalid_argument("application_id contains invalid characters");
        }
        return std::wstring(value.begin(), value.end());
    }

    static bool decodeWideProperty(
        const wchar_t* value,
        size_t capacity,
        DWORD writtenBytes,
        std::wstring& output
    ) {
        if (
            value == nullptr ||
            writtenBytes < sizeof(wchar_t) ||
            writtenBytes % sizeof(wchar_t) != 0
        ) {
            return false;
        }
        const size_t written = writtenBytes / sizeof(wchar_t);
        if (written > capacity) {
            return false;
        }
        const wchar_t* terminator = std::find(
            value,
            value + written,
            L'\0'
        );
        if (terminator == value + written) {
            return false;
        }
        output.assign(value, terminator);
        return !output.empty();
    }

    static std::vector<unsigned char> sha256(
        const std::vector<unsigned char>& input
    ) {
        if (input.size() > std::numeric_limits<ULONG>::max()) {
            throw std::runtime_error("Device-key hash input is too large");
        }
        BCryptAlgorithmScope algorithm;
        DWORD object_size = 0;
        DWORD digest_size = 0;
        DWORD written = 0;
        if (BCryptOpenAlgorithmProvider(
                &algorithm.handle,
                BCRYPT_SHA256_ALGORITHM,
                nullptr,
                0
            ) != 0 ||
            BCryptGetProperty(
                algorithm.handle,
                BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&object_size),
                sizeof(object_size),
                &written,
                0
            ) != 0 ||
            BCryptGetProperty(
                algorithm.handle,
                BCRYPT_HASH_LENGTH,
                reinterpret_cast<PUCHAR>(&digest_size),
                sizeof(digest_size),
                &written,
                0
            ) != 0 ||
            object_size == 0 ||
            object_size > 1024 * 1024 ||
            digest_size != 32) {
            throw std::runtime_error("Unable to initialize device-key hashing");
        }

        std::vector<unsigned char> object(object_size);
        SecureBytesScope object_guard{object};
        std::vector<unsigned char> digest(digest_size);
        BCryptHashScope hash;
        const NTSTATUS create_status = BCryptCreateHash(
            algorithm.handle,
            &hash.handle,
            object.data(),
            static_cast<ULONG>(object.size()),
            nullptr,
            0,
            0
        );
        const NTSTATUS update_status = create_status == 0
            ? BCryptHashData(
                hash.handle,
                const_cast<PUCHAR>(input.data()),
                static_cast<ULONG>(input.size()),
                0
            )
            : create_status;
        const NTSTATUS finish_status = update_status == 0
            ? BCryptFinishHash(
                hash.handle,
                digest.data(),
                static_cast<ULONG>(digest.size()),
                0
            )
            : update_status;
        if (finish_status != 0 || digest.size() != 32) {
            SecureZeroMemory(digest.data(), digest.size());
            throw std::runtime_error("Unable to hash the device-key payload");
        }
        return digest;
    }

    static std::string bytes_to_hex(const std::vector<unsigned char>& bytes) {
        static constexpr char digits[] = "0123456789abcdef";
        std::string output;
        output.reserve(bytes.size() * 2);
        for (unsigned char byte : bytes) {
            output.push_back(digits[(byte >> 4) & 0x0F]);
            output.push_back(digits[byte & 0x0F]);
        }
        return output;
    }

    static std::string base64url_encode(
        const std::vector<unsigned char>& bytes
    ) {
        static constexpr char table[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        std::string output;
        output.reserve(((bytes.size() + 2) / 3) * 4);
        size_t index = 0;
        while (index + 3 <= bytes.size()) {
            const unsigned int value =
                (static_cast<unsigned int>(bytes[index]) << 16) |
                (static_cast<unsigned int>(bytes[index + 1]) << 8) |
                static_cast<unsigned int>(bytes[index + 2]);
            output.push_back(table[(value >> 18) & 0x3F]);
            output.push_back(table[(value >> 12) & 0x3F]);
            output.push_back(table[(value >> 6) & 0x3F]);
            output.push_back(table[value & 0x3F]);
            index += 3;
        }
        const size_t remaining = bytes.size() - index;
        if (remaining == 1) {
            const unsigned int value =
                static_cast<unsigned int>(bytes[index]) << 16;
            output.push_back(table[(value >> 18) & 0x3F]);
            output.push_back(table[(value >> 12) & 0x3F]);
        } else if (remaining == 2) {
            const unsigned int value =
                (static_cast<unsigned int>(bytes[index]) << 16) |
                (static_cast<unsigned int>(bytes[index + 1]) << 8);
            output.push_back(table[(value >> 18) & 0x3F]);
            output.push_back(table[(value >> 12) & 0x3F]);
            output.push_back(table[(value >> 6) & 0x3F]);
        }
        return output;
    }

    NCRYPT_PROV_HANDLE provider_ = 0;
    NCRYPT_KEY_HANDLE key_ = 0;
    std::string storage_;
};

}  // namespace rageauth_device_key
