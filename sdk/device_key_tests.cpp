#include "rageauth_device_key.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <array>
#include <atomic>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

std::vector<unsigned char> base64url_decode(const std::string& input) {
    auto value = [](char ch) -> int {
        if (ch >= 'A' && ch <= 'Z') return ch - 'A';
        if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
        if (ch >= '0' && ch <= '9') return ch - '0' + 52;
        if (ch == '-') return 62;
        if (ch == '_') return 63;
        return -1;
    };
    std::vector<unsigned char> output;
    int accumulator = 0;
    int bits = -8;
    for (char ch : input) {
        const int decoded = value(ch);
        if (decoded < 0) {
            throw std::runtime_error("invalid base64url");
        }
        accumulator = (accumulator << 6) | decoded;
        bits += 6;
        if (bits >= 0) {
            output.push_back(static_cast<unsigned char>(
                (accumulator >> bits) & 0xFF
            ));
            bits -= 8;
        }
    }
    return output;
}

std::vector<unsigned char> sha256(const std::string& value) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_size = 0;
    DWORD digest_size = 0;
    DWORD written = 0;
    if (BCryptOpenAlgorithmProvider(
            &algorithm,
            BCRYPT_SHA256_ALGORITHM,
            nullptr,
            0
        ) != 0 ||
        BCryptGetProperty(
            algorithm,
            BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&object_size),
            sizeof(object_size),
            &written,
            0
        ) != 0 ||
        BCryptGetProperty(
            algorithm,
            BCRYPT_HASH_LENGTH,
            reinterpret_cast<PUCHAR>(&digest_size),
            sizeof(digest_size),
            &written,
            0
        ) != 0) {
        throw std::runtime_error("hash initialization failed");
    }
    std::vector<unsigned char> object(object_size);
    std::vector<unsigned char> digest(digest_size);
    if (BCryptCreateHash(
            algorithm,
            &hash,
            object.data(),
            static_cast<ULONG>(object.size()),
            nullptr,
            0,
            0
        ) != 0 ||
        BCryptHashData(
            hash,
            reinterpret_cast<PUCHAR>(const_cast<char*>(value.data())),
            static_cast<ULONG>(value.size()),
            0
        ) != 0 ||
        BCryptFinishHash(
            hash,
            digest.data(),
            static_cast<ULONG>(digest.size()),
            0
        ) != 0) {
        throw std::runtime_error("hash failed");
    }
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return digest;
}

bool verify(
    const rageauth_device_key::SignedProof& proof,
    const std::string& challenge
) {
    const auto x = base64url_decode(proof.identity.x);
    const auto y = base64url_decode(proof.identity.y);
    const auto signature = base64url_decode(proof.signature);
    if (x.size() != 32 || y.size() != 32 || signature.size() != 64) {
        return false;
    }

    BCRYPT_ECCKEY_BLOB header{
        BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
        32,
    };
    std::vector<unsigned char> blob(sizeof(header) + 64);
    std::memcpy(blob.data(), &header, sizeof(header));
    std::memcpy(blob.data() + sizeof(header), x.data(), x.size());
    std::memcpy(blob.data() + sizeof(header) + x.size(), y.data(), y.size());

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCryptOpenAlgorithmProvider(
            &algorithm,
            BCRYPT_ECDSA_P256_ALGORITHM,
            nullptr,
            0
        ) != 0 ||
        BCryptImportKeyPair(
            algorithm,
            nullptr,
            BCRYPT_ECCPUBLIC_BLOB,
            &key,
            blob.data(),
            static_cast<ULONG>(blob.size()),
            0
        ) != 0) {
        return false;
    }
    const auto digest = sha256(
        "rageauth-v2-device-proof/v1\n" + challenge
    );
    const NTSTATUS status = BCryptVerifySignature(
        key,
        nullptr,
        const_cast<PUCHAR>(digest.data()),
        static_cast<ULONG>(digest.size()),
        const_cast<PUCHAR>(signature.data()),
        static_cast<ULONG>(signature.size()),
        0
    );
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return status == 0;
}

std::wstring key_name(const std::string& application_id) {
    return std::wstring(rageauth_device_key::kPersistedKeyPrefix) +
        std::wstring(application_id.begin(), application_id.end());
}

void delete_key_from_provider(
    const wchar_t* provider_name,
    const std::wstring& name
) noexcept {
    NCRYPT_PROV_HANDLE provider = 0;
    if (NCryptOpenStorageProvider(
            &provider,
            provider_name,
            0
        ) != ERROR_SUCCESS) {
        return;
    }
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptOpenKey(
            provider,
            &key,
            name.c_str(),
            0,
            NCRYPT_SILENT_FLAG
        ) == ERROR_SUCCESS) {
        if (NCryptDeleteKey(key, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) {
            NCryptFreeObject(key);
        }
    }
    NCryptFreeObject(provider);
}

void delete_test_key(const std::string& application_id) noexcept {
    const auto name = key_name(application_id);
    delete_key_from_provider(MS_PLATFORM_CRYPTO_PROVIDER, name);
    delete_key_from_provider(MS_KEY_STORAGE_PROVIDER, name);
}

struct TestKeyCleanup {
    std::string application_id;

    ~TestKeyCleanup() {
        delete_test_key(application_id);
    }
};

void verify_persisted_key_policy(
    const std::string& application_id,
    const std::string& storage
) {
    const wchar_t* provider_name =
        storage == "software"
            ? MS_KEY_STORAGE_PROVIDER
            : MS_PLATFORM_CRYPTO_PROVIDER;
    NCRYPT_PROV_HANDLE provider = 0;
    if (NCryptOpenStorageProvider(
            &provider,
            provider_name,
            0
        ) != ERROR_SUCCESS) {
        throw std::runtime_error("unable to inspect device-key provider");
    }
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptOpenKey(
            provider,
            &key,
            key_name(application_id).c_str(),
            0,
            NCRYPT_SILENT_FLAG
        ) != ERROR_SUCCESS) {
        NCryptFreeObject(provider);
        throw std::runtime_error("unable to inspect persisted device key");
    }

    DWORD export_policy = 1;
    DWORD key_usage = 0;
    DWORD key_length = 0;
    DWORD written = 0;
    const bool policy_valid =
        NCryptGetProperty(
            key,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            reinterpret_cast<PBYTE>(&export_policy),
            sizeof(export_policy),
            &written,
            NCRYPT_SILENT_FLAG
        ) == ERROR_SUCCESS &&
        written == sizeof(export_policy) &&
        export_policy == 0;
    written = 0;
    const bool usage_valid =
        NCryptGetProperty(
            key,
            NCRYPT_KEY_USAGE_PROPERTY,
            reinterpret_cast<PBYTE>(&key_usage),
            sizeof(key_usage),
            &written,
            NCRYPT_SILENT_FLAG
        ) == ERROR_SUCCESS &&
        written == sizeof(key_usage) &&
        key_usage == NCRYPT_ALLOW_SIGNING_FLAG;
    written = 0;
    const bool length_valid =
        NCryptGetProperty(
            key,
            NCRYPT_LENGTH_PROPERTY,
            reinterpret_cast<PBYTE>(&key_length),
            sizeof(key_length),
            &written,
            NCRYPT_SILENT_FLAG
        ) == ERROR_SUCCESS &&
        written == sizeof(key_length) &&
        key_length == 256;

    DWORD private_blob_size = 0;
    const SECURITY_STATUS export_status = NCryptExportKey(
        key,
        0,
        BCRYPT_ECCPRIVATE_BLOB,
        nullptr,
        nullptr,
        0,
        &private_blob_size,
        NCRYPT_SILENT_FLAG
    );
    NCryptFreeObject(key);
    NCryptFreeObject(provider);

    if (!policy_valid ||
        !usage_valid ||
        !length_valid ||
        export_status == ERROR_SUCCESS) {
        throw std::runtime_error(
            "persisted device key policy is not signing-only and non-exportable"
        );
    }
}

}  // namespace

int main() {
    try {
        const std::string application_id =
            "00000000-0000-4000-8000-000000000002";
        delete_test_key(application_id);
        TestKeyCleanup first_cleanup{application_id};
        const std::string challenge =
            "rageauth-v2.lab.challenge." + std::string(80, 'A');
        rageauth_device_key::DeviceKey first(application_id);
        const auto first_identity = first.public_identity();
        const auto proof = first.sign_challenge(challenge);
        if (first_identity.key_id != proof.identity.key_id ||
            !verify(proof, challenge) ||
            verify(proof, challenge + "-tampered")) {
            throw std::runtime_error("device proof verification failed");
        }

        rageauth_device_key::DeviceKey reopened(application_id);
        const auto reopened_identity = reopened.public_identity();
        if (reopened_identity.key_id != first_identity.key_id ||
            reopened_identity.x != first_identity.x ||
            reopened_identity.y != first_identity.y) {
            throw std::runtime_error("persisted device key changed after reopen");
        }
        verify_persisted_key_policy(
            application_id,
            reopened_identity.storage
        );

        const std::string concurrent_application_id =
            "00000000-0000-4000-8000-000000000004";
        delete_test_key(concurrent_application_id);
        TestKeyCleanup concurrent_cleanup{concurrent_application_id};
        constexpr size_t worker_count = 8;
        std::atomic<size_t> ready{0};
        std::atomic<bool> start{false};
        std::array<std::string, worker_count> key_ids{};
        std::array<std::string, worker_count> storage_labels{};
        std::array<std::string, worker_count> errors{};
        std::vector<std::thread> workers;
        workers.reserve(worker_count);
        for (size_t index = 0; index < worker_count; ++index) {
            workers.emplace_back([&, index]() {
                ready.fetch_add(1, std::memory_order_release);
                while (!start.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                try {
                    rageauth_device_key::DeviceKey key(
                        concurrent_application_id
                    );
                    const auto identity = key.public_identity();
                    key_ids[index] = identity.key_id;
                    storage_labels[index] = identity.storage;
                } catch (const std::exception& error) {
                    errors[index] = error.what();
                }
            });
        }
        while (ready.load(std::memory_order_acquire) != worker_count) {
            std::this_thread::yield();
        }
        start.store(true, std::memory_order_release);
        for (auto& worker : workers) {
            worker.join();
        }
        if (key_ids.front().empty()) {
            throw std::runtime_error(
                "concurrent device-key creation failed: " + errors.front()
            );
        }
        for (size_t index = 0; index < worker_count; ++index) {
            if (!errors[index].empty() ||
                key_ids[index] != key_ids.front()) {
                throw std::runtime_error(
                    "concurrent device-key creation produced multiple keys at worker " +
                    std::to_string(index) +
                    " (" + storage_labels.front() + ":" +
                    key_ids.front().substr(0, 12) + " vs " +
                    storage_labels[index] + ":" +
                    key_ids[index].substr(0, 12) + "; error=" +
                    errors[index] + ")"
                );
            }
        }
        std::cout << "DEVICE_KEY_TESTS_OK storage="
                  << reopened_identity.storage << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
