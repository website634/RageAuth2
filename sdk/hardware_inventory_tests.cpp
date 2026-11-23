#include "rageauth_hardware_inventory.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <stdexcept>
#include <string>
#include <tuple>
#include <type_traits>

namespace {

void test_collection_limits() {
    using namespace rageauth_hardware_inventory;

    std::vector<Item> saturated;
    for (size_t index = 0; index < MAX_BASIC_INVENTORY_ITEMS; ++index) {
        detail::add_item(saturated, "memory", "dimm_" + std::to_string(index),
            "model", "test memory", false, "smbios");
    }
    detail::collect_system(saturated);
    assert(saturated.size() > MAX_BASIC_INVENTORY_ITEMS);
    detail::add_item(saturated, "system", "system", "uuid",
        "12345678-1234-4234-8234-123456789abc", true, "smbios");
    detail::canonicalize(saturated);
    detail::enforce_collection_limits(saturated,
        MAX_BASIC_INVENTORY_ITEMS, MAX_BASIC_INVENTORY_VALUE_BYTES);
    assert(saturated.size() == MAX_BASIC_INVENTORY_ITEMS);
    assert(std::any_of(saturated.begin(), saturated.end(), [](const Item& item) {
        return item.identifier && item.name == "uuid";
    }));

    std::vector<Item> large_values;
    for (size_t index = 0; index < MAX_BASIC_INVENTORY_ITEMS; ++index) {
        detail::add_item(large_values, "memory", "dimm_" + std::to_string(index),
            "model", std::string(512, 'a'), false, "smbios");
    }
    assert(detail::inventory_value_bytes(large_values) >
        MAX_BASIC_INVENTORY_VALUE_BYTES);
    detail::canonicalize(large_values);
    detail::enforce_collection_limits(large_values,
        MAX_BASIC_INVENTORY_ITEMS, MAX_BASIC_INVENTORY_VALUE_BYTES);
    assert(large_values.size() == MAX_BASIC_INVENTORY_VALUE_BYTES / 512);
    assert(detail::inventory_value_bytes(large_values) ==
        MAX_BASIC_INVENTORY_VALUE_BYTES);

    std::vector<Item> extended;
    for (size_t index = 0; index < MAX_EXTENDED_INVENTORY_ITEMS; ++index) {
        detail::add_item(extended, "application", "app_" + std::to_string(index),
            "name", std::string(512, 'b'), false, "registry");
    }
    detail::canonicalize(extended);
    detail::enforce_collection_limits(extended,
        MAX_EXTENDED_INVENTORY_ITEMS, MAX_EXTENDED_INVENTORY_VALUE_BYTES);
    assert(extended.size() == MAX_EXTENDED_INVENTORY_VALUE_BYTES / 512);
    assert(detail::inventory_value_bytes(extended) ==
        MAX_EXTENDED_INVENTORY_VALUE_BYTES);

    const auto first_name = saturated.front().name;
    const auto first_value = saturated.front().value;
    detail::enforce_collection_limits(saturated,
        MAX_BASIC_INVENTORY_ITEMS, MAX_BASIC_INVENTORY_VALUE_BYTES);
    assert(saturated.size() == MAX_BASIC_INVENTORY_ITEMS);
    assert(saturated.front().name == first_name);
    assert(saturated.front().value == first_value);

    std::vector<Item> empty;
    detail::enforce_collection_limits(empty, 0, 0);
    assert(empty.empty());
    detail::enforce_collection_limits(saturated, 0, 0);
    assert(saturated.empty());
}

}  // namespace

int main() {
    test_collection_limits();
    static_assert(
        !std::is_copy_constructible_v<
            rageauth_hardware_inventory::Inventory
        >
    );
    static_assert(
        std::is_move_constructible_v<
            rageauth_hardware_inventory::Inventory
        >
    );

    bool rejected_invalid_consent = false;
    try {
        auto unused = rageauth_hardware_inventory::collect(
            "invalid consent"
        );
        (void)unused;
    } catch (const std::invalid_argument&) {
        rejected_invalid_consent = true;
    }
    assert(rejected_invalid_consent);

    auto inventory = rageauth_hardware_inventory::collect(
        "test-privacy-v1"
    );
    assert(inventory.schema_version == 1);
    assert(inventory.consent_version == "test-privacy-v1");
    assert(!inventory.items.empty());
    assert(inventory.items.size() <= 96);

    std::string previous;
    size_t value_bytes = 0;
    for (const auto& item : inventory.items) {
        assert(!item.category.empty());
        assert(!item.instance.empty());
        assert(!item.name.empty());
        assert(!item.value.empty());
        assert(item.value.size() <= 512);
        assert(!item.source.empty());
        assert(std::none_of(
            item.value.begin(),
            item.value.end(),
            [](unsigned char ch) {
                return ch < 0x20 || ch == 0x7f;
            }
        ));
        const std::string identity =
            item.category + '\0' + item.instance + '\0' + item.name;
        assert(previous.empty() || identity > previous);
        previous = identity;
        value_bytes += item.value.size();
    }
    assert(value_bytes <= 24 * 1024);

    auto extended = rageauth_hardware_inventory::collect(
        "test-privacy-v2",
        rageauth_hardware_inventory::CollectionOptions::extended()
    );
    assert(extended.schema_version == 1);
    assert(extended.consent_version == "test-privacy-v2");
    assert(!extended.items.empty());
    assert(
        extended.items.size() <=
        rageauth_hardware_inventory::MAX_EXTENDED_INVENTORY_ITEMS
    );

    const std::array<std::string, 4> extended_categories = {
        "application",
        "display",
        "network",
        "time_sync"
    };
    for (const auto& category : extended_categories) {
        const bool found = std::any_of(
            extended.items.begin(),
            extended.items.end(),
            [&category](const rageauth_hardware_inventory::Item& item) {
                return item.category == category;
            }
        );
        if (!found) {
            return 10;
        }
    }
    const bool code_integrity_reported = std::any_of(
        extended.items.begin(),
        extended.items.end(),
        [](const rageauth_hardware_inventory::Item& item) {
            return item.category == "security" &&
                item.name == "code_integrity_query_available";
        }
    );
    if (!code_integrity_reported) {
        return 11;
    }

    previous.clear();
    value_bytes = 0;
    size_t application_count = 0;
    for (const auto& item : extended.items) {
        const std::string identity =
            item.category + '\0' + item.instance + '\0' + item.name;
        assert(previous.empty() || identity > previous);
        previous = identity;
        value_bytes += item.value.size();
        assert(item.value.size() <= 512);
        assert(item.name.find("password") == std::string::npos);
        assert(item.name.find("ssid") == std::string::npos);
        assert(item.name.find("mac") == std::string::npos);
        assert(item.name.find("install_path") == std::string::npos);
        assert(item.name.find("uninstall") == std::string::npos);
        if (
            item.category == "application" &&
            item.instance != "summary"
        ) {
            ++application_count;
        }
    }
    if (
        value_bytes >
            rageauth_hardware_inventory::
                MAX_EXTENDED_INVENTORY_VALUE_BYTES ||
        application_count >
            rageauth_hardware_inventory::MAX_INSTALLED_APPLICATIONS
    ) {
        return 12;
    }
    return 0;
}
