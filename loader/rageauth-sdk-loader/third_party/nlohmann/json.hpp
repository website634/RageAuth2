#pragma once

#include <cctype>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>

namespace nlohmann {

class json {
public:
    using object_t = std::map<std::string, json>;

    json() : value_(nullptr) {}
    json(std::nullptr_t) : value_(nullptr) {}
    json(bool value) : value_(value) {}
    json(int value) : value_(static_cast<int64_t>(value)) {}
    json(long long value) : value_(static_cast<int64_t>(value)) {}
    json(const char* value) : value_(std::string(value ? value : "")) {}
    json(std::string value) : value_(std::move(value)) {}
    json(object_t value) : value_(std::move(value)) {}
    json(std::initializer_list<std::pair<const char*, json>> values) : value_(object_t{}) {
        auto& obj = std::get<object_t>(value_);
        for (const auto& item : values) {
            obj[item.first] = item.second;
        }
    }

    static json object() {
        return json(object_t{});
    }

    json& operator[](const std::string& key) {
        if (!std::holds_alternative<object_t>(value_)) {
            value_ = object_t{};
        }
        return std::get<object_t>(value_)[key];
    }

    const json& at(const std::string& key) const {
        const auto& obj = as_object();
        auto it = obj.find(key);
        if (it == obj.end()) {
            throw std::out_of_range("json key not found");
        }
        return it->second;
    }

    template <typename T>
    T get() const {
        if constexpr (std::is_same_v<T, std::string>) {
            return as_string();
        } else if constexpr (std::is_same_v<T, bool>) {
            return as_bool();
        } else if constexpr (std::is_integral_v<T>) {
            return static_cast<T>(as_int());
        } else {
            static_assert(sizeof(T) == 0, "unsupported json get type");
        }
    }

    template <typename T>
    T value(const std::string& key, T default_value) const {
        if (!std::holds_alternative<object_t>(value_)) {
            return default_value;
        }
        const auto& obj = std::get<object_t>(value_);
        auto it = obj.find(key);
        if (it == obj.end() || it->second.is_null()) {
            return default_value;
        }
        try {
            return it->second.get<T>();
        } catch (...) {
            return default_value;
        }
    }

    std::string value(const std::string& key, const char* default_value) const {
        if (!std::holds_alternative<object_t>(value_)) {
            return default_value ? std::string(default_value) : std::string();
        }
        const auto& obj = std::get<object_t>(value_);
        auto it = obj.find(key);
        if (it == obj.end() || it->second.is_null()) {
            return default_value ? std::string(default_value) : std::string();
        }
        try {
            return it->second.get<std::string>();
        } catch (...) {
            return default_value ? std::string(default_value) : std::string();
        }
    }

    json value(const std::string& key, const json& default_value) const {
        if (!std::holds_alternative<object_t>(value_)) {
            return default_value;
        }
        const auto& obj = std::get<object_t>(value_);
        auto it = obj.find(key);
        return it == obj.end() ? default_value : it->second;
    }

    std::string dump() const {
        if (std::holds_alternative<std::nullptr_t>(value_)) {
            return "null";
        }
        if (std::holds_alternative<bool>(value_)) {
            return std::get<bool>(value_) ? "true" : "false";
        }
        if (std::holds_alternative<int64_t>(value_)) {
            return std::to_string(std::get<int64_t>(value_));
        }
        if (std::holds_alternative<std::string>(value_)) {
            return "\"" + escape(std::get<std::string>(value_)) + "\"";
        }
        std::string out = "{";
        bool first = true;
        for (const auto& [key, value] : std::get<object_t>(value_)) {
            if (!first) {
                out += ",";
            }
            first = false;
            out += "\"" + escape(key) + "\":" + value.dump();
        }
        out += "}";
        return out;
    }

    static json parse(const std::string& input) {
        parser p(input);
        json parsed = p.parse_value();
        p.skip_ws();
        if (!p.done()) {
            throw std::runtime_error("invalid json");
        }
        return parsed;
    }

private:
    using value_t = std::variant<std::nullptr_t, bool, int64_t, std::string, object_t>;
    value_t value_;

    bool is_null() const {
        return std::holds_alternative<std::nullptr_t>(value_);
    }

    const object_t& as_object() const {
        if (!std::holds_alternative<object_t>(value_)) {
            throw std::runtime_error("json is not object");
        }
        return std::get<object_t>(value_);
    }

    const std::string& as_string() const {
        if (!std::holds_alternative<std::string>(value_)) {
            throw std::runtime_error("json is not string");
        }
        return std::get<std::string>(value_);
    }

    bool as_bool() const {
        if (!std::holds_alternative<bool>(value_)) {
            throw std::runtime_error("json is not bool");
        }
        return std::get<bool>(value_);
    }

    int64_t as_int() const {
        if (!std::holds_alternative<int64_t>(value_)) {
            throw std::runtime_error("json is not int");
        }
        return std::get<int64_t>(value_);
    }

    static std::string escape(const std::string& input) {
        std::string out;
        for (char c : input) {
            switch (c) {
                case '\\': out += "\\\\"; break;
                case '"': out += "\\\""; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default: out += c; break;
            }
        }
        return out;
    }

    class parser {
    public:
        explicit parser(const std::string& input) : input_(input) {}

        json parse_value() {
            skip_ws();
            if (peek() == '{') {
                return parse_object();
            }
            if (peek() == '"') {
                return json(parse_string());
            }
            if (match("true")) {
                return json(true);
            }
            if (match("false")) {
                return json(false);
            }
            if (match("null")) {
                return json(nullptr);
            }
            return parse_number();
        }

        void skip_ws() {
            while (pos_ < input_.size() && std::isspace(static_cast<unsigned char>(input_[pos_]))) {
                ++pos_;
            }
        }

        bool done() const {
            return pos_ >= input_.size();
        }

    private:
        const std::string& input_;
        size_t pos_ = 0;

        char peek() const {
            return pos_ < input_.size() ? input_[pos_] : '\0';
        }

        bool match(const char* text) {
            size_t len = std::char_traits<char>::length(text);
            if (input_.compare(pos_, len, text) == 0) {
                pos_ += len;
                return true;
            }
            return false;
        }

        void expect(char c) {
            skip_ws();
            if (peek() != c) {
                throw std::runtime_error("invalid json");
            }
            ++pos_;
        }

        json parse_object() {
            object_t obj;
            expect('{');
            skip_ws();
            if (peek() == '}') {
                ++pos_;
                return json(obj);
            }
            for (;;) {
                std::string key = parse_string();
                expect(':');
                obj[key] = parse_value();
                skip_ws();
                if (peek() == '}') {
                    ++pos_;
                    break;
                }
                expect(',');
            }
            return json(obj);
        }

        std::string parse_string() {
            expect('"');
            std::string out;
            while (pos_ < input_.size()) {
                char c = input_[pos_++];
                if (c == '"') {
                    return out;
                }
                if (c == '\\') {
                    if (pos_ >= input_.size()) {
                        throw std::runtime_error("invalid json escape");
                    }
                    char escaped = input_[pos_++];
                    switch (escaped) {
                        case '"': out += '"'; break;
                        case '\\': out += '\\'; break;
                        case '/': out += '/'; break;
                        case 'n': out += '\n'; break;
                        case 'r': out += '\r'; break;
                        case 't': out += '\t'; break;
                        default: out += escaped; break;
                    }
                } else {
                    out += c;
                }
            }
            throw std::runtime_error("unterminated json string");
        }

        json parse_number() {
            skip_ws();
            size_t start = pos_;
            if (peek() == '-') {
                ++pos_;
            }
            while (pos_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
                ++pos_;
            }
            if (start == pos_) {
                throw std::runtime_error("invalid json number");
            }
            return json(std::stoll(input_.substr(start, pos_ - start)));
        }
    };
};

}  // namespace nlohmann
