#pragma once

#include "dnslab_core/json_value.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace dnslab::json {

std::optional<std::string> validateUtf8(std::string_view Input);
bool isValidUtf8(std::string_view Input);

Value parse(std::string_view Input);

struct JsonLoadResult {
  Value::Object Data;
  bool Downgraded = false;
  std::string Status = "ok";
};

class JsonArtifactError : public std::runtime_error {
public:
  JsonArtifactError(std::string Status, std::filesystem::path Path,
                    const std::string &Message)
      : std::runtime_error(Message), Status_(std::move(Status)),
        Path_(std::move(Path)) {}

  const std::string &status() const { return Status_; }
  const std::filesystem::path &path() const { return Path_; }

private:
  std::string Status_;
  std::filesystem::path Path_;
};

JsonLoadResult loadJsonObjectWithFallback(const std::filesystem::path &Path);
Value::Object loadRequiredJsonObject(const std::filesystem::path &Path);

void atomicWriteText(const std::filesystem::path &OutputPath,
                     std::string_view Content);
void atomicWriteJson(const std::filesystem::path &OutputPath,
                     const Value &Payload, int Indent = 2);

const Value *findField(const Value::Object &Object, std::string_view Key);
std::optional<std::string> getNonEmptyString(const Value *Item);
std::optional<std::int64_t> getStrictInt64(const Value *Item);
std::optional<double> getStrictDouble(const Value *Item);
std::optional<bool> getStrictBool(const Value *Item);

} // namespace dnslab::json
