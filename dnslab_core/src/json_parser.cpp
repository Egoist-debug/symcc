#include "dnslab_core/json_parser.hpp"

#include <nlohmann/json.hpp>

#include <cctype>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <unistd.h>
#include <vector>

namespace dnslab::json {

namespace {

Value fromNlohmannJson(const nlohmann::json &Input) {
  if (Input.is_null()) {
    return Value(nullptr);
  }
  if (Input.is_boolean()) {
    return Value(Input.get<bool>());
  }
  if (Input.is_number_unsigned()) {
    const auto UnsignedVal = Input.get<std::uint64_t>();
    if (UnsignedVal <=
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return Value(static_cast<std::int64_t>(UnsignedVal));
    }
    return Value(static_cast<double>(UnsignedVal));
  }
  if (Input.is_number_integer()) {
    return Value(Input.get<std::int64_t>());
  }
  if (Input.is_number_float()) {
    const double DoubleVal = Input.get<double>();
    if (!std::isfinite(DoubleVal)) {
      throw std::runtime_error("JSON 浮点数值非有限数");
    }
    return Value(DoubleVal);
  }
  if (Input.is_string()) {
    return Value(Input.get<std::string>());
  }
  if (Input.is_array()) {
    Value::Array Items;
    Items.reserve(Input.size());
    for (const auto &Item : Input) {
      Items.emplace_back(fromNlohmannJson(Item));
    }
    return Value(std::move(Items));
  }
  if (Input.is_object()) {
    Value::Object Output;
    for (auto It = Input.begin(); It != Input.end(); ++It) {
      Output.emplace(It.key(), fromNlohmannJson(It.value()));
    }
    return Value(std::move(Output));
  }
  throw std::runtime_error("不支持的 JSON 值类型");
}

std::string readFileBytesAsString(const std::filesystem::path &InputPath) {
  std::ifstream Input(InputPath, std::ios::binary);
  if (!Input) {
    throw std::runtime_error("无法读取文件: " + InputPath.string());
  }
  std::ostringstream Buffer;
  Buffer << Input.rdbuf();
  if (Input.bad()) {
    throw std::runtime_error("读取文件失败: " + InputPath.string());
  }
  return Buffer.str();
}

} // namespace

namespace detail {

std::string formatDouble(double Input) { return nlohmann::json(Input).dump(); }

} // namespace detail

std::optional<std::string> validateUtf8(std::string_view Input) {
  size_t Position = 0;
  while (Position < Input.size()) {
    const auto Lead = static_cast<unsigned char>(Input[Position]);
    if (Lead <= 0x7FU) {
      ++Position;
      continue;
    }

    size_t ExpectedContinuation = 0;
    std::uint32_t CodePoint = 0;
    if (Lead >= 0xC2U && Lead <= 0xDFU) {
      ExpectedContinuation = 1;
      CodePoint = Lead & 0x1FU;
    } else if (Lead >= 0xE0U && Lead <= 0xEFU) {
      ExpectedContinuation = 2;
      CodePoint = Lead & 0x0FU;
    } else if (Lead >= 0xF0U && Lead <= 0xF4U) {
      ExpectedContinuation = 3;
      CodePoint = Lead & 0x07U;
    } else {
      return "byte=" + std::to_string(Position);
    }

    if (Position + ExpectedContinuation >= Input.size()) {
      return "byte=" + std::to_string(Position);
    }

    for (size_t Offset = 1; Offset <= ExpectedContinuation; ++Offset) {
      const auto Continuation =
          static_cast<unsigned char>(Input[Position + Offset]);
      if ((Continuation & 0xC0U) != 0x80U) {
        return "byte=" + std::to_string(Position + Offset);
      }
      CodePoint = (CodePoint << 6U) | (Continuation & 0x3FU);
    }

    if ((ExpectedContinuation == 1 && CodePoint < 0x80U) ||
        (ExpectedContinuation == 2 && CodePoint < 0x800U) ||
        (ExpectedContinuation == 3 && CodePoint < 0x10000U) ||
        (CodePoint >= 0xD800U && CodePoint <= 0xDFFFU) ||
        CodePoint > 0x10FFFFU) {
      return "byte=" + std::to_string(Position);
    }

    Position += ExpectedContinuation + 1U;
  }
  return std::nullopt;
}

bool isValidUtf8(std::string_view Input) {
  return !validateUtf8(Input).has_value();
}

Value parse(std::string_view Input) {
  if (const auto Utf8Error = validateUtf8(Input)) {
    throw std::runtime_error("JSON UTF-8 解码失败: " + *Utf8Error);
  }
  try {
    const auto Parsed = nlohmann::json::parse(Input.begin(), Input.end());
    return fromNlohmannJson(Parsed);
  } catch (const nlohmann::json::exception &Error) {
    throw std::runtime_error(std::string("JSON 解析失败: ") + Error.what());
  }
}

JsonLoadResult loadJsonObjectWithFallback(const std::filesystem::path &Path) {
  JsonLoadResult Result;
  std::error_code Error;
  if (!std::filesystem::exists(Path, Error)) {
    Result.Downgraded = true;
    Result.Status = "missing";
    return Result;
  }
  if (!std::filesystem::is_regular_file(Path, Error)) {
    Result.Downgraded = true;
    Result.Status = "read_error";
    return Result;
  }

  std::string Text;
  try {
    Text = readFileBytesAsString(Path);
  } catch (const std::exception &) {
    Result.Downgraded = true;
    Result.Status = "read_error";
    return Result;
  }

  if (validateUtf8(Text).has_value()) {
    Result.Downgraded = true;
    Result.Status = "utf8_decode_error";
    return Result;
  }

  Value Parsed;
  try {
    Parsed = parse(Text);
  } catch (const std::exception &) {
    Result.Downgraded = true;
    Result.Status = "corrupt_fallback";
    return Result;
  }

  if (const auto *Object = std::get_if<Value::Object>(&Parsed.storage())) {
    Result.Data = *Object;
    Result.Downgraded = false;
    Result.Status = "ok";
    return Result;
  }

  Result.Downgraded = true;
  Result.Status = "type_mismatch_fallback";
  return Result;
}

Value::Object loadRequiredJsonObject(const std::filesystem::path &Path) {
  std::error_code Error;
  if (!std::filesystem::exists(Path, Error)) {
    throw JsonArtifactError("missing", Path,
                            "必需 JSON 工件缺失: " + Path.string());
  }
  if (!std::filesystem::is_regular_file(Path, Error)) {
    throw JsonArtifactError("read_error", Path,
                            "必需 JSON 工件不是常规文件: " + Path.string());
  }

  std::string Text;
  try {
    Text = readFileBytesAsString(Path);
  } catch (const std::exception &ReadErr) {
    throw JsonArtifactError("read_error", Path, ReadErr.what());
  }

  if (const auto Utf8Error = validateUtf8(Text)) {
    throw JsonArtifactError("utf8_decode_error", Path,
                            "必需 JSON 工件 UTF-8 解码失败 (" + *Utf8Error +
                                "): " + Path.string());
  }

  Value Parsed;
  try {
    Parsed = parse(Text);
  } catch (const std::exception &ParseErr) {
    throw JsonArtifactError("corrupt_fallback", Path,
                            "必需 JSON 工件损坏: " + Path.string() + " (" +
                                ParseErr.what() + ")");
  }

  if (const auto *Object = std::get_if<Value::Object>(&Parsed.storage())) {
    return *Object;
  }
  throw JsonArtifactError("type_mismatch_fallback", Path,
                          "必需 JSON 工件顶层类型无效（期望 object）: " +
                              Path.string());
}

void atomicWriteText(const std::filesystem::path &OutputPath,
                     std::string_view Content) {
  const auto Parent = OutputPath.parent_path();
  if (!Parent.empty()) {
    std::filesystem::create_directories(Parent);
  }
  const std::filesystem::path Dir =
      Parent.empty() ? std::filesystem::path(".") : Parent;
  std::string Pattern =
      (Dir / (OutputPath.filename().string() + ".tmp.XXXXXX")).string();
  std::vector<char> Buffer(Pattern.begin(), Pattern.end());
  Buffer.push_back('\0');
  const int Fd = ::mkstemp(Buffer.data());
  if (Fd < 0) {
    throw std::runtime_error("创建临时文件失败: " + OutputPath.string());
  }
  const std::filesystem::path TempPath(Buffer.data());
  ::close(Fd);

  try {
    {
      std::ofstream Output(TempPath, std::ios::binary | std::ios::trunc);
      if (!Output) {
        throw std::runtime_error("打开临时写入文件失败: " + TempPath.string());
      }
      Output.write(Content.data(), static_cast<std::streamsize>(Content.size()));
      Output.flush();
      if (!Output) {
        throw std::runtime_error("写入临时文件失败: " + TempPath.string());
      }
    }
    std::filesystem::rename(TempPath, OutputPath);
  } catch (...) {
    std::error_code CleanupError;
    std::filesystem::remove(TempPath, CleanupError);
    throw;
  }
}

void atomicWriteJson(const std::filesystem::path &OutputPath,
                     const Value &Payload, int Indent) {
  atomicWriteText(OutputPath, Payload.dump(Indent) + "\n");
}

const Value *findField(const Value::Object &Object, std::string_view Key) {
  const auto It = Object.find(std::string(Key));
  return It == Object.end() ? nullptr : &It->second;
}

std::optional<std::string> getNonEmptyString(const Value *Item) {
  if (Item == nullptr) {
    return std::nullopt;
  }
  if (const auto *Text = std::get_if<std::string>(&Item->storage())) {
    for (const char Ch : *Text) {
      if (!std::isspace(static_cast<unsigned char>(Ch))) {
        return *Text;
      }
    }
  }
  return std::nullopt;
}

std::optional<std::int64_t> getStrictInt64(const Value *Item) {
  if (Item == nullptr) {
    return std::nullopt;
  }
  if (const auto *IntVal = std::get_if<std::int64_t>(&Item->storage())) {
    return *IntVal;
  }
  return std::nullopt;
}

std::optional<double> getStrictDouble(const Value *Item) {
  if (Item == nullptr) {
    return std::nullopt;
  }
  if (const auto *IntVal = std::get_if<std::int64_t>(&Item->storage())) {
    return static_cast<double>(*IntVal);
  }
  if (const auto *DoubleVal = std::get_if<double>(&Item->storage())) {
    if (std::isfinite(*DoubleVal)) {
      return *DoubleVal;
    }
  }
  return std::nullopt;
}

std::optional<bool> getStrictBool(const Value *Item) {
  if (Item == nullptr) {
    return std::nullopt;
  }
  if (const auto *BoolVal = std::get_if<bool>(&Item->storage())) {
    return *BoolVal;
  }
  return std::nullopt;
}

} // namespace dnslab::json
