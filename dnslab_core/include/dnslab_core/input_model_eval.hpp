#pragma once

#include "dnslab_core/json_value.hpp"
#include "dnslab_core/process.hpp"

#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace dnslab {

class InputModelEvalError : public std::runtime_error {
public:
  InputModelEvalError(const std::string &Message, int ExitCode = 2)
      : std::runtime_error(Message), ExitCode_(ExitCode) {}

  int exitCode() const { return ExitCode_; }

private:
  int ExitCode_ = 2;
};

struct InputModelEvalOptions {
  std::filesystem::path OutputDir;
  std::filesystem::path Bind9Tree;
  std::filesystem::path NamedConfTemplate;
  std::filesystem::path Dst1Input;
  std::filesystem::path QueryOnlyInput;
  std::filesystem::path RandomInput;
  std::filesystem::path LegacyInput;
  std::filesystem::path LegacyResponseDir;
  int SeedTimeoutSec = 5;
  int ReplyTimeoutMs = 80;
};

using InputModelProcessRunner = std::function<CommandResult(
    const std::vector<std::string> &Command,
    const std::filesystem::path &WorkingDir,
    const std::map<std::string, std::string> &Environment)>;

json::Value::Object runSingleInputModelSample(
    const std::filesystem::path &Bind9Tree,
    const std::filesystem::path &NamedConfTemplate,
    const std::filesystem::path &WorkRoot,
    const std::filesystem::path &SamplePath,
    const std::optional<std::filesystem::path> &ResponseDir,
    int SeedTimeoutSec, int ReplyTimeoutMs,
    const InputModelProcessRunner &Runner = {});

json::Value::Object summarizeInputModelResults(
    const std::string &ModelName,
    const std::vector<json::Value::Object> &SampleResults);

int runInputModelEval(const InputModelEvalOptions &Options,
                      const InputModelProcessRunner &Runner = {});

} // namespace dnslab
