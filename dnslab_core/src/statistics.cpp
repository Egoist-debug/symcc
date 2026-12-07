#include "dnslab_core/statistics.hpp"

#include "dnslab_core/json_parser.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <sstream>

namespace dnslab {

namespace {

constexpr std::array<double, 31> kTCritical95 = {
    0.0,   12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365,
    2.306, 2.262,  2.228, 2.201, 2.179, 2.160, 2.145, 2.131,
    2.120, 2.110,  2.101, 2.093, 2.086, 2.080, 2.074, 2.069,
    2.064, 2.060,  2.056, 2.052, 2.048, 2.045, 2.042,
};

json::Value optionalDoubleJson(const std::optional<double> &Val) {
  if (!Val.has_value()) {
    return json::Value();
  }
  return json::Value(*Val);
}

} // namespace

json::Value::Object statisticsContract() {
  json::Value::Object Obj;
  Obj["confidence_level"] = 0.95;
  Obj["confidence_interval_method"] = "student_t_df_le_30_normal_asymptotic";
  Obj["sample_stddev_denominator"] = "n-1";
  Obj["legacy_stddev_semantics"] = "population";
  return Obj;
}

double tCritical95(size_t DegreesOfFreedom) {
  if (DegreesOfFreedom < 1U) {
    throw StatisticsError("Student-t 自由度必须大于等于 1");
  }
  if (DegreesOfFreedom < kTCritical95.size()) {
    return kTCritical95[DegreesOfFreedom];
  }
  return 1.96;
}

MetricStatistics computeMetricStatistics(const std::vector<double> &Values) {
  if (Values.empty()) {
    throw StatisticsError("统计指标不能为空");
  }
  for (const double Value : Values) {
    if (!std::isfinite(Value)) {
      throw StatisticsError("统计指标必须全部为有限数值");
    }
  }

  const size_t Count = Values.size();
  double Sum = 0.0;
  double MinVal = Values[0];
  double MaxVal = Values[0];
  for (const double Value : Values) {
    Sum += Value;
    MinVal = std::min(MinVal, Value);
    MaxVal = std::max(MaxVal, Value);
  }
  const double Mean = Sum / static_cast<double>(Count);

  double SquaredDeviations = 0.0;
  for (const double Value : Values) {
    const double Diff = Value - Mean;
    SquaredDeviations += Diff * Diff;
  }
  const double PopulationStddev =
      std::sqrt(SquaredDeviations / static_cast<double>(Count));

  MetricStatistics Output;
  Output.Count = Count;
  Output.Mean = Mean;
  Output.Min = MinVal;
  Output.Max = MaxVal;
  Output.Stddev = PopulationStddev;
  if (Count >= 2U) {
    const double SampleStddev =
        std::sqrt(SquaredDeviations / static_cast<double>(Count - 1U));
    const double StandardError =
        SampleStddev / std::sqrt(static_cast<double>(Count));
    const double Margin = tCritical95(Count - 1U) * StandardError;
    Output.SampleStddev = SampleStddev;
    Output.StandardError = StandardError;
    Output.Ci95Lower = Mean - Margin;
    Output.Ci95Upper = Mean + Margin;
  }
  return Output;
}

json::Value toJson(const MetricStatistics &Input) {
  json::Value::Object Obj;
  Obj["count"] = static_cast<double>(Input.Count);
  Obj["mean"] = Input.Mean;
  Obj["min"] = Input.Min;
  Obj["max"] = Input.Max;
  Obj["stddev"] = Input.Stddev;
  Obj["sample_stddev"] = optionalDoubleJson(Input.SampleStddev);
  Obj["standard_error"] = optionalDoubleJson(Input.StandardError);
  Obj["ci95_lower"] = optionalDoubleJson(Input.Ci95Lower);
  Obj["ci95_upper"] = optionalDoubleJson(Input.Ci95Upper);
  return json::Value(Obj);
}

std::optional<double> parseStrictCountMetric(const json::Value *Item) {
  if (Item == nullptr) {
    return std::nullopt;
  }
  if (const auto IntVal = json::getStrictInt64(Item); IntVal.has_value()) {
    if (*IntVal >= 0) {
      return static_cast<double>(*IntVal);
    }
    return std::nullopt;
  }
  if (const auto DoubleVal = json::getStrictDouble(Item);
      DoubleVal.has_value()) {
    if (*DoubleVal >= 0.0 && std::trunc(*DoubleVal) == *DoubleVal) {
      return *DoubleVal;
    }
  }
  return std::nullopt;
}

std::optional<double> parseStrictRateMetric(const json::Value *Item) {
  const auto DoubleVal = json::getStrictDouble(Item);
  if (!DoubleVal.has_value()) {
    return std::nullopt;
  }
  if (*DoubleVal >= 0.0 && *DoubleVal <= 1.0) {
    return *DoubleVal;
  }
  return std::nullopt;
}

std::map<std::string, std::optional<double>>
extractCampaignMetrics(const json::Value::Object &SummaryPayload) {
  std::map<std::string, std::optional<double>> Output;
  const json::Value::Object *StateMap = nullptr;
  if (const auto *Denominators =
          json::findField(SummaryPayload, "metric_denominators")) {
    if (const auto *DenomObj =
            std::get_if<json::Value::Object>(&Denominators->storage())) {
      if (const auto *AnalysisStateVal =
              json::findField(*DenomObj, "analysis_state")) {
        StateMap =
            std::get_if<json::Value::Object>(&AnalysisStateVal->storage());
      }
    }
  }

  for (const char *NamePtr : kMetricNames) {
    const std::string Name = NamePtr;
    if (Name == "included_samples") {
      Output[Name] = StateMap == nullptr
                         ? std::nullopt
                         : parseStrictCountMetric(
                               json::findField(*StateMap, "included"));
    } else if (Name == "excluded_samples") {
      Output[Name] = StateMap == nullptr
                         ? std::nullopt
                         : parseStrictCountMetric(
                               json::findField(*StateMap, "excluded"));
    } else if (Name == "unknown_samples") {
      Output[Name] = StateMap == nullptr
                         ? std::nullopt
                         : parseStrictCountMetric(
                               json::findField(*StateMap, "unknown"));
    } else if (Name == "repro_rate") {
      Output[Name] =
          parseStrictRateMetric(json::findField(SummaryPayload, Name));
    } else {
      Output[Name] =
          parseStrictCountMetric(json::findField(SummaryPayload, Name));
    }
  }
  return Output;
}

std::string formatFloat6(double Value) {
  char Buffer[64] = {};
  std::snprintf(Buffer, sizeof(Buffer), "%.6f", Value);
  return std::string(Buffer);
}

std::string formatStatOrNa(const std::optional<double> &Value) {
  if (!Value.has_value() || !std::isfinite(*Value)) {
    return "NA";
  }
  return formatFloat6(*Value);
}

std::string formatCountMetricCell(const std::string &MetricName,
                                  const std::optional<double> &Value) {
  if (!Value.has_value() || !std::isfinite(*Value)) {
    return "NA";
  }
  if (MetricName == "repro_rate") {
    return formatFloat6(*Value);
  }
  return std::to_string(static_cast<std::int64_t>(std::llround(*Value)));
}

std::string sanitizeTsvCell(std::string_view Input) {
  std::string Out;
  Out.reserve(Input.size());
  for (const char Ch : Input) {
    if (Ch == '\t' || Ch == '\r' || Ch == '\n') {
      Out.push_back(' ');
    } else {
      Out.push_back(Ch);
    }
  }
  return Out;
}

void writeVarianceTsv(
    const std::filesystem::path &OutputDir, const std::string &VarianceStatus,
    const std::map<std::string, MetricStatistics> &Aggregates) {
  std::ostringstream Stream;
  Stream << "metric\tcount\tmean\tmin\tmax\tstddev\tsample_stddev\t"
            "standard_error\tci95_lower\tci95_upper\n";
  if (VarianceStatus == "ok") {
    for (const char *NamePtr : kMetricNames) {
      const std::string Metric = NamePtr;
      const auto It = Aggregates.find(Metric);
      if (It == Aggregates.end()) {
        continue;
      }
      const auto &S = It->second;
      Stream << Metric << '\t' << S.Count << '\t' << formatFloat6(S.Mean)
             << '\t' << formatFloat6(S.Min) << '\t' << formatFloat6(S.Max)
             << '\t' << formatFloat6(S.Stddev) << '\t'
             << formatStatOrNa(S.SampleStddev) << '\t'
             << formatStatOrNa(S.StandardError) << '\t'
             << formatStatOrNa(S.Ci95Lower) << '\t'
             << formatStatOrNa(S.Ci95Upper) << '\n';
    }
  } else {
    Stream << "__status__\t" << sanitizeTsvCell(VarianceStatus)
           << "\t-\t-\t-\n";
  }
  json::atomicWriteText(OutputDir / "variance.tsv", Stream.str());
}

TsvTable parseTsvFile(const std::filesystem::path &InputPath) {
  std::ifstream Input(InputPath, std::ios::binary);
  if (!Input) {
    throw std::runtime_error("无法读取 TSV 文件: " + InputPath.string());
  }
  std::ostringstream Buffer;
  Buffer << Input.rdbuf();
  const std::string Content = Buffer.str();
  if (const auto Utf8Err = json::validateUtf8(Content)) {
    throw std::runtime_error("TSV 文件 UTF-8 无效: " + InputPath.string() +
                             " (" + *Utf8Err + ")");
  }

  auto splitTabs = [](const std::string &Line) {
    std::vector<std::string> Fields;
    size_t Start = 0;
    while (true) {
      const size_t Tab = Line.find('\t', Start);
      if (Tab == std::string::npos) {
        Fields.push_back(Line.substr(Start));
        break;
      }
      Fields.push_back(Line.substr(Start, Tab - Start));
      Start = Tab + 1U;
    }
    return Fields;
  };

  std::istringstream Lines(Content);
  std::string Line;
  TsvTable Table;
  while (std::getline(Lines, Line)) {
    if (!Line.empty() && Line.back() == '\r') {
      Line.pop_back();
    }
    if (Table.Headers.empty()) {
      if (Line.empty()) {
        throw std::runtime_error("TSV 表头不能为空: " + InputPath.string());
      }
      Table.Headers = splitTabs(Line);
      continue;
    }
    if (Line.empty()) {
      continue;
    }
    const auto Cells = splitTabs(Line);
    std::map<std::string, std::string> Row;
    for (size_t I = 0; I < Table.Headers.size(); ++I) {
      Row[Table.Headers[I]] = I < Cells.size() ? Cells[I] : "";
    }
    Table.Rows.push_back(std::move(Row));
  }
  if (Table.Headers.empty()) {
    throw std::runtime_error("TSV 文件为空: " + InputPath.string());
  }
  return Table;
}

} // namespace dnslab
