#include "dnslab_core/statistics.hpp"

#include "dnslab_core/json_parser.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <fstream>
#include <random>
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

json::Value::Object nonParametricStatisticsContract() {
  json::Value::Object Obj;
  Obj["significance_test"] = "mann_whitney_u_two_sided";
  Obj["small_sample_no_ties_method"] = "exact_dp_n_le_20";
  Obj["asymptotic_method"] = "normal_approx_tie_continuity_corrected";
  Obj["effect_size"] = "vargha_delaney_a12";
  Obj["minimum_runs_per_group"] = static_cast<std::int64_t>(3);
  Obj["paired_test"] = "two_sided_sign_flip_randomization";
  Obj["paired_exact_max_n"] = static_cast<std::int64_t>(20);
  Obj["a12_thresholds"] = "negligible<0.06,small<0.14,medium<0.21,large>=0.21";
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

std::string classifyA12Magnitude(double A12) {
  if (!std::isfinite(A12)) {
    return "NA";
  }
  const double Dist = std::fabs(A12 - 0.5);
  if (Dist < 0.06) {
    return "negligible";
  }
  if (Dist < 0.14) {
    return "small";
  }
  if (Dist < 0.21) {
    return "medium";
  }
  return "large";
}

TwoSampleTestResult
computeMannWhitneyUAndA12(const std::vector<double> &Sample1,
                          const std::vector<double> &Sample2) {
  for (const double V : Sample1) {
    if (!std::isfinite(V)) {
      throw StatisticsError("Sample1 包含非有限数值");
    }
  }
  for (const double V : Sample2) {
    if (!std::isfinite(V)) {
      throw StatisticsError("Sample2 包含非有限数值");
    }
  }

  TwoSampleTestResult Res;
  Res.N1 = Sample1.size();
  Res.N2 = Sample2.size();
  if (Res.N1 < 3U || Res.N2 < 3U) {
    Res.Status = "insufficient_runs";
    Res.Method = "none";
    Res.A12Magnitude = "NA";
    return Res;
  }

  struct PooledObs {
    double Value = 0.0;
    int Group = 0;
  };
  std::vector<PooledObs> Pooled;
  Pooled.reserve(Res.N1 + Res.N2);
  for (const double V : Sample1) {
    Pooled.push_back({V, 1});
  }
  for (const double V : Sample2) {
    Pooled.push_back({V, 2});
  }
  std::sort(Pooled.begin(), Pooled.end(),
            [](const PooledObs &A, const PooledObs &B) {
              if (A.Value != B.Value) {
                return A.Value < B.Value;
              }
              return A.Group < B.Group;
            });

  double RankSum1 = 0.0;
  bool HasTies = false;
  double TieSum = 0.0;
  const size_t TotalN = Pooled.size();
  size_t Idx = 0U;
  while (Idx < TotalN) {
    size_t Next = Idx + 1U;
    while (Next < TotalN && Pooled[Next].Value == Pooled[Idx].Value) {
      ++Next;
    }
    const size_t TieLen = Next - Idx;
    if (TieLen > 1U) {
      HasTies = true;
      const double Td = static_cast<double>(TieLen);
      TieSum += (Td * Td * Td - Td);
    }
    const double AvgRank =
        0.5 * static_cast<double>((Idx + 1U) + Next);
    for (size_t K = Idx; K < Next; ++K) {
      if (Pooled[K].Group == 1) {
        RankSum1 += AvgRank;
      }
    }
    Idx = Next;
  }

  const double N1d = static_cast<double>(Res.N1);
  const double N2d = static_cast<double>(Res.N2);
  const double MaxU = N1d * N2d;
  double U1 = RankSum1 - 0.5 * N1d * (N1d + 1.0);
  U1 = std::clamp(U1, 0.0, MaxU);
  double U2 = std::clamp(MaxU - U1, 0.0, MaxU);
  const double UMin = std::min(U1, U2);
  const double A12 = std::clamp(U1 / MaxU, 0.0, 1.0);

  double PValue = 1.0;
  std::string Method;
  constexpr size_t kExactMaxN = 20U;
  if (!HasTies && Res.N1 <= kExactMaxN && Res.N2 <= kExactMaxN) {
    Method = "exact_dp";
    const size_t MaxUInt = Res.N1 * Res.N2;
    const size_t TargetU =
        std::min(MaxUInt, static_cast<size_t>(std::llround(UMin)));
    // Exact DP: dp[j][u] = number of binary strings of i ones and j zeros with u inversions
    std::vector<std::vector<double>> Prev(
        Res.N2 + 1U, std::vector<double>(MaxUInt + 1U, 0.0));
    for (size_t J = 0U; J <= Res.N2; ++J) {
      Prev[J][0U] = 1.0;
    }
    for (size_t I = 1U; I <= Res.N1; ++I) {
      std::vector<std::vector<double>> Curr(
          Res.N2 + 1U, std::vector<double>(MaxUInt + 1U, 0.0));
      Curr[0U][0U] = 1.0;
      for (size_t J = 1U; J <= Res.N2; ++J) {
        const size_t MaxInv = I * J;
        for (size_t U = 0U; U <= MaxInv; ++U) {
          double Ways = Curr[J - 1U][U];
          if (U >= J) {
            Ways += Prev[J][U - J];
          }
          Curr[J][U] = Ways;
        }
      }
      Prev.swap(Curr);
    }

    double TotalWays = 0.0;
    double TailWays = 0.0;
    for (size_t U = 0U; U <= MaxUInt; ++U) {
      TotalWays += Prev[Res.N2][U];
      if (U <= TargetU) {
        TailWays += Prev[Res.N2][U];
      }
    }
    PValue = (TotalWays > 0.0) ? std::min(1.0, 2.0 * (TailWays / TotalWays))
                               : 1.0;
  } else {
    Method = "asymptotic_tie_continuity_corrected";
    const double Nd = static_cast<double>(TotalN);
    const double MeanU = 0.5 * MaxU;
    const double VarU =
        (MaxU / 12.0) *
        ((Nd + 1.0) - TieSum / (Nd * (Nd - 1.0)));
    if (VarU <= 1e-15) {
      PValue = 1.0;
    } else {
      const double SigmaU = std::sqrt(VarU);
      const double Diff = std::fabs(U1 - MeanU);
      const double Z = std::max(0.0, Diff - 0.5) / SigmaU;
      constexpr double kSqrt2 = 1.41421356237309504880;
      PValue = std::clamp(std::erfc(Z / kSqrt2), 0.0, 1.0);
    }
  }

  Res.Status = "ok";
  Res.Method = std::move(Method);
  Res.U1 = U1;
  Res.U2 = U2;
  Res.UMin = UMin;
  Res.PValueTwoSided = PValue;
  Res.VarghaDelaneyA12 = A12;
  Res.A12Magnitude = classifyA12Magnitude(A12);
  return Res;
}

TwoSampleTestResult computeMannWhitneyUAndA12Optional(
    const std::vector<std::optional<double>> &Sample1,
    const std::vector<std::optional<double>> &Sample2) {
  std::vector<double> Clean1;
  std::vector<double> Clean2;
  Clean1.reserve(Sample1.size());
  Clean2.reserve(Sample2.size());
  bool Missing = false;
  for (const auto &Item : Sample1) {
    if (!Item.has_value() || !std::isfinite(*Item)) {
      Missing = true;
    } else {
      Clean1.push_back(*Item);
    }
  }
  for (const auto &Item : Sample2) {
    if (!Item.has_value() || !std::isfinite(*Item)) {
      Missing = true;
    } else {
      Clean2.push_back(*Item);
    }
  }
  if (Missing) {
    TwoSampleTestResult Res;
    Res.Status = "missing_values";
    Res.Method = "none";
    Res.N1 = Clean1.size();
    Res.N2 = Clean2.size();
    Res.A12Magnitude = "NA";
    return Res;
  }
  return computeMannWhitneyUAndA12(Clean1, Clean2);
}

PairedRandomizationTestResult
computePairedRandomizationTest(const std::vector<double> &Differences) {
  PairedRandomizationTestResult Result;
  Result.PairCount = Differences.size();
  for (const double Difference : Differences) {
    if (!std::isfinite(Difference)) {
      throw StatisticsError("配对差值必须全部为有限数值");
    }
  }
  if (Differences.size() < 3U) {
    return Result;
  }

  double ObservedSum = 0.0;
  for (const double Difference : Differences) {
    ObservedSum += Difference;
  }
  Result.MeanDifference =
      ObservedSum / static_cast<double>(Differences.size());
  const double ObservedMagnitude = std::fabs(ObservedSum);
  const double Tolerance = std::max(1.0, ObservedMagnitude) * 1e-12;

  std::uint64_t ExtremeCount = 0;
  std::uint64_t AssignmentCount = 0;
  if (Differences.size() <= 20U) {
    Result.Method = "exact_sign_flip";
    AssignmentCount = std::uint64_t{1} << Differences.size();
    for (std::uint64_t Assignment = 0; Assignment < AssignmentCount;
         ++Assignment) {
      double PermutedSum = 0.0;
      for (size_t Index = 0; Index < Differences.size(); ++Index) {
        const bool Positive =
            (Assignment & (std::uint64_t{1} << Index)) != 0U;
        PermutedSum += Positive ? Differences[Index] : -Differences[Index];
      }
      if (std::fabs(PermutedSum) + Tolerance >= ObservedMagnitude) {
        ++ExtremeCount;
      }
    }
    Result.PValueTwoSided =
        static_cast<double>(ExtremeCount) /
        static_cast<double>(AssignmentCount);
  } else {
    Result.Method = "monte_carlo_sign_flip";
    constexpr std::uint64_t kDrawCount = 100000U;
    std::mt19937_64 Random(0x5eedULL);
    for (std::uint64_t Draw = 0; Draw < kDrawCount; ++Draw) {
      double PermutedSum = 0.0;
      for (const double Difference : Differences) {
        PermutedSum += ((Random() & 1U) != 0U) ? Difference : -Difference;
      }
      if (std::fabs(PermutedSum) + Tolerance >= ObservedMagnitude) {
        ++ExtremeCount;
      }
    }
    Result.PValueTwoSided =
        static_cast<double>(ExtremeCount + 1U) /
        static_cast<double>(kDrawCount + 1U);
  }
  Result.Status = "ok";
  return Result;
}

json::Value toJson(const TwoSampleTestResult &Input) {
  json::Value::Object Obj;
  Obj["status"] = Input.Status;
  Obj["method"] = Input.Method;
  Obj["n1"] = static_cast<std::int64_t>(Input.N1);
  Obj["n2"] = static_cast<std::int64_t>(Input.N2);
  Obj["u1"] = optionalDoubleJson(Input.U1);
  Obj["u2"] = optionalDoubleJson(Input.U2);
  Obj["u_min"] = optionalDoubleJson(Input.UMin);
  Obj["p_value_two_sided"] = optionalDoubleJson(Input.PValueTwoSided);
  Obj["vargha_delaney_a12"] = optionalDoubleJson(Input.VarghaDelaneyA12);
  Obj["a12_magnitude"] =
      Input.VarghaDelaneyA12.has_value() ? json::Value(Input.A12Magnitude)
                                         : json::Value(nullptr);
  return json::Value(Obj);
}

json::Value toJson(const PairedRandomizationTestResult &Input) {
  json::Value::Object Obj;
  Obj["status"] = Input.Status;
  Obj["method"] = Input.Method;
  Obj["pair_count"] = static_cast<std::int64_t>(Input.PairCount);
  Obj["mean_difference"] = optionalDoubleJson(Input.MeanDifference);
  Obj["p_value_two_sided"] = optionalDoubleJson(Input.PValueTwoSided);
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
