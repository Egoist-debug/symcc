#include "dnslab_core/release_analysis.hpp"

#include "DST1Mutator.h"
#include "DST1Transcript.h"
#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/process.hpp"
#include "dnslab_core/reporting.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string_view>

namespace dnslab {

namespace {

std::string trimCopy(std::string_view Input) {
  size_t Start = 0;
  while (Start < Input.size() &&
         std::isspace(static_cast<unsigned char>(Input[Start]))) {
    ++Start;
  }
  size_t End = Input.size();
  while (End > Start &&
         std::isspace(static_cast<unsigned char>(Input[End - 1]))) {
    --End;
  }
  return std::string(Input.substr(Start, End - Start));
}

bool startsWith(std::string_view Value, std::string_view Prefix) {
  return Value.size() >= Prefix.size() &&
         Value.substr(0, Prefix.size()) == Prefix;
}

std::optional<std::int64_t> parseLeadingInt64(std::string_view Raw) {
  const std::string Trimmed = trimCopy(Raw);
  if (Trimmed.empty()) {
    return std::nullopt;
  }
  char *EndPtr = nullptr;
  const long long Parsed = std::strtoll(Trimmed.c_str(), &EndPtr, 10);
  if (EndPtr == Trimmed.c_str()) {
    return std::nullopt;
  }
  return static_cast<std::int64_t>(Parsed);
}

std::optional<std::string> extractAfterPrefix(std::string_view Line,
                                              std::string_view Prefix) {
  if (!startsWith(Line, Prefix)) {
    return std::nullopt;
  }
  return trimCopy(Line.substr(Prefix.size()));
}

std::vector<uint8_t> readBinary(const std::filesystem::path &Path) {
  std::ifstream Input(Path, std::ios::binary);
  if (!Input) {
    return {};
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(Input)),
                              std::istreambuf_iterator<char>());
}

std::set<std::string> parseShowmapEdges(const std::filesystem::path &TracePath) {
  std::set<std::string> Edges;
  std::ifstream Input(TracePath);
  if (!Input) {
    return Edges;
  }
  std::string Line;
  while (std::getline(Input, Line)) {
    const std::string Trimmed = trimCopy(Line);
    if (Trimmed.empty() || Trimmed[0] == '#') {
      continue;
    }
    const size_t Colon = Trimmed.find(':');
    const std::string EdgeId =
        trimCopy(Colon == std::string::npos ? std::string_view(Trimmed)
                                            : std::string_view(Trimmed).substr(0, Colon));
    if (!EdgeId.empty()) {
      Edges.insert(EdgeId);
    }
  }
  return Edges;
}

std::vector<std::string> loadExclusiveEdges(const std::filesystem::path &Path) {
  if (!std::filesystem::is_regular_file(Path)) {
    throw ReleaseAnalysisError("exclusive edges 文件不存在: " + Path.string());
  }
  const auto EdgeSet = parseShowmapEdges(Path);
  return std::vector<std::string>(EdgeSet.begin(), EdgeSet.end());
}

struct Dst1SemanticSummary {
  bool IsDst1 = false;
  bool WireValid = false;
  bool PoisonEligible = false;
  std::int64_t ResponseCount = 0;
  std::int64_t TotalRrCount = 0;
  bool HasCompressionPointer = false;
  std::vector<std::int64_t> Rcodes;
  std::string Bucket = "raw_or_non_dst1";
};

bool skipDnsNameAndCheckCompression(const std::vector<uint8_t> &Pkt,
                                    size_t &Offset, bool &HasPointer) {
  size_t Guard = 0;
  while (Offset < Pkt.size() && Guard < 256) {
    ++Guard;
    const uint8_t Len = Pkt[Offset];
    if (Len == 0) {
      ++Offset;
      return true;
    }
    if ((Len & 0xC0U) == 0xC0U) {
      if (Offset + 1 >= Pkt.size()) {
        return false;
      }
      HasPointer = true;
      Offset += 2;
      return true;
    }
    if ((Len & 0xC0U) != 0) {
      return false;
    }
    Offset += 1 + static_cast<size_t>(Len);
    if (Offset > Pkt.size()) {
      return false;
    }
  }
  return false;
}

Dst1SemanticSummary classifyDst1Input(const std::vector<uint8_t> &Bytes) {
  Dst1SemanticSummary Summary;
  if (Bytes.size() < geninput::dst1::RESPONSE_LENGTHS_OFFSET ||
      Bytes[0] != 'D' || Bytes[1] != 'S' || Bytes[2] != 'T' || Bytes[3] != '1') {
    Summary.Bucket = "raw_or_non_dst1";
    return Summary;
  }
  Summary.IsDst1 = true;
  const auto Wire = geninput::DST1Mutator::validateWire(Bytes);
  Summary.WireValid = Wire.ok();
  const auto Poison = geninput::DST1Mutator::validatePoisonEligible(Bytes);
  Summary.PoisonEligible = Poison.ok();

  const size_t RespCount = Bytes[geninput::dst1::RESPONSE_COUNT_OFFSET];
  Summary.ResponseCount = static_cast<std::int64_t>(RespCount);
  const size_t PrefixSize = geninput::dst1::computePrefixSize(RespCount);
  if (Wire.ok() && PrefixSize <= Bytes.size()) {
    const auto QLen =
        geninput::dst1::readU16Le(Bytes, geninput::dst1::QUERY_LENGTH_OFFSET);
    size_t Cursor = PrefixSize + (QLen.has_value() ? *QLen : 0U);
    for (size_t I = 0; I < RespCount; ++I) {
      const auto RLen = geninput::dst1::readU16Le(
          Bytes, geninput::dst1::RESPONSE_LENGTHS_OFFSET +
                     I * geninput::dst1::LENGTH_FIELD_SIZE);
      if (!RLen.has_value() || Cursor + *RLen > Bytes.size()) {
        break;
      }
      std::vector<uint8_t> Resp(Bytes.begin() + static_cast<std::ptrdiff_t>(Cursor),
                                Bytes.begin() + static_cast<std::ptrdiff_t>(Cursor + *RLen));
      Cursor += *RLen;
      if (Resp.size() >= 12) {
        const std::int64_t Rcode = static_cast<std::int64_t>(Resp[3] & 0x0FU);
        Summary.Rcodes.push_back(Rcode);
        const uint16_t QdCount =
            static_cast<uint16_t>((Resp[4] << 8) | Resp[5]);
        const uint16_t AnCount =
            static_cast<uint16_t>((Resp[6] << 8) | Resp[7]);
        const uint16_t NsCount =
            static_cast<uint16_t>((Resp[8] << 8) | Resp[9]);
        const uint16_t ArCount =
            static_cast<uint16_t>((Resp[10] << 8) | Resp[11]);
        Summary.TotalRrCount += static_cast<std::int64_t>(AnCount) + NsCount + ArCount;
        size_t Off = 12;
        bool Ok = true;
        for (uint16_t Q = 0; Q < QdCount && Ok; ++Q) {
          Ok = skipDnsNameAndCheckCompression(Resp, Off,
                                              Summary.HasCompressionPointer);
          if (Ok && Off + 4 <= Resp.size()) {
            Off += 4;
          } else {
            Ok = false;
          }
        }
        const uint32_t RrTotal =
            static_cast<uint32_t>(AnCount) + NsCount + ArCount;
        for (uint32_t R = 0; R < RrTotal && Ok && R < 64; ++R) {
          Ok = skipDnsNameAndCheckCompression(Resp, Off,
                                              Summary.HasCompressionPointer);
          if (!Ok || Off + 10 > Resp.size()) {
            break;
          }
          const uint16_t RType =
              static_cast<uint16_t>((Resp[Off] << 8) | Resp[Off + 1]);
          const uint16_t RdLen =
              static_cast<uint16_t>((Resp[Off + 8] << 8) | Resp[Off + 9]);
          Off += 10;
          if (Off + RdLen > Resp.size()) {
            break;
          }
          size_t RdataOff = Off;
          if (RType == 2 || RType == 5 || RType == 12 || RType == 39) {
            (void)skipDnsNameAndCheckCompression(Resp, RdataOff,
                                                 Summary.HasCompressionPointer);
          } else if (RType == 15 && RdLen > 2) {
            RdataOff += 2;
            (void)skipDnsNameAndCheckCompression(Resp, RdataOff,
                                                 Summary.HasCompressionPointer);
          } else if (RType == 6) {
            if (skipDnsNameAndCheckCompression(Resp, RdataOff,
                                               Summary.HasCompressionPointer) &&
                RdataOff < Off + RdLen) {
              (void)skipDnsNameAndCheckCompression(
                  Resp, RdataOff, Summary.HasCompressionPointer);
            }
          }
          Off += RdLen;
        }
      }
    }
  }

  if (!Summary.WireValid) {
    Summary.Bucket = "dst1_wire_malformed";
  } else if (!Summary.PoisonEligible) {
    Summary.Bucket = "dst1_wire_valid_non_poison";
  } else if (Summary.HasCompressionPointer) {
    Summary.Bucket = "dst1_poison_compression_pointer";
  } else if (Summary.ResponseCount > 1) {
    Summary.Bucket = "dst1_poison_multi_response";
  } else if (Summary.TotalRrCount > 1) {
    Summary.Bucket = "dst1_poison_multi_rr";
  } else {
    Summary.Bucket = "dst1_poison_single_response";
  }
  return Summary;
}

json::Value dst1SummaryToJson(const Dst1SemanticSummary &Summary) {
  json::Value::Object Obj;
  Obj["is_dst1"] = Summary.IsDst1;
  Obj["wire_valid"] = Summary.WireValid;
  Obj["poison_eligible"] = Summary.PoisonEligible;
  Obj["response_count"] = Summary.ResponseCount;
  Obj["total_rr_count"] = Summary.TotalRrCount;
  Obj["has_compression_pointer"] = Summary.HasCompressionPointer;
  Obj["semantic_bucket"] = Summary.Bucket;
  json::Value::Array RcodesArr;
  for (const auto Code : Summary.Rcodes) {
    RcodesArr.emplace_back(Code);
  }
  Obj["rcodes"] = std::move(RcodesArr);
  return Obj;
}

namespace {

void skipJsonWs(std::string_view S, size_t &Pos) {
  while (Pos < S.size() &&
         (S[Pos] == ' ' || S[Pos] == '\t' || S[Pos] == '\n' || S[Pos] == '\r')) {
    ++Pos;
  }
}

bool parseJsonStringToken(std::string_view S, size_t &Pos, std::string &Out) {
  skipJsonWs(S, Pos);
  if (Pos >= S.size() || S[Pos] != '"') {
    return false;
  }
  ++Pos;
  Out.clear();
  while (Pos < S.size()) {
    const char C = S[Pos++];
    if (C == '"') {
      return true;
    }
    if (C == '\\') {
      if (Pos >= S.size()) {
        return false;
      }
      const char Esc = S[Pos++];
      switch (Esc) {
      case '"': Out.push_back('"'); break;
      case '\\': Out.push_back('\\'); break;
      case '/': Out.push_back('/'); break;
      case 'b': Out.push_back('\b'); break;
      case 'f': Out.push_back('\f'); break;
      case 'n': Out.push_back('\n'); break;
      case 'r': Out.push_back('\r'); break;
      case 't': Out.push_back('\t'); break;
      case 'u':
        if (Pos + 4 <= S.size()) {
          Pos += 4;
          Out.push_back('?');
        }
        break;
      default:
        Out.push_back(Esc);
        break;
      }
    } else {
      Out.push_back(C);
    }
  }
  return false;
}

bool skipJsonValueStreaming(std::string_view S, size_t &Pos) {
  skipJsonWs(S, Pos);
  if (Pos >= S.size()) {
    return false;
  }
  const char C = S[Pos];
  if (C == '"') {
    ++Pos;
    while (Pos < S.size()) {
      const char Ch = S[Pos++];
      if (Ch == '\\') {
        if (Pos < S.size()) {
          ++Pos;
        }
      } else if (Ch == '"') {
        return true;
      }
    }
    return false;
  }
  if (C == '{' || C == '[') {
    int Depth = 0;
    bool InStr = false;
    while (Pos < S.size()) {
      const char Ch = S[Pos++];
      if (InStr) {
        if (Ch == '\\') {
          if (Pos < S.size()) {
            ++Pos;
          }
        } else if (Ch == '"') {
          InStr = false;
        }
      } else {
        if (Ch == '"') {
          InStr = true;
        } else if (Ch == '{' || Ch == '[') {
          ++Depth;
        } else if (Ch == '}' || Ch == ']') {
          --Depth;
          if (Depth == 0) {
            return true;
          }
        }
      }
    }
    return false;
  }
  while (Pos < S.size()) {
    const char Ch = S[Pos];
    if (Ch == ',' || Ch == '}' || Ch == ']' || Ch == ' ' || Ch == '\t' ||
        Ch == '\n' || Ch == '\r') {
      break;
    }
    ++Pos;
  }
  return true;
}

std::optional<std::int64_t> parseJsonInt64Token(std::string_view S, size_t &Pos) {
  skipJsonWs(S, Pos);
  const size_t Start = Pos;
  if (Pos < S.size() && S[Pos] == '-') {
    ++Pos;
  }
  const size_t DigitsStart = Pos;
  while (Pos < S.size() && S[Pos] >= '0' && S[Pos] <= '9') {
    ++Pos;
  }
  if (Pos == DigitsStart) {
    return std::nullopt;
  }
  std::int64_t Val = 0;
  try {
    Val = std::stoll(std::string(S.substr(Start, Pos - Start)));
  } catch (const std::exception &) {
    return std::nullopt;
  }
  return Val;
}

std::optional<bool> parseJsonBoolToken(std::string_view S, size_t &Pos) {
  skipJsonWs(S, Pos);
  if (Pos + 4 <= S.size() && S.substr(Pos, 4) == "true") {
    Pos += 4;
    return true;
  }
  if (Pos + 5 <= S.size() && S.substr(Pos, 5) == "false") {
    Pos += 5;
    return false;
  }
  return std::nullopt;
}

struct LlvmCovSnapshot {
  std::set<std::string> Functions;
  std::set<std::string> Lines;
  std::set<std::string> Branches;
};

struct RawLlvmBranch {
  std::int64_t LineStart = 0;
  std::int64_t ColStart = 0;
  std::int64_t TrueCount = 0;
  std::int64_t FalseCount = 0;
  std::int64_t FileId = 0;
};

void parseLlvmCovBranchesArray(std::string_view S, size_t &Pos,
                               std::vector<RawLlvmBranch> &Out) {
  skipJsonWs(S, Pos);
  if (Pos >= S.size() || S[Pos] != '[') {
    (void)skipJsonValueStreaming(S, Pos);
    return;
  }
  ++Pos;
  while (Pos < S.size()) {
    skipJsonWs(S, Pos);
    if (Pos >= S.size() || S[Pos] == ']') {
      if (Pos < S.size()) {
        ++Pos;
      }
      return;
    }
    if (S[Pos] == ',') {
      ++Pos;
      continue;
    }
    if (S[Pos] != '[') {
      (void)skipJsonValueStreaming(S, Pos);
      continue;
    }
    ++Pos;
    std::int64_t Vals[7] = {0, 0, 0, 0, 0, 0, 0};
    int Idx = 0;
    while (Pos < S.size()) {
      skipJsonWs(S, Pos);
      if (Pos >= S.size() || S[Pos] == ']') {
        if (Pos < S.size()) {
          ++Pos;
        }
        break;
      }
      if (S[Pos] == ',') {
        ++Pos;
        continue;
      }
      if (Idx < 7) {
        if (auto V = parseJsonInt64Token(S, Pos)) {
          Vals[Idx] = *V;
        } else {
          (void)skipJsonValueStreaming(S, Pos);
        }
      } else {
        (void)skipJsonValueStreaming(S, Pos);
      }
      ++Idx;
    }
    if (Idx >= 6 && (Vals[4] > 0 || Vals[5] > 0)) {
      RawLlvmBranch B;
      B.LineStart = Vals[0];
      B.ColStart = Vals[1];
      B.TrueCount = Vals[4];
      B.FalseCount = Vals[5];
      B.FileId = (Idx >= 7) ? Vals[6] : 0;
      Out.push_back(B);
    }
  }
}

void parseLlvmCovSegmentsArray(std::string_view S, size_t &Pos,
                               std::vector<std::int64_t> &ExecLines) {
  skipJsonWs(S, Pos);
  if (Pos >= S.size() || S[Pos] != '[') {
    (void)skipJsonValueStreaming(S, Pos);
    return;
  }
  ++Pos;
  while (Pos < S.size()) {
    skipJsonWs(S, Pos);
    if (Pos >= S.size() || S[Pos] == ']') {
      if (Pos < S.size()) {
        ++Pos;
      }
      return;
    }
    if (S[Pos] == ',') {
      ++Pos;
      continue;
    }
    if (S[Pos] != '[') {
      (void)skipJsonValueStreaming(S, Pos);
      continue;
    }
    ++Pos;
    std::int64_t Line = 0;
    std::int64_t Count = 0;
    bool HasCount = false;
    bool IsGap = false;
    int Idx = 0;
    while (Pos < S.size()) {
      skipJsonWs(S, Pos);
      if (Pos >= S.size() || S[Pos] == ']') {
        if (Pos < S.size()) {
          ++Pos;
        }
        break;
      }
      if (S[Pos] == ',') {
        ++Pos;
        continue;
      }
      if (Idx == 0) {
        if (auto V = parseJsonInt64Token(S, Pos)) {
          Line = *V;
        } else {
          (void)skipJsonValueStreaming(S, Pos);
        }
      } else if (Idx == 2) {
        if (auto V = parseJsonInt64Token(S, Pos)) {
          Count = *V;
        } else {
          (void)skipJsonValueStreaming(S, Pos);
        }
      } else if (Idx == 3) {
        if (auto B = parseJsonBoolToken(S, Pos)) {
          HasCount = *B;
        } else if (auto V = parseJsonInt64Token(S, Pos)) {
          HasCount = (*V != 0);
        } else {
          (void)skipJsonValueStreaming(S, Pos);
        }
      } else if (Idx == 5) {
        if (auto B = parseJsonBoolToken(S, Pos)) {
          IsGap = *B;
        } else if (auto V = parseJsonInt64Token(S, Pos)) {
          IsGap = (*V != 0);
        } else {
          (void)skipJsonValueStreaming(S, Pos);
        }
      } else {
        (void)skipJsonValueStreaming(S, Pos);
      }
      ++Idx;
    }
    if (Idx >= 4 && HasCount && Count > 0 && !IsGap && Line > 0) {
      ExecLines.push_back(Line);
    }
  }
}

void emitBranchesToSet(const std::vector<RawLlvmBranch> &RawBranches,
                       const std::vector<std::string> &Filenames,
                       const std::string &FallbackFile,
                       std::set<std::string> &Branches) {
  for (const auto &B : RawBranches) {
    std::string FilePath = FallbackFile;
    if (B.FileId >= 0 && static_cast<size_t>(B.FileId) < Filenames.size()) {
      FilePath = Filenames[static_cast<size_t>(B.FileId)];
    } else if (!Filenames.empty()) {
      FilePath = Filenames.front();
    }
    const std::string FileBase =
        FilePath.empty() ? "unknown"
                         : std::filesystem::path(FilePath).filename().string();
    if (B.TrueCount > 0) {
      Branches.insert(FileBase + ":" + std::to_string(B.LineStart) + ":" +
                      std::to_string(B.ColStart) + ":T");
    }
    if (B.FalseCount > 0) {
      Branches.insert(FileBase + ":" + std::to_string(B.LineStart) + ":" +
                      std::to_string(B.ColStart) + ":F");
    }
  }
}

void parseLlvmCovFunctionsArray(std::string_view S, size_t &Pos,
                                LlvmCovSnapshot &Snapshot) {
  skipJsonWs(S, Pos);
  if (Pos >= S.size() || S[Pos] != '[') {
    (void)skipJsonValueStreaming(S, Pos);
    return;
  }
  ++Pos;
  while (Pos < S.size()) {
    skipJsonWs(S, Pos);
    if (Pos >= S.size() || S[Pos] == ']') {
      if (Pos < S.size()) {
        ++Pos;
      }
      return;
    }
    if (S[Pos] == ',') {
      ++Pos;
      continue;
    }
    if (S[Pos] != '{') {
      (void)skipJsonValueStreaming(S, Pos);
      continue;
    }
    ++Pos;
    std::int64_t Count = 0;
    bool HasCount = false;
    std::string Name;
    std::vector<std::string> Filenames;
    std::vector<RawLlvmBranch> RawBranches;
    std::string Key;
    while (Pos < S.size()) {
      skipJsonWs(S, Pos);
      if (Pos >= S.size() || S[Pos] == '}') {
        if (Pos < S.size()) {
          ++Pos;
        }
        break;
      }
      if (S[Pos] == ',') {
        ++Pos;
        continue;
      }
      if (!parseJsonStringToken(S, Pos, Key)) {
        break;
      }
      skipJsonWs(S, Pos);
      if (Pos >= S.size() || S[Pos] != ':') {
        break;
      }
      ++Pos;
      if (Key == "count") {
        if (auto V = parseJsonInt64Token(S, Pos)) {
          Count = *V;
          HasCount = true;
        } else {
          (void)skipJsonValueStreaming(S, Pos);
        }
      } else if (Key == "name") {
        (void)parseJsonStringToken(S, Pos, Name);
      } else if (Key == "filenames") {
        skipJsonWs(S, Pos);
        if (Pos < S.size() && S[Pos] == '[') {
          ++Pos;
          while (Pos < S.size()) {
            skipJsonWs(S, Pos);
            if (Pos >= S.size() || S[Pos] == ']') {
              if (Pos < S.size()) {
                ++Pos;
              }
              break;
            }
            if (S[Pos] == ',') {
              ++Pos;
              continue;
            }
            std::string FnPath;
            if (parseJsonStringToken(S, Pos, FnPath)) {
              Filenames.push_back(std::move(FnPath));
            } else {
              (void)skipJsonValueStreaming(S, Pos);
            }
          }
        } else {
          (void)skipJsonValueStreaming(S, Pos);
        }
      } else if (Key == "branches") {
        parseLlvmCovBranchesArray(S, Pos, RawBranches);
      } else {
        (void)skipJsonValueStreaming(S, Pos);
      }
    }
    if (HasCount && Count > 0 && !Name.empty()) {
      std::string Label = Name;
      if (!Filenames.empty() && !Filenames.front().empty()) {
        Label = std::filesystem::path(Filenames.front()).filename().string() +
                ":" + Name;
      }
      Snapshot.Functions.insert(std::move(Label));
    }
    if (!RawBranches.empty()) {
      emitBranchesToSet(RawBranches, Filenames,
                        Filenames.empty() ? std::string() : Filenames.front(),
                        Snapshot.Branches);
    }
  }
}

void parseLlvmCovFilesArray(std::string_view S, size_t &Pos,
                            LlvmCovSnapshot &Snapshot) {
  skipJsonWs(S, Pos);
  if (Pos >= S.size() || S[Pos] != '[') {
    (void)skipJsonValueStreaming(S, Pos);
    return;
  }
  ++Pos;
  while (Pos < S.size()) {
    skipJsonWs(S, Pos);
    if (Pos >= S.size() || S[Pos] == ']') {
      if (Pos < S.size()) {
        ++Pos;
      }
      return;
    }
    if (S[Pos] == ',') {
      ++Pos;
      continue;
    }
    if (S[Pos] != '{') {
      (void)skipJsonValueStreaming(S, Pos);
      continue;
    }
    ++Pos;
    std::string Filename;
    std::vector<std::int64_t> ExecLines;
    std::vector<RawLlvmBranch> FileBranches;
    std::string Key;
    while (Pos < S.size()) {
      skipJsonWs(S, Pos);
      if (Pos >= S.size() || S[Pos] == '}') {
        if (Pos < S.size()) {
          ++Pos;
        }
        break;
      }
      if (S[Pos] == ',') {
        ++Pos;
        continue;
      }
      if (!parseJsonStringToken(S, Pos, Key)) {
        break;
      }
      skipJsonWs(S, Pos);
      if (Pos >= S.size() || S[Pos] != ':') {
        break;
      }
      ++Pos;
      if (Key == "filename") {
        (void)parseJsonStringToken(S, Pos, Filename);
      } else if (Key == "segments") {
        parseLlvmCovSegmentsArray(S, Pos, ExecLines);
      } else if (Key == "branches") {
        parseLlvmCovBranchesArray(S, Pos, FileBranches);
      } else {
        (void)skipJsonValueStreaming(S, Pos);
      }
    }
    if (!Filename.empty()) {
      const std::string FileBase =
          std::filesystem::path(Filename).filename().string();
      for (const auto L : ExecLines) {
        Snapshot.Lines.insert(FileBase + ":" + std::to_string(L));
      }
      if (!FileBranches.empty()) {
        emitBranchesToSet(FileBranches, {Filename}, Filename,
                          Snapshot.Branches);
      }
    }
  }
}

LlvmCovSnapshot parseLlvmCovSnapshotFromJson(const std::string &JsonText) {
  // Streaming O(1)-memory parser over llvm-cov export JSON. Avoids allocating
  // gigabytes of DOM nodes for macro expansions/regions/segments on large ELFs.
  LlvmCovSnapshot Snapshot;
  const std::string_view S(JsonText);
  size_t Pos = 0;
  skipJsonWs(S, Pos);
  if (Pos >= S.size() || S[Pos] != '{') {
    return Snapshot;
  }
  ++Pos;
  std::string Key;
  while (Pos < S.size()) {
    skipJsonWs(S, Pos);
    if (Pos >= S.size() || S[Pos] == '}') {
      break;
    }
    if (S[Pos] == ',') {
      ++Pos;
      continue;
    }
    if (!parseJsonStringToken(S, Pos, Key)) {
      break;
    }
    skipJsonWs(S, Pos);
    if (Pos >= S.size() || S[Pos] != ':') {
      break;
    }
    ++Pos;
    if (Key != "data") {
      (void)skipJsonValueStreaming(S, Pos);
      continue;
    }
    skipJsonWs(S, Pos);
    if (Pos >= S.size() || S[Pos] != '[') {
      (void)skipJsonValueStreaming(S, Pos);
      continue;
    }
    ++Pos;
    while (Pos < S.size()) {
      skipJsonWs(S, Pos);
      if (Pos >= S.size() || S[Pos] == ']') {
        if (Pos < S.size()) {
          ++Pos;
        }
        break;
      }
      if (S[Pos] == ',') {
        ++Pos;
        continue;
      }
      if (S[Pos] != '{') {
        (void)skipJsonValueStreaming(S, Pos);
        continue;
      }
      ++Pos;
      std::string EntryKey;
      while (Pos < S.size()) {
        skipJsonWs(S, Pos);
        if (Pos >= S.size() || S[Pos] == '}') {
          if (Pos < S.size()) {
            ++Pos;
          }
          break;
        }
        if (S[Pos] == ',') {
          ++Pos;
          continue;
        }
        if (!parseJsonStringToken(S, Pos, EntryKey)) {
          break;
        }
        skipJsonWs(S, Pos);
        if (Pos >= S.size() || S[Pos] != ':') {
          break;
        }
        ++Pos;
        if (EntryKey == "functions") {
          parseLlvmCovFunctionsArray(S, Pos, Snapshot);
        } else if (EntryKey == "files") {
          parseLlvmCovFilesArray(S, Pos, Snapshot);
        } else {
          (void)skipJsonValueStreaming(S, Pos);
        }
      }
    }
  }
  return Snapshot;
}

std::vector<std::string> subtractStringSets(const std::set<std::string> &A,
                                            const std::set<std::string> &B) {
  std::vector<std::string> Out;
  for (const auto &Item : A) {
    if (B.count(Item) == 0) {
      Out.push_back(Item);
    }
  }
  return Out;
}

std::vector<std::string>
buildLlvmCovExportArgs(const Rq4AttributeOptions &Options,
                       const std::filesystem::path &ProfdataPath) {
  std::vector<std::string> Args = {Options.LlvmCovBin, "export",
                                   "--skip-expansions",
                                   Options.CovBin->string()};
  for (const auto &Obj : Options.CovObjects) {
    if (std::filesystem::exists(Obj)) {
      Args.push_back("-object");
      Args.push_back(Obj.string());
    }
  }
  Args.push_back("-instr-profile=" + ProfdataPath.string());
  return Args;
}

std::vector<std::filesystem::path>
collectNonEmptyProfraws(const std::filesystem::path &Dir) {
  std::vector<std::filesystem::path> Out;
  if (!std::filesystem::is_directory(Dir)) {
    return Out;
  }
  for (const auto &Entry : std::filesystem::directory_iterator(Dir)) {
    if (!Entry.is_regular_file()) {
      continue;
    }
    const auto Path = Entry.path();
    if (Path.extension() == ".profraw" && Entry.file_size() > 0) {
      Out.push_back(Path);
    }
  }
  std::sort(Out.begin(), Out.end());
  return Out;
}

} // namespace

std::string joinStrings(const std::vector<std::string> &Items,
                        const std::string &Sep) {
  std::ostringstream Out;
  for (size_t I = 0; I < Items.size(); ++I) {
    if (I > 0) {
      Out << Sep;
    }
    Out << Items[I];
  }
  return Out.str();
}

} // namespace

HelperMetricsBackfill
parseHelperMetricsBackfill(const std::filesystem::path &RunDir) {
  const auto StatsPath = RunDir / "symcc_sync" / "stats";
  if (!std::filesystem::is_regular_file(StatsPath)) {
    throw ReleaseAnalysisError("缺少 symcc_sync/stats: " + StatsPath.string());
  }

  std::ifstream StatsStream(StatsPath);
  if (!StatsStream) {
    throw ReleaseAnalysisError("无法读取 symcc_sync/stats: " +
                               StatsPath.string());
  }

  // Split into blocks separated by '----...' lines and retain the last non-empty block.
  std::vector<std::string> CurrentBlock;
  std::vector<std::string> LastNonEmptyBlock;
  std::string Line;
  while (std::getline(StatsStream, Line)) {
    const std::string Trimmed = trimCopy(Line);
    if (Trimmed.empty()) {
      continue;
    }
    if (Trimmed.size() >= 8 &&
        std::all_of(Trimmed.begin(), Trimmed.end(),
                    [](char Ch) { return Ch == '-'; })) {
      if (!CurrentBlock.empty()) {
        LastNonEmptyBlock = CurrentBlock;
        CurrentBlock.clear();
      }
      continue;
    }
    CurrentBlock.push_back(Trimmed);
  }
  if (!CurrentBlock.empty()) {
    LastNonEmptyBlock = CurrentBlock;
  }

  if (LastNonEmptyBlock.empty()) {
    throw ReleaseAnalysisError("symcc_sync/stats 不包含任何有效统计块: " +
                               StatsPath.string());
  }

  HelperMetricsBackfill Result;
  Result.RunDir = std::filesystem::weakly_canonical(RunDir);
  Result.StatsFile = std::filesystem::weakly_canonical(StatsPath);

  for (const auto &Row : LastNonEmptyBlock) {
    if (auto Val = extractAfterPrefix(Row, "Successful executions:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.SuccessfulExecutions = *N;
    } else if (auto Val = extractAfterPrefix(Row, "Time in successful executions:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.OkTimeMs = *N;
    } else if (auto Val = extractAfterPrefix(Row, "Solver time (successful executions):")) {
      if (auto N = parseLeadingInt64(*Val)) {
        Result.SolverTimeMs = *N;
        Result.SolverTimeSec = static_cast<double>(*N) / 1000.0;
      }
    } else if (auto Val = extractAfterPrefix(Row, "Failed executions:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.FailedExecutions = *N;
    } else if (auto Val = extractAfterPrefix(Row, "Time spent on failed executions:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.FailTimeMs = *N;
    } else if (auto Val = extractAfterPrefix(Row, "symcc_queue_expansions:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.SymccQueueExpansions = *N;
    } else if (auto Val = extractAfterPrefix(Row, "dedup_skipped_outputs:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.DedupSkippedOutputs = *N;
    } else if (auto Val = extractAfterPrefix(Row, "dst1_wire_ineligible_inputs:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.Dst1WireIneligibleInputs = *N;
    } else if (auto Val = extractAfterPrefix(Row, "poison_ineligible_inputs:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.PoisonIneligibleInputs = *N;
    } else if (auto Val = extractAfterPrefix(Row, "poison_ineligible_outputs:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.PoisonIneligibleOutputs = *N;
    } else if (auto Val = extractAfterPrefix(Row, "high_value_candidates:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.HighValueCandidates = *N;
    } else if (auto Val = extractAfterPrefix(Row, "high_value_processed:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.HighValueProcessed = *N;
    } else if (auto Val = extractAfterPrefix(Row, "high_value_new_coverage:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.HighValueNewCoverage = *N;
    } else if (auto Val = extractAfterPrefix(Row, "high_value_new_interesting:")) {
      if (auto N = parseLeadingInt64(*Val)) Result.HighValueNewInteresting = *N;
    }
  }

  const auto HelperLogPath = RunDir / "helper.log";
  if (std::filesystem::is_regular_file(HelperLogPath)) {
    Result.HelperLogPresent = true;
    std::ifstream LogStream(HelperLogPath);
    std::string LogLine;
    while (std::getline(LogStream, LogLine)) {
      const size_t GenPos = LogLine.find("Generated ");
      if (GenPos == std::string::npos) {
        continue;
      }
      const auto GenCount =
          parseLeadingInt64(std::string_view(LogLine).substr(GenPos + 10));
      if (!GenCount.has_value()) {
        continue;
      }
      ++Result.LoggedRuns;
      Result.GeneratedCandidatesTotal += *GenCount;
      if (*GenCount == 0) {
        ++Result.ZeroGenRuns;
      }
      const size_t StagedPos = LogLine.find("staged ", GenPos);
      if (StagedPos != std::string::npos) {
        if (const auto StagedCount = parseLeadingInt64(
                std::string_view(LogLine).substr(StagedPos + 7))) {
          Result.StagedCandidatesTotal += *StagedCount;
        }
      } else {
        const size_t CommaPos = LogLine.find(", ", GenPos);
        if (CommaPos != std::string::npos) {
          if (const auto InterestingCount = parseLeadingInt64(
                  std::string_view(LogLine).substr(CommaPos + 2))) {
            Result.StagedCandidatesTotal += *InterestingCount;
          }
        }
      }
    }
  }

  const auto RunResultPath = RunDir / "run_result.json";
  if (std::filesystem::is_regular_file(RunResultPath)) {
    try {
      const auto Loaded = json::loadRequiredJsonObject(RunResultPath);
      json::Value::Object Ref;
      if (const auto T = json::getNonEmptyString(json::findField(Loaded, "target"))) {
        Ref["target"] = *T;
      }
      if (const auto A = json::getNonEmptyString(json::findField(Loaded, "arm"))) {
        Ref["arm"] = *A;
      }
      if (const auto R = json::getStrictInt64(json::findField(Loaded, "repeat_index"))) {
        Ref["repeat_index"] = *R;
      }
      if (const auto *MetricsVal = json::findField(Loaded, "metrics")) {
        if (const auto *MetricsObj =
                std::get_if<json::Value::Object>(&MetricsVal->storage())) {
          if (const auto OrigSolver = json::getStrictDouble(
                  json::findField(*MetricsObj, "solver_time_sec"))) {
            Ref["original_solver_time_sec"] = *OrigSolver;
          }
        }
      }
      Result.SourceRunResult = json::Value(std::move(Ref));
    } catch (const std::exception &) {
      // Ignore malformed optional run_result.json; raw stats remain authoritative.
    }
  }

  return Result;
}

json::Value helperMetricsBackfillToJson(const HelperMetricsBackfill &Data) {
  json::Value::Object Obj;
  Obj["schema_version"] = "helper-metrics-backfill/v1";
  Obj["generated_utc"] = utcTimestampNow();
  Obj["run_dir"] = Data.RunDir.string();
  Obj["stats_file"] = Data.StatsFile.string();
  Obj["successful_executions"] = Data.SuccessfulExecutions;
  Obj["failed_executions"] = Data.FailedExecutions;
  Obj["ok_time_ms"] = Data.OkTimeMs;
  Obj["fail_time_ms"] = Data.FailTimeMs;
  Obj["solver_time_observed"] = Data.SolverTimeMs.has_value();
  json::setOptional(Obj, "solver_time_ms", Data.SolverTimeMs);
  json::setOptional(Obj, "solver_time_sec", Data.SolverTimeSec);
  Obj["symcc_queue_expansions"] = Data.SymccQueueExpansions;
  Obj["dedup_skipped_outputs"] = Data.DedupSkippedOutputs;
  Obj["dst1_wire_ineligible_inputs"] = Data.Dst1WireIneligibleInputs;
  Obj["poison_ineligible_inputs"] = Data.PoisonIneligibleInputs;
  Obj["poison_ineligible_outputs"] = Data.PoisonIneligibleOutputs;
  Obj["high_value_candidates"] = Data.HighValueCandidates;
  Obj["high_value_processed"] = Data.HighValueProcessed;
  Obj["high_value_new_coverage"] = Data.HighValueNewCoverage;
  Obj["high_value_new_interesting"] = Data.HighValueNewInteresting;
  Obj["helper_log_present"] = Data.HelperLogPresent;
  Obj["logged_runs"] = Data.LoggedRuns;
  Obj["generated_candidates_total"] = Data.GeneratedCandidatesTotal;
  Obj["staged_candidates_total"] = Data.StagedCandidatesTotal;
  Obj["zero_gen_runs"] = Data.ZeroGenRuns;
  if (Data.SourceRunResult.has_value()) {
    Obj["source_run_result"] = *Data.SourceRunResult;
  } else {
    Obj["source_run_result"] = json::Value();
  }
  return Obj;
}

int runBackfillHelperMetrics(
    const std::filesystem::path &RunDir,
    const std::optional<std::filesystem::path> &OutputPath) {
  const auto Parsed = parseHelperMetricsBackfill(RunDir);
  const auto Payload = helperMetricsBackfillToJson(Parsed);
  if (OutputPath.has_value()) {
    json::atomicWriteJson(*OutputPath, Payload, 2);
  }
  std::cout << Payload.dump(2) << '\n';
  return 0;
}

int runRq4Attribute(const Rq4AttributeOptions &Options) {
  const auto ExclusiveEdges = loadExclusiveEdges(Options.EdgesFile);
  if (!std::filesystem::is_directory(Options.CorpusDir)) {
    throw ReleaseAnalysisError("corpus 目录不存在: " +
                               Options.CorpusDir.string());
  }
  if (!std::filesystem::exists(Options.AflBin)) {
    throw ReleaseAnalysisError("AFL 二进制不存在: " + Options.AflBin.string());
  }

  std::filesystem::create_directories(Options.OutputDir);
  const auto WorkDir = Options.OutputDir / ".rq4_work";
  std::filesystem::remove_all(WorkDir);
  const auto TraceDir = WorkDir / "traces";
  std::filesystem::create_directories(TraceDir);

  struct CorpusEntry {
    std::string Name;
    std::filesystem::path Path;
    std::uintmax_t Size = 0;
    std::set<std::string> CoveredExclusiveEdges;
    Dst1SemanticSummary Semantic;
    std::vector<std::string> CoveredFunctions;
    std::vector<std::string> DifferentialFunctions;
    std::vector<std::string> DifferentialLines;
    std::vector<std::string> DifferentialBranches;
  };

  std::vector<CorpusEntry> Corpus;
  for (const auto &Entry : std::filesystem::directory_iterator(Options.CorpusDir)) {
    if (!Entry.is_regular_file()) {
      continue;
    }
    const std::string Name = Entry.path().filename().string();
    if (Name == "README.txt" || startsWith(Name, ".tmp_")) {
      continue;
    }
    CorpusEntry Item;
    Item.Name = Name;
    Item.Path = Entry.path();
    Item.Size = Entry.file_size();
    Corpus.push_back(std::move(Item));
  }
  std::sort(Corpus.begin(), Corpus.end(),
            [](const CorpusEntry &A, const CorpusEntry &B) {
              if (A.Size != B.Size) {
                return A.Size < B.Size;
              }
              return A.Name < B.Name;
            });

  const std::set<std::string> ExclusiveSet(ExclusiveEdges.begin(),
                                           ExclusiveEdges.end());

  // Attempt batch per-file directory trace first: afl-showmap -q -e -m none -t T -i corpus -o trace_dir -- bin [args]
  std::map<std::string, std::set<std::string>> EdgesByInput;
  if (!Corpus.empty()) {
    ProcessRequest BatchReq;
    BatchReq.Arguments = {Options.AflShowmapBin,
                          "-q",
                          "-e",
                          "-m",
                          "none",
                          "-t",
                          std::to_string(Options.TimeoutMs),
                          "-i",
                          Options.CorpusDir.string(),
                          "-o",
                          TraceDir.string(),
                          "--",
                          Options.AflBin.string()};
    BatchReq.Arguments.insert(BatchReq.Arguments.end(),
                              Options.TargetArgs.begin(),
                              Options.TargetArgs.end());
    BatchReq.Environment = Options.Environment;
    (void)runProcess(BatchReq);

    size_t ProducedTraces = 0;
    for (const auto &Item : Corpus) {
      const auto TracePath = TraceDir / Item.Name;
      if (std::filesystem::is_regular_file(TracePath)) {
        ++ProducedTraces;
        EdgesByInput[Item.Name] = parseShowmapEdges(TracePath);
      }
    }

    // Fallback: single-file afl-showmap if directory trace produced no files.
    if (ProducedTraces == 0) {
      for (size_t I = 0; I < Corpus.size(); ++I) {
        const auto SingleTrace =
            TraceDir / ("single_" + std::to_string(I) + ".txt");
        ProcessRequest SingleReq;
        SingleReq.Arguments = {Options.AflShowmapBin,
                               "-q",
                               "-e",
                               "-m",
                               "none",
                               "-t",
                               std::to_string(Options.TimeoutMs),
                               "-o",
                               SingleTrace.string(),
                               "--",
                               Options.AflBin.string()};
        SingleReq.Arguments.insert(SingleReq.Arguments.end(),
                                   Options.TargetArgs.begin(),
                                   Options.TargetArgs.end());
        SingleReq.Environment = Options.Environment;
        SingleReq.StdinFile = Corpus[I].Path;
        (void)runProcess(SingleReq);
        if (std::filesystem::is_regular_file(SingleTrace)) {
          EdgesByInput[Corpus[I].Name] = parseShowmapEdges(SingleTrace);
        }
      }
    }
  }

  // Intersect each input's edge set with the requested exclusive edge set.
  std::map<std::string, std::vector<size_t>> CoveringIndicesByEdge;
  for (size_t I = 0; I < Corpus.size(); ++I) {
    const auto Found = EdgesByInput.find(Corpus[I].Name);
    if (Found == EdgesByInput.end()) {
      continue;
    }
    for (const auto &EdgeId : Found->second) {
      if (ExclusiveSet.count(EdgeId) > 0) {
        Corpus[I].CoveredExclusiveEdges.insert(EdgeId);
        CoveringIndicesByEdge[EdgeId].push_back(I);
      }
    }
    if (!Corpus[I].CoveredExclusiveEdges.empty()) {
      Corpus[I].Semantic = classifyDst1Input(readBinary(Corpus[I].Path));
    }
  }

  // Greedy minimal set cover over all covered exclusive edges.
  std::set<std::string> Uncovered;
  for (const auto &[EdgeId, Indices] : CoveringIndicesByEdge) {
    if (!Indices.empty()) {
      Uncovered.insert(EdgeId);
    }
  }
  struct SetCoverEntry {
    size_t CorpusIndex = 0;
    std::vector<std::string> NewlyCoveredEdges;
  };
  std::vector<SetCoverEntry> MinimalCover;
  std::set<size_t> SelectedCorpusIndices;
  while (!Uncovered.empty()) {
    size_t BestIdx = Corpus.size();
    size_t BestGain = 0;
    for (size_t I = 0; I < Corpus.size(); ++I) {
      if (SelectedCorpusIndices.count(I) > 0 ||
          Corpus[I].CoveredExclusiveEdges.empty()) {
        continue;
      }
      size_t Gain = 0;
      for (const auto &E : Corpus[I].CoveredExclusiveEdges) {
        if (Uncovered.count(E) > 0) {
          ++Gain;
        }
      }
      if (Gain > BestGain) {
        BestGain = Gain;
        BestIdx = I;
      }
    }
    if (BestGain == 0 || BestIdx >= Corpus.size()) {
      break;
    }
    SelectedCorpusIndices.insert(BestIdx);
    SetCoverEntry Pick;
    Pick.CorpusIndex = BestIdx;
    for (const auto &E : Corpus[BestIdx].CoveredExclusiveEdges) {
      if (Uncovered.erase(E) > 0) {
        Pick.NewlyCoveredEdges.push_back(E);
      }
    }
    MinimalCover.push_back(std::move(Pick));
  }

  // Optional llvm-cov function/line/branch mapping and differential subtraction
  // for minimal set-cover inputs.
  std::string CovStatus = "not_requested";
  std::string GreyboxBaselineStatus = "not_provided";
  bool GreyboxBaselineApplied = false;
  LlvmCovSnapshot GreyboxSnapshot;
  std::vector<std::string> MergedCoveredFunctions;
  std::vector<std::string> MergedDifferentialFunctions;
  std::vector<std::string> MergedDifferentialLines;
  std::vector<std::string> MergedDifferentialBranches;

  if (Options.CovBin.has_value()) {
    if (!std::filesystem::exists(*Options.CovBin)) {
      CovStatus = "cov_bin_missing";
    } else if (MinimalCover.empty()) {
      CovStatus = "no_triggering_inputs";
    } else {
      if (Options.GreyboxProfdata.has_value()) {
        if (!std::filesystem::is_regular_file(*Options.GreyboxProfdata)) {
          GreyboxBaselineStatus = "greybox_profdata_missing";
        } else {
          ProcessRequest GbExp;
          GbExp.Arguments =
              buildLlvmCovExportArgs(Options, *Options.GreyboxProfdata);
          const auto GbRes = runProcess(GbExp);
          if (GbRes.ExitCode == 0 && !GbRes.StdoutText.empty()) {
            try {
              GreyboxSnapshot = parseLlvmCovSnapshotFromJson(GbRes.StdoutText);
              GreyboxBaselineApplied = true;
              GreyboxBaselineStatus = "applied";
            } catch (const std::exception &) {
              GreyboxBaselineStatus = "greybox_export_parse_error";
            }
          } else {
            GreyboxBaselineStatus = "greybox_export_failed";
          }
        }
      }

      const auto ProfDir = WorkDir / "prof";
      std::filesystem::create_directories(ProfDir);
      auto CovEnv = Options.Environment;
      if (Options.CovLdLibraryPath.has_value()) {
        CovEnv["LD_LIBRARY_PATH"] = *Options.CovLdLibraryPath;
      }

      std::vector<std::filesystem::path> AllProfrawFiles;
      const size_t PerCaseExportLimit = std::min<size_t>(MinimalCover.size(), 32);
      for (size_t K = 0; K < MinimalCover.size(); ++K) {
        const size_t Idx = MinimalCover[K].CorpusIndex;
        const auto CaseProfDir = ProfDir / ("case_" + std::to_string(K));
        std::filesystem::create_directories(CaseProfDir);

        auto RunCovWithPattern = [&](const std::string &PatternName) {
          ProcessRequest CovReq;
          CovReq.Arguments = {Options.CovBin->string()};
          CovReq.Arguments.insert(CovReq.Arguments.end(),
                                  Options.TargetArgs.begin(),
                                  Options.TargetArgs.end());
          CovReq.Environment = CovEnv;
          CovReq.Environment["LLVM_PROFILE_FILE"] =
              (CaseProfDir / PatternName).string();
          CovReq.StdinFile = Corpus[Idx].Path;
          (void)runProcess(CovReq);
          return collectNonEmptyProfraws(CaseProfDir);
        };

        auto CaseProfraws = RunCovWithPattern(
            Options.CovContinuousProfile ? "p_%p_%m_%c.profraw"
                                         : "p_%p_%m.profraw");
        if (CaseProfraws.empty() && !Options.CovContinuousProfile) {
          std::error_code RmEc;
          std::filesystem::remove_all(CaseProfDir, RmEc);
          std::filesystem::create_directories(CaseProfDir);
          CaseProfraws = RunCovWithPattern("p_%p_%m_%c.profraw");
        }

        if (!CaseProfraws.empty()) {
          AllProfrawFiles.insert(AllProfrawFiles.end(), CaseProfraws.begin(),
                                 CaseProfraws.end());
          if (K < PerCaseExportLimit) {
            const auto SingleData =
                ProfDir / ("p_" + std::to_string(K) + ".profdata");
            ProcessRequest MergeOne;
            MergeOne.Arguments = {Options.LlvmProfdataBin, "merge", "-sparse",
                                  "-o", SingleData.string()};
            for (const auto &PF : CaseProfraws) {
              MergeOne.Arguments.push_back(PF.string());
            }
            const auto MRes = runProcess(MergeOne);
            if (MRes.ExitCode == 0 && std::filesystem::is_regular_file(SingleData)) {
              ProcessRequest ExpOne;
              ExpOne.Arguments = buildLlvmCovExportArgs(Options, SingleData);
              const auto ERes = runProcess(ExpOne);
              if (ERes.ExitCode == 0 && !ERes.StdoutText.empty()) {
                try {
                  const auto CaseSnap =
                      parseLlvmCovSnapshotFromJson(ERes.StdoutText);
                  Corpus[Idx].CoveredFunctions.assign(CaseSnap.Functions.begin(),
                                                      CaseSnap.Functions.end());
                  if (GreyboxBaselineApplied) {
                    Corpus[Idx].DifferentialFunctions = subtractStringSets(
                        CaseSnap.Functions, GreyboxSnapshot.Functions);
                    Corpus[Idx].DifferentialLines = subtractStringSets(
                        CaseSnap.Lines, GreyboxSnapshot.Lines);
                    Corpus[Idx].DifferentialBranches = subtractStringSets(
                        CaseSnap.Branches, GreyboxSnapshot.Branches);
                  }
                } catch (const std::exception &) {
                }
              }
            }
          }
        }
      }
      if (AllProfrawFiles.empty()) {
        CovStatus = "no_profraw_generated";
      } else {
        const auto MergedData = ProfDir / "merged.profdata";
        ProcessRequest MergeAll;
        MergeAll.Arguments = {Options.LlvmProfdataBin, "merge", "-sparse", "-o",
                              MergedData.string()};
        for (const auto &PF : AllProfrawFiles) {
          MergeAll.Arguments.push_back(PF.string());
        }
        const auto MRes = runProcess(MergeAll);
        if (MRes.ExitCode != 0) {
          CovStatus = "llvm_profdata_failed";
        } else {
          ProcessRequest ExpAll;
          ExpAll.Arguments = buildLlvmCovExportArgs(Options, MergedData);
          const auto ERes = runProcess(ExpAll);
          if (ERes.ExitCode != 0 || ERes.StdoutText.empty()) {
            CovStatus = "llvm_cov_failed";
          } else {
            try {
              const auto MergedSnap =
                  parseLlvmCovSnapshotFromJson(ERes.StdoutText);
              MergedCoveredFunctions.assign(MergedSnap.Functions.begin(),
                                            MergedSnap.Functions.end());
              if (GreyboxBaselineApplied) {
                MergedDifferentialFunctions = subtractStringSets(
                    MergedSnap.Functions, GreyboxSnapshot.Functions);
                MergedDifferentialLines = subtractStringSets(
                    MergedSnap.Lines, GreyboxSnapshot.Lines);
                MergedDifferentialBranches = subtractStringSets(
                    MergedSnap.Branches, GreyboxSnapshot.Branches);
              }
              CovStatus = "llvm_cov_ok";
            } catch (const std::exception &) {
              CovStatus = "llvm_cov_parse_error";
            }
          }
        }
      }
    }
  }

  // Build JSON dossier and TSV table.
  std::map<std::string, std::int64_t> SemanticBucketCounts;
  json::Value::Array EdgeRows;
  std::ostringstream Tsv;
  Tsv << "edge_id\tcovered\ttriggering_input\tinput_bytes\tcovering_inputs\t"
         "semantic_bucket\tdst1_responses\tdst1_rr_count\tcovered_functions\t"
         "differential_functions\tdifferential_lines\tdifferential_branches\n";

  auto vecToJsonArr = [](const std::vector<std::string> &Vec) {
    json::Value::Array Arr;
    for (const auto &Item : Vec) {
      Arr.emplace_back(Item);
    }
    return Arr;
  };

  std::int64_t CoveredEdgeCount = 0;
  for (const auto &EdgeId : ExclusiveEdges) {
    json::Value::Object Row;
    Row["edge_id"] = EdgeId;
    const auto Found = CoveringIndicesByEdge.find(EdgeId);
    if (Found == CoveringIndicesByEdge.end() || Found->second.empty()) {
      Row["covered"] = false;
      Row["triggering_input"] = json::Value();
      Row["input_bytes"] = json::Value();
      Row["covering_input_count"] = static_cast<std::int64_t>(0);
      Row["semantic_bucket"] = "uncovered";
      Row["dst1_summary"] = json::Value();
      Row["covered_functions"] = json::array();
      Row["differential_functions"] = json::array();
      Row["differential_lines"] = json::array();
      Row["differential_branches"] = json::array();
      Tsv << EdgeId << "\tfalse\t_\t0\t0\tuncovered\t0\t0\t_\t_\t_\t_\n";
    } else {
      ++CoveredEdgeCount;
      // Corpus is pre-sorted by (Size asc, Name asc), so index 0 is the minimal triggering input.
      const size_t MinIdx = Found->second.front();
      const auto &Inp = Corpus[MinIdx];
      ++SemanticBucketCounts[Inp.Semantic.Bucket];
      Row["covered"] = true;
      Row["triggering_input"] = Inp.Name;
      Row["triggering_input_path"] = Inp.Path.string();
      Row["input_bytes"] = static_cast<std::int64_t>(Inp.Size);
      Row["covering_input_count"] =
          static_cast<std::int64_t>(Found->second.size());
      Row["semantic_bucket"] = Inp.Semantic.Bucket;
      Row["dst1_summary"] = dst1SummaryToJson(Inp.Semantic);
      Row["covered_functions"] = vecToJsonArr(Inp.CoveredFunctions);
      Row["differential_functions"] = vecToJsonArr(Inp.DifferentialFunctions);
      Row["differential_lines"] = vecToJsonArr(Inp.DifferentialLines);
      Row["differential_branches"] = vecToJsonArr(Inp.DifferentialBranches);
      Tsv << EdgeId << "\ttrue\t" << Inp.Name << "\t" << Inp.Size << "\t"
          << Found->second.size() << "\t" << Inp.Semantic.Bucket << "\t"
          << Inp.Semantic.ResponseCount << "\t" << Inp.Semantic.TotalRrCount
          << "\t"
          << (Inp.CoveredFunctions.empty()
                  ? "_"
                  : joinStrings(Inp.CoveredFunctions, ","))
          << "\t"
          << (Inp.DifferentialFunctions.empty()
                  ? "_"
                  : joinStrings(Inp.DifferentialFunctions, ","))
          << "\t"
          << (Inp.DifferentialLines.empty()
                  ? "_"
                  : joinStrings(Inp.DifferentialLines, ","))
          << "\t"
          << (Inp.DifferentialBranches.empty()
                  ? "_"
                  : joinStrings(Inp.DifferentialBranches, ","))
          << "\n";
    }
    EdgeRows.emplace_back(std::move(Row));
  }

  json::Value::Array SetCoverArr;
  for (const auto &Pick : MinimalCover) {
    const auto &Inp = Corpus[Pick.CorpusIndex];
    json::Value::Object Item;
    Item["input"] = Inp.Name;
    Item["input_path"] = Inp.Path.string();
    Item["input_bytes"] = static_cast<std::int64_t>(Inp.Size);
    Item["newly_covered_count"] =
        static_cast<std::int64_t>(Pick.NewlyCoveredEdges.size());
    json::Value::Array EdgesArr;
    for (const auto &E : Pick.NewlyCoveredEdges) {
      EdgesArr.emplace_back(E);
    }
    Item["newly_covered_edges"] = std::move(EdgesArr);
    Item["semantic_bucket"] = Inp.Semantic.Bucket;
    Item["dst1_summary"] = dst1SummaryToJson(Inp.Semantic);
    Item["covered_functions"] = vecToJsonArr(Inp.CoveredFunctions);
    Item["differential_functions"] = vecToJsonArr(Inp.DifferentialFunctions);
    Item["differential_lines"] = vecToJsonArr(Inp.DifferentialLines);
    Item["differential_branches"] = vecToJsonArr(Inp.DifferentialBranches);
    SetCoverArr.emplace_back(std::move(Item));
  }

  json::Value::Object BucketObj;
  for (const auto &[K, V] : SemanticBucketCounts) {
    BucketObj[K] = V;
  }

  json::Value::Object Dossier;
  Dossier["schema_version"] = "rq4-exclusive-edge-attribution/v1";
  Dossier["generated_utc"] = utcTimestampNow();
  Dossier["edges_file"] = std::filesystem::weakly_canonical(Options.EdgesFile).string();
  Dossier["corpus_dir"] = std::filesystem::weakly_canonical(Options.CorpusDir).string();
  Dossier["afl_bin"] = Options.AflBin.string();
  Dossier["cov_status"] = CovStatus;
  Dossier["greybox_baseline_status"] = GreyboxBaselineStatus;
  Dossier["exclusive_edge_count"] =
      static_cast<std::int64_t>(ExclusiveEdges.size());
  Dossier["attributed_edge_count"] = CoveredEdgeCount;
  Dossier["corpus_input_count"] = static_cast<std::int64_t>(Corpus.size());
  Dossier["minimal_set_cover_size"] =
      static_cast<std::int64_t>(MinimalCover.size());
  Dossier["semantic_bucket_counts"] = std::move(BucketObj);
  Dossier["merged_covered_functions"] = vecToJsonArr(MergedCoveredFunctions);
  Dossier["merged_differential_functions"] =
      vecToJsonArr(MergedDifferentialFunctions);
  Dossier["merged_differential_lines"] = vecToJsonArr(MergedDifferentialLines);
  Dossier["merged_differential_branches"] =
      vecToJsonArr(MergedDifferentialBranches);
  Dossier["minimal_set_cover"] = std::move(SetCoverArr);
  Dossier["edge_attributions"] = std::move(EdgeRows);

  const auto JsonPath = Options.OutputDir / "rq4_dossier.json";
  const auto TsvPath = Options.OutputDir / "rq4_dossier.tsv";
  json::atomicWriteJson(JsonPath, json::Value(Dossier), 2);
  json::atomicWriteText(TsvPath, Tsv.str());
  std::filesystem::remove_all(WorkDir);

  json::Value::Object Summary;
  Summary["status"] = "ok";
  Summary["dossier_json"] = JsonPath.string();
  Summary["dossier_tsv"] = TsvPath.string();
  Summary["exclusive_edge_count"] =
      static_cast<std::int64_t>(ExclusiveEdges.size());
  Summary["attributed_edge_count"] = CoveredEdgeCount;
  Summary["minimal_set_cover_size"] =
      static_cast<std::int64_t>(MinimalCover.size());
  Summary["cov_status"] = CovStatus;
  std::cout << json::Value(Summary).dump(2) << '\n';
  return 0;
}

} // namespace dnslab
