// SPDX-License-Identifier: GPL-3.0-or-later

#include "../include/FormatAwareGenerator.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace geninput {

std::vector<uint8_t> DNSNameCodec::encode(const std::string &Name) {
  std::vector<uint8_t> Result;

  if (Name.empty()) {
    Result.push_back(0);
    return Result;
  }

  std::istringstream Stream(Name);
  std::string Label;
  while (std::getline(Stream, Label, '.')) {
    if (Label.empty()) {
      continue;
    }

    if (Label.size() > 63) {
      Label = Label.substr(0, 63);
    }

    Result.push_back(static_cast<uint8_t>(Label.size()));
    Result.insert(Result.end(), Label.begin(), Label.end());
  }

  Result.push_back(0);
  return Result;
}

std::string DNSNameCodec::decode(const std::vector<uint8_t> &Data, size_t Offset) {
  std::string Result;
  size_t Position = Offset;

  while (Position < Data.size()) {
    const uint8_t Length = Data[Position++];
    if (Length == 0) {
      break;
    }

    if ((Length & 0xC0) == 0xC0) {
      if (Position >= Data.size()) {
        break;
      }

      const size_t Pointer = ((Length & 0x3F) << 8) | Data[Position];
      if (Pointer >= Offset) {
        break;
      }

      if (!Result.empty()) {
        Result += ".";
      }
      Result += decode(Data, Pointer);
      break;
    }

    if (Position + Length > Data.size()) {
      break;
    }

    if (!Result.empty()) {
      Result += ".";
    }
    Result += std::string(Data.begin() + Position,
                          Data.begin() + Position + Length);
    Position += Length;
  }

  return Result;
}

bool DNSNameCodec::hasCompression(const std::vector<uint8_t> &Data,
                                  size_t Offset) {
  size_t Position = Offset;
  while (Position < Data.size()) {
    const uint8_t Length = Data[Position];
    if (Length == 0) {
      return false;
    }
    if ((Length & 0xC0) == 0xC0) {
      return true;
    }
    Position += 1 + Length;
  }

  return false;
}

size_t DNSNameCodec::getEncodedLength(const std::vector<uint8_t> &Data,
                                      size_t Offset) {
  size_t Position = Offset;
  while (Position < Data.size()) {
    const uint8_t Length = Data[Position++];
    if (Length == 0) {
      break;
    }
    if ((Length & 0xC0) == 0xC0) {
      ++Position;
      break;
    }
    Position += Length;
  }

  return Position - Offset;
}

}

#include "DST1Mutator.cpp"

namespace geninput {
namespace {

struct AFLDST1MutatorState {
  struct TrimState {
    bool Active = false;
    std::vector<uint8_t> Baseline;
    std::vector<std::vector<uint8_t>> Candidates;
    size_t NextCandidateIndex = 0;
    std::vector<uint8_t> PendingCandidate;
  };

  std::mt19937 Rng;
  std::vector<unsigned char> Output;
  TrimState Trim;

  explicit AFLDST1MutatorState(unsigned int Seed) : Rng(Seed) {}
};

constexpr std::array<uint16_t, 14> QUERY_TYPE_CHOICES = {
    1, 2, 5, 6, 12, 15, 16, 28, 33, 43, 46, 48, 52, 255,
};

constexpr std::array<uint16_t, 4> QUERY_CLASS_CHOICES = {
    1, 3, 4, 255,
};

constexpr std::array<const char *, 6> QNAME_LABEL_CHOICES = {
    "www", "ns1", "edge", "cache", "alt", "mail",
};

std::vector<std::string> splitLabels(const std::string &Name) {
  std::vector<std::string> Labels;
  std::istringstream Stream(Name);
  std::string Label;

  while (std::getline(Stream, Label, '.')) {
    if (!Label.empty()) {
      Labels.push_back(Label);
    }
  }

  return Labels;
}

std::string joinLabels(const std::vector<std::string> &Labels) {
  std::string Result;
  for (size_t Index = 0; Index < Labels.size(); ++Index) {
    if (Index != 0) {
      Result += ".";
    }
    Result += Labels[Index];
  }
  return Result;
}

std::string buildQnameVariant(const std::string &CurrentName, std::mt19937 &Rng) {
  std::vector<std::string> Labels = splitLabels(CurrentName);
  if (Labels.empty()) {
    return "alt.test";
  }

  std::uniform_int_distribution<size_t> OffsetDist(0,
                                                   QNAME_LABEL_CHOICES.size() - 1);
  const size_t Start = OffsetDist(Rng);
  for (size_t Step = 0; Step < QNAME_LABEL_CHOICES.size(); ++Step) {
    const std::string Candidate =
        QNAME_LABEL_CHOICES[(Start + Step) % QNAME_LABEL_CHOICES.size()];
    if (Candidate != Labels.front()) {
      Labels.front() = Candidate;
      return joinLabels(Labels);
    }
  }

  Labels.front() = Labels.front().size() < 63 ? Labels.front() + "-x" : "alt";
  return joinLabels(Labels);
}

uint16_t pickDifferentQueryType(uint16_t CurrentType, std::mt19937 &Rng) {
  std::uniform_int_distribution<size_t> Dist(0, QUERY_TYPE_CHOICES.size() - 1);
  for (size_t Attempt = 0; Attempt < QUERY_TYPE_CHOICES.size(); ++Attempt) {
    const uint16_t Candidate = QUERY_TYPE_CHOICES[Dist(Rng)];
    if (Candidate != CurrentType) {
      return Candidate;
    }
  }

  return CurrentType == 1 ? 28 : 1;
}

uint16_t pickDifferentQueryClass(uint16_t CurrentClass, std::mt19937 &Rng) {
  std::uniform_int_distribution<size_t> Dist(0, QUERY_CLASS_CHOICES.size() - 1);
  for (size_t Attempt = 0; Attempt < QUERY_CLASS_CHOICES.size(); ++Attempt) {
    const uint16_t Candidate = QUERY_CLASS_CHOICES[Dist(Rng)];
    if (Candidate != CurrentClass) {
      return Candidate;
    }
  }

  return CurrentClass == 1 ? 3 : 1;
}

uint8_t pickDifferentRcode(uint8_t CurrentRcode, std::mt19937 &Rng) {
  std::uniform_int_distribution<int> Dist(0, 15);
  for (size_t Attempt = 0; Attempt < 16; ++Attempt) {
    const uint8_t Candidate = static_cast<uint8_t>(Dist(Rng));
    if (Candidate != CurrentRcode) {
      return Candidate;
    }
  }

  return static_cast<uint8_t>((CurrentRcode + 1) & 0x0F);
}

size_t storeOutput(AFLDST1MutatorState &State,
                   const std::vector<uint8_t> &Bytes,
                   size_t MaxSize,
                   unsigned char **OutBuf) {
  if (OutBuf == nullptr) {
    return 0;
  }

  *OutBuf = nullptr;
  State.Output.clear();
  if (MaxSize == 0 || Bytes.empty() || Bytes.size() > MaxSize ||
      !DST1Mutator::validatePoisonEligible(Bytes).ok()) {
    return 0;
  }

  State.Output.assign(Bytes.begin(), Bytes.end());
  *OutBuf = State.Output.data();
  return State.Output.size();
}

size_t storeOutput(AFLDST1MutatorState &State,
                   const std::vector<uint8_t> &Bytes,
                   unsigned char **OutBuf) {
  if (OutBuf == nullptr) {
    return 0;
  }

  *OutBuf = nullptr;
  State.Output.clear();
  if (Bytes.empty() || !DST1Mutator::validatePoisonEligible(Bytes).ok()) {
    return 0;
  }

  State.Output.assign(Bytes.begin(), Bytes.end());
  *OutBuf = State.Output.data();
  return State.Output.size();
}

size_t storeRawOutput(AFLDST1MutatorState &State,
                      const std::vector<uint8_t> &Bytes,
                      unsigned char **OutBuf) {
  if (OutBuf == nullptr) {
    return 0;
  }

  *OutBuf = nullptr;
  State.Output.clear();
  if (Bytes.empty()) {
    return 0;
  }

  State.Output.assign(Bytes.begin(), Bytes.end());
  *OutBuf = State.Output.data();
  return State.Output.size();
}

enum class PostProcessMode {
  Strict,
  Wire,
  Passthrough,
};

PostProcessMode getPostProcessMode() {
  const char *Value = std::getenv("DST1_POST_PROCESS_MODE");
  if (Value == nullptr || *Value == '\0') {
    return PostProcessMode::Strict;
  }
  const std::string Mode(Value);
  if (Mode == "passthrough") {
    return PostProcessMode::Passthrough;
  }
  if (Mode == "wire") {
    return PostProcessMode::Wire;
  }
  return PostProcessMode::Strict;
}

bool isMutatorOnlyEnabled() {
  const char *Value = std::getenv("DST1_MUTATOR_ONLY");
  return Value != nullptr && std::string(Value) == "1";
}

std::optional<std::vector<uint8_t>> readFileBytes(const char *Path) {
  if (Path == nullptr) {
    return std::nullopt;
  }

  std::ifstream File(Path, std::ios::binary);
  if (!File) {
    return std::nullopt;
  }

  return std::vector<uint8_t>((std::istreambuf_iterator<char>(File)),
                              std::istreambuf_iterator<char>());
}

std::optional<std::vector<uint8_t>> canonicalizeTranscript(
    const std::vector<uint8_t> &Input) {
  auto Parsed = DST1Mutator::parse(Input);
  if (!Parsed || !DST1Mutator::validatePoisonEligible(*Parsed).ok()) {
    return std::nullopt;
  }

  auto Serialized = DST1Mutator::serialize(*Parsed);
  if (!Serialized || Serialized->empty()) {
    return std::nullopt;
  }

  return Serialized;
}

unsigned int determineFuzzCount(const std::vector<uint8_t> &Input) {
  if (!DST1Mutator::validatePoisonEligible(Input).ok()) {
    return 1U;
  }

  return 8U;
}

void maybeAttachDonorFamily(DST1Mutator::MutationRequest &Request,
                            const DST1Mutator::Transcript &Target,
                            const DST1Mutator::Transcript &Donor,
                            std::mt19937 &Rng) {
  std::vector<DST1Mutator::DonorMutationFamily> Families = {
      DST1Mutator::DonorMutationFamily::ResponseCountExpandOrShrinkFromDonor,
      DST1Mutator::DonorMutationFamily::PostCheckCoupledNameOrTypeShift,
  };

  const size_t SharedResponses =
      std::min(Target.Responses.size(), Donor.Responses.size());
  if (SharedResponses != 0) {
    Families.push_back(DST1Mutator::DonorMutationFamily::ResponseSpliceSameIndex);
    Families.push_back(DST1Mutator::DonorMutationFamily::AuthorityTransplant);
    Families.push_back(
        DST1Mutator::DonorMutationFamily::AdditionalOrGlueTransplant);
  }

  std::uniform_int_distribution<size_t> FamilyDist(0, Families.size() - 1);
  Request.DonorFamily = Families[FamilyDist(Rng)];

  switch (*Request.DonorFamily) {
  case DST1Mutator::DonorMutationFamily::ResponseSpliceSameIndex:
  case DST1Mutator::DonorMutationFamily::AuthorityTransplant:
  case DST1Mutator::DonorMutationFamily::AdditionalOrGlueTransplant: {
    if (SharedResponses == 0) {
      Request.DonorFamily.reset();
      return;
    }

    Request.Transcript.reset();
    if (Request.ResponseIndex >= SharedResponses) {
      std::uniform_int_distribution<size_t> ResponseDist(0, SharedResponses - 1);
      Request.ResponseIndex = ResponseDist(Rng);
    }
    break;
  }
  default:
    break;
  }
}

void addTrimCandidate(std::vector<std::vector<uint8_t>> &Candidates,
                      std::optional<std::vector<uint8_t>> Candidate,
                      size_t MaxSize) {
  if (!Candidate || Candidate->empty() || Candidate->size() >= MaxSize ||
      Candidate->size() > MaxSize ||
      !DST1Mutator::validatePoisonEligible(*Candidate).ok()) {
    return;
  }

  if (std::find(Candidates.begin(), Candidates.end(), *Candidate) ==
      Candidates.end()) {
    Candidates.push_back(std::move(*Candidate));
  }
}

std::vector<std::vector<uint8_t>>
buildTrimCandidates(const std::vector<uint8_t> &Input) {
  std::vector<std::vector<uint8_t>> Candidates;
  auto Parsed = DST1Mutator::parse(Input);
  if (!Parsed) {
    return Candidates;
  }

  if (Parsed->Responses.size() > 1) {
    for (size_t RemoveIndex = Parsed->Responses.size(); RemoveIndex > 0;
         --RemoveIndex) {
      DST1Mutator::MutationRequest Request;
      DST1Mutator::TranscriptMutation Mutation;
      auto Responses = Parsed->Responses;
      Responses.erase(Responses.begin() +
                      static_cast<std::ptrdiff_t>(RemoveIndex - 1));
      Mutation.Responses = Responses;
      Mutation.ResponseCount = static_cast<uint8_t>(Responses.size());
      Request.Transcript = Mutation;
      addTrimCandidate(Candidates, DST1Mutator::mutate(Input, Request),
                       Input.size());
    }
  }

  for (size_t ResponseIndex = 0; ResponseIndex < Parsed->Responses.size();
       ++ResponseIndex) {
    auto Layout = parseResponseLayout(Parsed->Responses[ResponseIndex]);
    if (!Layout) {
      continue;
    }

    if (!Layout->AnswerRRs.empty()) {
      DST1Mutator::MutationRequest Request;
      DST1Mutator::ResponseMutation Mutation;
      Request.ResponseIndex = ResponseIndex;
      Mutation.ANCOUNT =
          static_cast<uint16_t>(Layout->AnswerRRs.size() - 1);
      Request.Response = Mutation;
      addTrimCandidate(Candidates, DST1Mutator::mutate(Input, Request),
                       Input.size());
    }

    if (!Layout->AuthorityRRs.empty()) {
      DST1Mutator::MutationRequest Request;
      DST1Mutator::ResponseMutation Mutation;
      Request.ResponseIndex = ResponseIndex;
      Mutation.NSCOUNT =
          static_cast<uint16_t>(Layout->AuthorityRRs.size() - 1);
      Request.Response = Mutation;
      addTrimCandidate(Candidates, DST1Mutator::mutate(Input, Request),
                       Input.size());
    }

    if (!Layout->AdditionalRRs.empty()) {
      DST1Mutator::MutationRequest Request;
      DST1Mutator::ResponseMutation Mutation;
      Request.ResponseIndex = ResponseIndex;
      Mutation.ARCOUNT =
          static_cast<uint16_t>(Layout->AdditionalRRs.size() - 1);
      Request.Response = Mutation;
      addTrimCandidate(Candidates, DST1Mutator::mutate(Input, Request),
                       Input.size());
    }
  }

  return Candidates;
}

std::optional<std::vector<uint8_t>> fitTranscriptToMaxSize(
    const std::vector<uint8_t> &Input, size_t MaxSize) {
  if (MaxSize == 0 || !DST1Mutator::validatePoisonEligible(Input).ok()) {
    return std::nullopt;
  }
  if (Input.size() <= MaxSize) {
    return Input;
  }

  std::vector<std::vector<uint8_t>> Pending = {Input};
  std::set<std::vector<uint8_t>> Seen = {Input};
  for (size_t Index = 0; Index < Pending.size(); ++Index) {
    for (auto &Candidate : buildTrimCandidates(Pending[Index])) {
      if (Candidate.size() <= MaxSize) {
        return Candidate;
      }
      if (Seen.insert(Candidate).second) {
        Pending.push_back(std::move(Candidate));
      }
    }
  }

  return std::nullopt;
}

void refreshTrimState(AFLDST1MutatorState &State) {
  State.Trim.Candidates = buildTrimCandidates(State.Trim.Baseline);
  State.Trim.NextCandidateIndex = 0;
  State.Trim.PendingCandidate.clear();
}

constexpr std::array<uint32_t, 7> RR_TTL_CHOICES = {
    0U, 1U, 5U, 60U, 300U, 86400U, 0x7FFFFFFFU,
};

constexpr std::array<uint16_t, 7> RR_TYPE_CHOICES = {
    1, 2, 5, 6, 15, 16, 28,
};

void appendBe16(std::vector<uint8_t> &Out, uint16_t Val) {
  Out.push_back(static_cast<uint8_t>((Val >> 8) & 0xFFU));
  Out.push_back(static_cast<uint8_t>(Val & 0xFFU));
}

void appendBe32(std::vector<uint8_t> &Out, uint32_t Val) {
  Out.push_back(static_cast<uint8_t>((Val >> 24) & 0xFFU));
  Out.push_back(static_cast<uint8_t>((Val >> 16) & 0xFFU));
  Out.push_back(static_cast<uint8_t>((Val >> 8) & 0xFFU));
  Out.push_back(static_cast<uint8_t>(Val & 0xFFU));
}

std::string parentZoneOf(const std::string &Name) {
  const auto Labels = splitLabels(Name);
  if (Labels.size() <= 1) {
    return Labels.empty() ? "example.test" : Labels.front();
  }
  std::vector<std::string> Suffix(Labels.begin() + 1, Labels.end());
  return joinLabels(Suffix);
}

std::vector<uint16_t> collectQuestionCompressionOffsets(
    const std::vector<uint8_t> &QuestionBytes) {
  std::vector<uint16_t> Offsets;
  size_t Pos = 0;
  while (Pos < QuestionBytes.size()) {
    const uint8_t Len = QuestionBytes[Pos];
    if (Len == 0) {
      break;
    }
    if ((Len & 0xC0U) == 0xC0U || Len > 63 || Pos + 1 + Len > QuestionBytes.size()) {
      break;
    }
    Offsets.push_back(static_cast<uint16_t>(12U + Pos));
    Pos += 1U + Len;
  }
  if (Offsets.empty()) {
    Offsets.push_back(12U);
  }
  return Offsets;
}

std::vector<uint8_t> buildRdataForType(uint16_t Type,
                                       const std::string &ParentZone,
                                       uint16_t SuffixPtr,
                                       bool UseCompressionPtr,
                                       std::mt19937 &Rng) {
  std::uniform_int_distribution<int> ByteDist(1, 254);
  std::vector<uint8_t> Rdata;
  switch (Type) {
  case 1: // A
    Rdata = {192, 0, 2, static_cast<uint8_t>(ByteDist(Rng))};
    break;
  case 28: // AAAA
    Rdata = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
             0,    0,    0,    0,    0, 0, 0, static_cast<uint8_t>(ByteDist(Rng))};
    break;
  case 2: // NS
  case 5: // CNAME
  case 12: // PTR
  case 39: { // DNAME
    if (UseCompressionPtr && SuffixPtr >= 12) {
      const char *Prefix = (Type == 2) ? "ns1" : "alias";
      const size_t PrefixLen = std::strlen(Prefix);
      Rdata.push_back(static_cast<uint8_t>(PrefixLen));
      Rdata.insert(Rdata.end(), Prefix, Prefix + PrefixLen);
      appendBe16(Rdata, static_cast<uint16_t>(0xC000U | (SuffixPtr & 0x3FFFU)));
    } else {
      const std::string Target =
          std::string(Type == 2 ? "ns" : "cname") +
          std::to_string(ByteDist(Rng) % 9 + 1) + "." + ParentZone;
      Rdata = DNSNameCodec::encode(Target);
    }
    break;
  }
  case 15: { // MX
    appendBe16(Rdata, static_cast<uint16_t>((ByteDist(Rng) % 5 + 1) * 10));
    if (UseCompressionPtr && SuffixPtr >= 12) {
      Rdata.push_back(4);
      Rdata.insert(Rdata.end(), {'m', 'a', 'i', 'l'});
      appendBe16(Rdata, static_cast<uint16_t>(0xC000U | (SuffixPtr & 0x3FFFU)));
    } else {
      auto Exch = DNSNameCodec::encode("mail." + ParentZone);
      Rdata.insert(Rdata.end(), Exch.begin(), Exch.end());
    }
    break;
  }
  case 6: { // SOA
    auto Mname = DNSNameCodec::encode("ns1." + ParentZone);
    auto Rname = DNSNameCodec::encode("hostmaster." + ParentZone);
    Rdata.insert(Rdata.end(), Mname.begin(), Mname.end());
    Rdata.insert(Rdata.end(), Rname.begin(), Rname.end());
    appendBe32(Rdata, 2026121501U);
    appendBe32(Rdata, 3600U);
    appendBe32(Rdata, 600U);
    appendBe32(Rdata, 86400U);
    appendBe32(Rdata, 300U);
    break;
  }
  case 16: { // TXT
    const std::string Payload = "v=spf1 a:" + ParentZone + " -all";
    const uint8_t ChunkLen =
        static_cast<uint8_t>(std::min<size_t>(Payload.size(), 60U));
    Rdata.push_back(ChunkLen);
    Rdata.insert(Rdata.end(), Payload.begin(), Payload.begin() + ChunkLen);
    break;
  }
  default:
    Rdata = {198, 51, 100, static_cast<uint8_t>(ByteDist(Rng))};
    break;
  }
  return Rdata;
}

std::vector<uint8_t> buildSyntheticRR(const std::string &QName,
                                      uint16_t PreferredType,
                                      const std::vector<uint8_t> &QuestionBytes,
                                      int SectionKind, // 0=Ans, 1=Auth, 2=Add
                                      bool UseCompressionPtr,
                                      std::mt19937 &Rng) {
  std::vector<uint8_t> RR;
  const std::string ParentZone = parentZoneOf(QName);
  const auto PtrOffsets = collectQuestionCompressionOffsets(QuestionBytes);
  const uint16_t QNamePtr = PtrOffsets.front();
  const uint16_t SuffixPtr =
      PtrOffsets.size() > 1 ? PtrOffsets[1] : PtrOffsets.front();

  if (SectionKind == 2 && std::uniform_int_distribution<int>(0, 2)(Rng) == 0) {
    // EDNS0 OPT pseudo-RR in Additional section
    RR.push_back(0); // root owner
    appendBe16(RR, 41); // OPT
    appendBe16(RR, 1232); // UDP payload size
    appendBe32(RR, 0x00008000U); // DO bit
    appendBe16(RR, 0); // RDLENGTH=0
    return RR;
  }

  uint16_t Type = PreferredType;
  if (SectionKind == 1) {
    Type = (std::uniform_int_distribution<int>(0, 2)(Rng) == 0) ? 6 : 2; // SOA or NS
  } else if (SectionKind == 2) {
    Type = (std::uniform_int_distribution<int>(0, 1)(Rng) == 0) ? 1 : 28; // Glue A/AAAA
  } else if (std::uniform_int_distribution<int>(0, 2)(Rng) == 0) {
    std::uniform_int_distribution<size_t> TypeDist(0, RR_TYPE_CHOICES.size() - 1);
    Type = RR_TYPE_CHOICES[TypeDist(Rng)];
  }

  if (UseCompressionPtr) {
    const uint16_t OwnerPtr = (SectionKind == 1) ? SuffixPtr : QNamePtr;
    if (SectionKind == 2) {
      RR.push_back(3);
      RR.insert(RR.end(), {'n', 's', '1'});
      appendBe16(RR, static_cast<uint16_t>(0xC000U | (SuffixPtr & 0x3FFFU)));
    } else {
      appendBe16(RR, static_cast<uint16_t>(0xC000U | (OwnerPtr & 0x3FFFU)));
    }
  } else {
    std::string Owner = QName;
    if (SectionKind == 1) {
      Owner = ParentZone;
    } else if (SectionKind == 2) {
      Owner = "ns1." + ParentZone;
    }
    auto EncodedOwner = DNSNameCodec::encode(Owner);
    RR.insert(RR.end(), EncodedOwner.begin(), EncodedOwner.end());
  }

  const uint32_t Ttl =
      RR_TTL_CHOICES[std::uniform_int_distribution<size_t>(
          0, RR_TTL_CHOICES.size() - 1)(Rng)];
  auto Rdata = buildRdataForType(Type, ParentZone, SuffixPtr, UseCompressionPtr, Rng);
  appendBe16(RR, Type);
  appendBe16(RR, 1); // IN
  appendBe32(RR, Ttl);
  appendBe16(RR, static_cast<uint16_t>(Rdata.size()));
  RR.insert(RR.end(), Rdata.begin(), Rdata.end());
  return RR;
}

std::optional<size_t> findRRFixedHeaderOffset(const std::vector<uint8_t> &RR) {
  size_t Pos = 0;
  while (Pos < RR.size()) {
    const uint8_t Len = RR[Pos];
    if ((Len & 0xC0U) == 0xC0U) {
      if (Pos + 1 >= RR.size()) {
        return std::nullopt;
      }
      Pos += 2;
      break;
    }
    if (Len == 0) {
      Pos += 1;
      break;
    }
    if (Len > 63 || Pos + 1 + Len > RR.size()) {
      return std::nullopt;
    }
    Pos += 1 + Len;
  }
  if (Pos + 10 > RR.size()) {
    return std::nullopt;
  }
  return Pos;
}

std::optional<std::vector<uint8_t>>
mutateExistingRR(const std::vector<uint8_t> &RR,
                 const std::string &QName,
                 const std::vector<uint8_t> &QuestionBytes,
                 bool ForceCompression,
                 std::mt19937 &Rng) {
  auto FixedOff = findRRFixedHeaderOffset(RR);
  if (!FixedOff) {
    return std::nullopt;
  }
  const size_t Hdr = *FixedOff;
  const uint16_t Type = readBe16(RR, Hdr);
  const uint16_t DnsClass = readBe16(RR, Hdr + 2);
  const uint16_t RdLen = readBe16(RR, Hdr + 8);
  const size_t RdataOff = Hdr + 10;
  if (RdataOff + RdLen != RR.size()) {
    return std::nullopt;
  }

  const auto PtrOffsets = collectQuestionCompressionOffsets(QuestionBytes);
  const uint16_t TargetPtr =
      PtrOffsets[std::uniform_int_distribution<size_t>(0, PtrOffsets.size() - 1)(
          Rng)];
  const std::string ParentZone = parentZoneOf(QName);

  const int SubOp =
      ForceCompression ? 3 : std::uniform_int_distribution<int>(0, 3)(Rng);

  std::vector<uint8_t> Out = RR;
  switch (SubOp) {
  case 0: { // TTL extreme mutation
    const uint32_t NewTtl =
        RR_TTL_CHOICES[std::uniform_int_distribution<size_t>(
            0, RR_TTL_CHOICES.size() - 1)(Rng)];
    Out[Hdr + 4] = static_cast<uint8_t>((NewTtl >> 24) & 0xFFU);
    Out[Hdr + 5] = static_cast<uint8_t>((NewTtl >> 16) & 0xFFU);
    Out[Hdr + 6] = static_cast<uint8_t>((NewTtl >> 8) & 0xFFU);
    Out[Hdr + 7] = static_cast<uint8_t>(NewTtl & 0xFFU);
    return Out;
  }
  case 1: { // RDATA byte mutation (preserves valid domain wire encoding for name types)
    if (Type == 2 || Type == 5 || Type == 12 || Type == 39) {
      auto NewRdata =
          buildRdataForType(Type, ParentZone, TargetPtr, true, Rng);
      Out.resize(RdataOff);
      writeBe16(Out, Hdr + 8, static_cast<uint16_t>(NewRdata.size()));
      Out.insert(Out.end(), NewRdata.begin(), NewRdata.end());
      return Out;
    }
    if (RdLen == 0) {
      return std::nullopt;
    }
    std::uniform_int_distribution<size_t> PosDist(0, RdLen - 1);
    const size_t Delta = PosDist(Rng);
    Out[RdataOff + Delta] ^= static_cast<uint8_t>(
        std::uniform_int_distribution<int>(1, 255)(Rng));
    return Out;
  }
  case 2: { // RR type + matching valid RDATA transition
    std::uniform_int_distribution<size_t> TypeDist(0, RR_TYPE_CHOICES.size() - 1);
    uint16_t NewType = RR_TYPE_CHOICES[TypeDist(Rng)];
    if (NewType == Type) {
      NewType = (Type == 1) ? 28 : 1;
    }
    auto NewRdata = buildRdataForType(
        NewType, ParentZone, TargetPtr,
        std::uniform_int_distribution<int>(0, 1)(Rng) == 1, Rng);
    std::vector<uint8_t> Rebuilt(RR.begin(), RR.begin() + static_cast<std::ptrdiff_t>(Hdr));
    appendBe16(Rebuilt, NewType);
    appendBe16(Rebuilt, DnsClass == 0 ? 1 : DnsClass);
    Rebuilt.insert(Rebuilt.end(), RR.begin() + static_cast<std::ptrdiff_t>(Hdr + 4),
                   RR.begin() + static_cast<std::ptrdiff_t>(Hdr + 8));
    appendBe16(Rebuilt, static_cast<uint16_t>(NewRdata.size()));
    Rebuilt.insert(Rebuilt.end(), NewRdata.begin(), NewRdata.end());
    return Rebuilt;
  }
  default: { // Compression-pointer injection into RR owner name (or domain RDATA)
    std::vector<uint8_t> Rebuilt;
    appendBe16(Rebuilt, static_cast<uint16_t>(0xC000U | (TargetPtr & 0x3FFFU)));
    Rebuilt.insert(Rebuilt.end(), RR.begin() + static_cast<std::ptrdiff_t>(Hdr),
                   RR.end());
    return Rebuilt;
  }
  }
}

std::optional<DST1Mutator::MutationRequest>
buildMutationRequest(const DST1Mutator::Transcript &Transcript, std::mt19937 &Rng) {
  auto Question = parseSingleQuestion(Transcript.ClientQuery);
  if (!Question) {
    return std::nullopt;
  }

  std::uniform_int_distribution<int> OperationDist(0, 7);
  DST1Mutator::MutationRequest Request;

  switch (OperationDist(Rng)) {
  case 0: {
    DST1Mutator::QueryMutation Mutation;
    const uint16_t Flags = readBe16(Transcript.ClientQuery, 2);
    std::uniform_int_distribution<int> FlagDist(0, 2);

    switch (FlagDist(Rng)) {
    case 0:
      Mutation.RD = (Flags & DNS_FLAG_RD) == 0;
      break;
    case 1:
      Mutation.TC = (Flags & DNS_FLAG_TC) == 0;
      break;
    default:
      Mutation.CD = (Flags & DNS_FLAG_CD) == 0;
      break;
    }

    Request.Query = Mutation;
    return Request;
  }
  case 1: {
    const uint16_t NewType = pickDifferentQueryType(Question->Type, Rng);
    DST1Mutator::QueryMutation QueryMutation;
    DST1Mutator::TranscriptMutation TranscriptMutation;

    QueryMutation.QTYPE = NewType;
    TranscriptMutation.PostCheckType = NewType;
    Request.Query = QueryMutation;
    Request.Transcript = TranscriptMutation;
    return Request;
  }
  case 2: {
    const std::string NewName = buildQnameVariant(Question->Name, Rng);
    DST1Mutator::QueryMutation QueryMutation;
    DST1Mutator::TranscriptMutation TranscriptMutation;

    QueryMutation.QNAME = NewName;
    TranscriptMutation.PostCheckName = NewName;
    Request.Query = QueryMutation;
    Request.Transcript = TranscriptMutation;
    return Request;
  }
  case 3:
  case 4:
  case 5: {
    if (Transcript.Responses.empty()) {
      return std::nullopt;
    }

    std::uniform_int_distribution<size_t> ResponseDist(
        0, Transcript.Responses.size() - 1);
    Request.ResponseIndex = ResponseDist(Rng);

    auto Layout = parseResponseLayout(Transcript.Responses[Request.ResponseIndex]);
    if (!Layout) {
      return std::nullopt;
    }

    DST1Mutator::ResponseMutation Mutation;
    const uint16_t Flags = readBe16(Layout->Header, 2);
    std::uniform_int_distribution<int> ResponseOpDist(0, 9);

    switch (ResponseOpDist(Rng)) {
    case 0:
      Mutation.AA = (Flags & DNS_FLAG_AA) == 0;
      break;
    case 1:
      Mutation.RA = (Flags & DNS_FLAG_RA) == 0;
      break;
    case 2:
      Mutation.RCODE = pickDifferentRcode(static_cast<uint8_t>(Flags & 0x0F), Rng);
      break;
    case 3: {
      if (Layout->AnswerRRs.empty()) {
        return std::nullopt;
      }
      std::uniform_int_distribution<size_t> CountDist(0,
                                                      Layout->AnswerRRs.size() - 1);
      Mutation.ANCOUNT = static_cast<uint16_t>(CountDist(Rng));
      break;
    }
    case 4: {
      const bool HasAuthority = !Layout->AuthorityRRs.empty();
      const bool HasAdditional = !Layout->AdditionalRRs.empty();
      if (!HasAuthority && !HasAdditional) {
        return std::nullopt;
      }

      if (HasAuthority && !HasAdditional) {
        std::uniform_int_distribution<size_t> CountDist(
            0, Layout->AuthorityRRs.size() - 1);
        Mutation.NSCOUNT = static_cast<uint16_t>(CountDist(Rng));
      } else if (!HasAuthority && HasAdditional) {
        std::uniform_int_distribution<size_t> CountDist(
            0, Layout->AdditionalRRs.size() - 1);
        Mutation.ARCOUNT = static_cast<uint16_t>(CountDist(Rng));
      } else {
        std::uniform_int_distribution<int> SectionDist(0, 1);
        if (SectionDist(Rng) == 0) {
          std::uniform_int_distribution<size_t> CountDist(
              0, Layout->AuthorityRRs.size() - 1);
          Mutation.NSCOUNT = static_cast<uint16_t>(CountDist(Rng));
        } else {
          std::uniform_int_distribution<size_t> CountDist(
              0, Layout->AdditionalRRs.size() - 1);
          Mutation.ARCOUNT = static_cast<uint16_t>(CountDist(Rng));
        }
      }
      break;
    }
    case 5: { // RR insertion into Answer / Authority / Additional
      const int SectionKind = std::uniform_int_distribution<int>(0, 2)(Rng);
      const bool UsePtr = std::uniform_int_distribution<int>(0, 1)(Rng) == 1;
      auto NewRR = buildSyntheticRR(Question->Name, Question->Type,
                                    Layout->QuestionBytes, SectionKind, UsePtr, Rng);
      if (SectionKind == 0) {
        if (Layout->AnswerRRs.size() >= 8) {
          return std::nullopt;
        }
        auto RRs = Layout->AnswerRRs;
        RRs.push_back(std::move(NewRR));
        Mutation.AnswerRRs = std::move(RRs);
      } else if (SectionKind == 1) {
        if (Layout->AuthorityRRs.size() >= 8) {
          return std::nullopt;
        }
        auto RRs = Layout->AuthorityRRs;
        RRs.push_back(std::move(NewRR));
        Mutation.AuthorityRRs = std::move(RRs);
      } else {
        if (Layout->AdditionalRRs.size() >= 8) {
          return std::nullopt;
        }
        auto RRs = Layout->AdditionalRRs;
        RRs.push_back(std::move(NewRR));
        Mutation.AdditionalRRs = std::move(RRs);
      }
      break;
    }
    case 6: { // RR duplication (with optional TTL/RDATA mutation)
      std::vector<int> NonEmptySections;
      if (!Layout->AnswerRRs.empty() && Layout->AnswerRRs.size() < 8) {
        NonEmptySections.push_back(0);
      }
      if (!Layout->AuthorityRRs.empty() && Layout->AuthorityRRs.size() < 8) {
        NonEmptySections.push_back(1);
      }
      if (!Layout->AdditionalRRs.empty() && Layout->AdditionalRRs.size() < 8) {
        NonEmptySections.push_back(2);
      }
      if (NonEmptySections.empty()) {
        return std::nullopt;
      }
      const int Sec = NonEmptySections[std::uniform_int_distribution<size_t>(
          0, NonEmptySections.size() - 1)(Rng)];
      auto &Src = (Sec == 0) ? Layout->AnswerRRs
                             : (Sec == 1 ? Layout->AuthorityRRs : Layout->AdditionalRRs);
      const size_t Pick =
          std::uniform_int_distribution<size_t>(0, Src.size() - 1)(Rng);
      std::vector<uint8_t> Dup = Src[Pick];
      if (std::uniform_int_distribution<int>(0, 1)(Rng) == 1) {
        if (auto Tweaked = mutateExistingRR(Dup, Question->Name,
                                            Layout->QuestionBytes, false, Rng)) {
          Dup = std::move(*Tweaked);
        }
      }
      auto Updated = Src;
      Updated.push_back(std::move(Dup));
      if (Sec == 0) {
        Mutation.AnswerRRs = std::move(Updated);
      } else if (Sec == 1) {
        Mutation.AuthorityRRs = std::move(Updated);
      } else {
        Mutation.AdditionalRRs = std::move(Updated);
      }
      break;
    }
    case 7:   // RDATA / TTL / Type mutation on an existing RR
    case 8: { // Compression-pointer injection on an existing RR
      const bool ForceCompression = (ResponseOpDist(Rng) >= 5);
      std::vector<int> NonEmptySections;
      if (!Layout->AnswerRRs.empty()) {
        NonEmptySections.push_back(0);
      }
      if (!Layout->AuthorityRRs.empty()) {
        NonEmptySections.push_back(1);
      }
      if (!Layout->AdditionalRRs.empty()) {
        NonEmptySections.push_back(2);
      }
      if (NonEmptySections.empty()) {
        // Fallback: insert a compressed synthetic RR
        auto RRs = Layout->AnswerRRs;
        RRs.push_back(buildSyntheticRR(Question->Name, Question->Type,
                                       Layout->QuestionBytes, 0, true, Rng));
        Mutation.AnswerRRs = std::move(RRs);
        break;
      }
      const int Sec = NonEmptySections[std::uniform_int_distribution<size_t>(
          0, NonEmptySections.size() - 1)(Rng)];
      auto Updated =
          (Sec == 0) ? Layout->AnswerRRs
                     : (Sec == 1 ? Layout->AuthorityRRs : Layout->AdditionalRRs);
      const size_t Pick =
          std::uniform_int_distribution<size_t>(0, Updated.size() - 1)(Rng);
      auto MutatedRR = mutateExistingRR(Updated[Pick], Question->Name,
                                        Layout->QuestionBytes, ForceCompression, Rng);
      if (!MutatedRR) {
        return std::nullopt;
      }
      Updated[Pick] = std::move(*MutatedRR);
      if (Sec == 0) {
        Mutation.AnswerRRs = std::move(Updated);
      } else if (Sec == 1) {
        Mutation.AuthorityRRs = std::move(Updated);
      } else {
        Mutation.AdditionalRRs = std::move(Updated);
      }
      break;
    }
    default: { // Delegation + glue pair injection (NS in Authority + A/AAAA in Additional)
      if (Layout->AuthorityRRs.size() >= 8 || Layout->AdditionalRRs.size() >= 8) {
        return std::nullopt;
      }
      auto Auth = Layout->AuthorityRRs;
      auto Add = Layout->AdditionalRRs;
      Auth.push_back(buildSyntheticRR(Question->Name, 2, Layout->QuestionBytes,
                                      1, true, Rng));
      Add.push_back(buildSyntheticRR(Question->Name, 1, Layout->QuestionBytes,
                                     2, true, Rng));
      Mutation.AuthorityRRs = std::move(Auth);
      Mutation.AdditionalRRs = std::move(Add);
      break;
    }
    }

    Request.Response = Mutation;
    return Request;
  }
  case 6: { // post_check_query QTYPE / QCLASS / header-flag diversity operator
    auto PostQuestion = parseSingleQuestion(Transcript.PostCheckQuery);
    if (!PostQuestion) {
      return std::nullopt;
    }
    const bool AllowDivergentPost = (getPostProcessMode() != PostProcessMode::Strict);
    DST1Mutator::TranscriptMutation TranscriptMutation;
    const uint16_t PostFlags = readBe16(Transcript.PostCheckQuery, 2);
    const int SubOp = std::uniform_int_distribution<int>(0, AllowDivergentPost ? 3 : 2)(Rng);
    if (SubOp == 0) {
      // Independent post_check_query flags (RD/TC/CD/AD) — valid even in strict mode.
      switch (std::uniform_int_distribution<int>(0, 3)(Rng)) {
      case 0: TranscriptMutation.PostCheckRD = (PostFlags & DNS_FLAG_RD) == 0; break;
      case 1: TranscriptMutation.PostCheckTC = (PostFlags & DNS_FLAG_TC) == 0; break;
      case 2: TranscriptMutation.PostCheckCD = (PostFlags & DNS_FLAG_CD) == 0; break;
      default: TranscriptMutation.PostCheckAD = (PostFlags & DNS_FLAG_AD) == 0; break;
      }
    } else if (SubOp == 1) {
      // Coupled QCLASS diversity (IN/CH/HS/ANY) — valid in strict and campaign modes.
      const uint16_t NewClass = pickDifferentQueryClass(Question->DnsClass, Rng);
      DST1Mutator::QueryMutation QueryMutation;
      QueryMutation.QCLASS = NewClass;
      TranscriptMutation.PostCheckClass = NewClass;
      Request.Query = QueryMutation;
    } else if (SubOp == 2 && !AllowDivergentPost) {
      // Strict-safe coupled DNSSEC/ANY QTYPE + post_check_query flag shift.
      const uint16_t NewType = pickDifferentQueryType(Question->Type, Rng);
      DST1Mutator::QueryMutation QueryMutation;
      QueryMutation.QTYPE = NewType;
      TranscriptMutation.PostCheckType = NewType;
      TranscriptMutation.PostCheckAD = (PostFlags & DNS_FLAG_AD) == 0;
      Request.Query = QueryMutation;
    } else {
      // Non-strict campaign mode: decoupled post_check_query QTYPE/QCLASS/flags probe.
      TranscriptMutation.AllowPostCheckIdentityDivergence = true;
      if (std::uniform_int_distribution<int>(0, 1)(Rng) == 0) {
        TranscriptMutation.PostCheckType = pickDifferentQueryType(PostQuestion->Type, Rng);
      } else {
        TranscriptMutation.PostCheckClass = pickDifferentQueryClass(PostQuestion->DnsClass, Rng);
      }
      if (std::uniform_int_distribution<int>(0, 1)(Rng) == 0) {
        TranscriptMutation.PostCheckCD = (PostFlags & DNS_FLAG_CD) == 0;
      }
    }
    Request.Transcript = TranscriptMutation;
    return Request;
  }
  default: { // Multi-response growth or shrink
    constexpr size_t MAX_GROW_RESPONSES = 6;
    const bool CanGrow =
        !Transcript.Responses.empty() &&
        Transcript.Responses.size() <
            std::min<size_t>(dst1::MAX_RESPONSES, MAX_GROW_RESPONSES);
    const bool CanShrink = Transcript.Responses.size() > 1;
    if (!CanGrow && !CanShrink) {
      return std::nullopt;
    }

    const bool DoGrow =
        CanGrow && (!CanShrink || std::uniform_int_distribution<int>(0, 2)(Rng) != 0);
    DST1Mutator::TranscriptMutation Mutation;
    if (DoGrow) {
      auto Responses = Transcript.Responses;
      const size_t SrcIdx = std::uniform_int_distribution<size_t>(
          0, Responses.size() - 1)(Rng);
      std::vector<uint8_t> Cloned = Responses[SrcIdx];
      // Mutate cloned response (e.g. add an RR or flip AA/RCODE) so it adds semantic diversity
      if (auto Layout = parseResponseLayout(Cloned)) {
        DST1Mutator::ResponseMutation CloneMut;
        const uint16_t Flags = readBe16(Layout->Header, 2);
        if (std::uniform_int_distribution<int>(0, 1)(Rng) == 0 &&
            Layout->AnswerRRs.size() < 8) {
          auto RRs = Layout->AnswerRRs;
          RRs.push_back(buildSyntheticRR(Question->Name, Question->Type,
                                         Layout->QuestionBytes, 0, true, Rng));
          CloneMut.AnswerRRs = std::move(RRs);
        } else {
          CloneMut.AA = (Flags & DNS_FLAG_AA) == 0;
        }
        if (auto MutClone = applyResponseMutation(Cloned, CloneMut)) {
          Cloned = std::move(*MutClone);
        }
      }
      Responses.push_back(std::move(Cloned));
      Mutation.ResponseCount = static_cast<uint8_t>(Responses.size());
      Mutation.Responses = std::move(Responses);
    } else {
      std::uniform_int_distribution<size_t> CountDist(
          1, Transcript.Responses.size() - 1);
      Mutation.ResponseCount = static_cast<uint8_t>(CountDist(Rng));
    }
    Request.Transcript = Mutation;
    return Request;
  }
  }
}

std::optional<std::vector<uint8_t>> mutateTranscript(
    const std::vector<uint8_t> &Input,
    const std::vector<uint8_t> *DonorInput,
    size_t MaxSize,
    std::mt19937 &Rng) {
  auto Transcript = DST1Mutator::parse(Input);
  if (!Transcript || !DST1Mutator::validatePoisonEligible(*Transcript).ok()) {
    return std::nullopt;
  }

  std::optional<DST1Mutator::Transcript> DonorTranscript;
  if (DonorInput != nullptr) {
    DonorTranscript = DST1Mutator::parse(*DonorInput);
    if (DonorTranscript &&
        !DST1Mutator::validatePoisonEligible(*DonorTranscript).ok()) {
      DonorTranscript.reset();
    }
  }

  for (size_t Attempt = 0; Attempt < 16; ++Attempt) {
    auto Request = buildMutationRequest(*Transcript, Rng);
    if (!Request) {
      continue;
    }

    if (DonorInput != nullptr && DonorTranscript.has_value() &&
        !(Request->Transcript.has_value() &&
          Request->Transcript->AllowPostCheckIdentityDivergence)) {
      maybeAttachDonorFamily(*Request, *Transcript, *DonorTranscript, Rng);
    }

    const bool AllowDivergent =
        Request->Transcript.has_value() &&
        Request->Transcript->AllowPostCheckIdentityDivergence;
    auto Mutated = (DonorInput != nullptr && DonorTranscript.has_value() && !AllowDivergent)
                       ? DST1Mutator::mutate(Input, *Request, *DonorInput)
                       : DST1Mutator::mutate(Input, *Request);
    if (!Mutated || Mutated->empty() || Mutated->size() > MaxSize ||
        *Mutated == Input) {
      continue;
    }
    if (AllowDivergent) {
      if (!DST1Mutator::validateWire(*Mutated).ok()) {
        continue;
      }
    } else if (!DST1Mutator::validatePoisonEligible(*Mutated).ok()) {
      continue;
    }

    return Mutated;
  }

  return std::nullopt;
}

}
}

extern "C" __attribute__((visibility("default"))) void *
afl_custom_init(void *AflState, unsigned int Seed) {
  (void)AflState;
  return new geninput::AFLDST1MutatorState(Seed);
}

extern "C" __attribute__((visibility("default"))) unsigned int
afl_custom_fuzz_count(void *Data, const unsigned char *Buf, size_t BufSize) {
  (void)Data;
  if (Buf == nullptr || BufSize == 0) {
    return 1U;
  }

  std::vector<uint8_t> Input(Buf, Buf + BufSize);
  return geninput::determineFuzzCount(Input);
}

extern "C" __attribute__((visibility("default"))) size_t afl_custom_fuzz(
    void *Data,
    unsigned char *Buf,
    size_t BufSize,
    unsigned char **OutBuf,
    unsigned char *AddBuf,
    size_t AddBufSize,
    size_t MaxSize) {
  auto *State = static_cast<geninput::AFLDST1MutatorState *>(Data);
  if (State == nullptr || OutBuf == nullptr) {
    return 0;
  }
  *OutBuf = nullptr;
  State->Output.clear();
  if (Buf == nullptr || BufSize == 0 || MaxSize == 0) {
    return 0;
  }

  std::vector<uint8_t> Input(Buf, Buf + BufSize);
  if (!geninput::DST1Mutator::validatePoisonEligible(Input).ok()) {
    return 0;
  }

  std::optional<std::vector<uint8_t>> DonorInput;
  if (AddBuf != nullptr && AddBufSize != 0) {
    DonorInput.emplace(AddBuf, AddBuf + AddBufSize);
  }

  const bool DonorParseable =
      DonorInput.has_value() &&
      geninput::DST1Mutator::validatePoisonEligible(*DonorInput).ok();

  auto Mutated = geninput::mutateTranscript(
      Input, DonorParseable ? &DonorInput.value() : nullptr, MaxSize, State->Rng);
  if (Mutated) {
    if (geninput::getPostProcessMode() != geninput::PostProcessMode::Strict &&
        !geninput::DST1Mutator::validatePoisonEligible(*Mutated).ok() &&
        geninput::DST1Mutator::validateWire(*Mutated).ok() &&
        Mutated->size() <= MaxSize) {
      return geninput::storeRawOutput(*State, *Mutated, OutBuf);
    }
    return geninput::storeOutput(*State, *Mutated, MaxSize, OutBuf);
  }

  auto Fitted = geninput::fitTranscriptToMaxSize(Input, MaxSize);
  if (!Fitted) {
    return 0;
  }
  return geninput::storeOutput(*State, *Fitted, MaxSize, OutBuf);
}

extern "C" __attribute__((visibility("default"))) unsigned char
afl_custom_queue_get(void *Data, const unsigned char *Filename) {
  (void)Data;

  if (!geninput::isMutatorOnlyEnabled()) {
    return 1;
  }

  auto Bytes =
      geninput::readFileBytes(reinterpret_cast<const char *>(Filename));
  return Bytes.has_value() &&
         geninput::DST1Mutator::validatePoisonEligible(*Bytes).ok();
}

extern "C" __attribute__((visibility("default"))) size_t afl_custom_post_process(
    void *Data,
    unsigned char *Buf,
    size_t BufSize,
    unsigned char **OutBuf) {
  auto *State = static_cast<geninput::AFLDST1MutatorState *>(Data);
  if (State == nullptr || OutBuf == nullptr) {
    return 0;
  }

  std::vector<uint8_t> Input;
  if (Buf != nullptr && BufSize != 0) {
    Input.assign(Buf, Buf + BufSize);
  }

  auto Canonical = geninput::canonicalizeTranscript(Input);
  if (Canonical && !Canonical->empty()) {
    return geninput::storeOutput(*State, *Canonical, OutBuf);
  }

  const auto Mode = geninput::getPostProcessMode();
  if (Mode == geninput::PostProcessMode::Wire) {
    if (geninput::DST1Mutator::validateWire(Input).ok()) {
      auto Parsed = geninput::DST1Mutator::parse(Input);
      if (Parsed) {
        auto Serialized = geninput::DST1Mutator::serialize(*Parsed);
        if (Serialized && !Serialized->empty()) {
          return geninput::storeRawOutput(*State, *Serialized, OutBuf);
        }
      }
      return geninput::storeRawOutput(*State, Input, OutBuf);
    }
  } else if (Mode == geninput::PostProcessMode::Passthrough) {
    if (!Input.empty()) {
      return geninput::storeRawOutput(*State, Input, OutBuf);
    }
  }

  *OutBuf = nullptr;
  State->Output.clear();
  return 0;
}

extern "C" __attribute__((visibility("default"))) int afl_custom_init_trim(
    void *Data,
    unsigned char *Buf,
    size_t BufSize) {
  auto *State = static_cast<geninput::AFLDST1MutatorState *>(Data);
  if (State == nullptr || Buf == nullptr || BufSize == 0) {
    return 0;
  }

  std::vector<uint8_t> Input(Buf, Buf + BufSize);
  if (!geninput::DST1Mutator::validatePoisonEligible(Input).ok()) {
    State->Trim = {};
    return 0;
  }

  State->Trim = {};
  State->Trim.Active = true;
  State->Trim.Baseline = std::move(Input);
  geninput::refreshTrimState(*State);
  return State->Trim.Candidates.empty() ? 0 : 1;
}

extern "C" __attribute__((visibility("default"))) size_t afl_custom_trim(
    void *Data,
    unsigned char **OutBuf) {
  auto *State = static_cast<geninput::AFLDST1MutatorState *>(Data);
  if (State == nullptr || !State->Trim.Active ||
      State->Trim.NextCandidateIndex >= State->Trim.Candidates.size()) {
    return 0;
  }

  State->Trim.PendingCandidate =
      State->Trim.Candidates[State->Trim.NextCandidateIndex];
  return geninput::storeOutput(*State, State->Trim.PendingCandidate, OutBuf);
}

extern "C" __attribute__((visibility("default"))) int afl_custom_post_trim(
    void *Data,
    unsigned char Success) {
  auto *State = static_cast<geninput::AFLDST1MutatorState *>(Data);
  if (State == nullptr || !State->Trim.Active) {
    return 1;
  }

  if (Success != 0 && !State->Trim.PendingCandidate.empty()) {
    State->Trim.Baseline = State->Trim.PendingCandidate;
    geninput::refreshTrimState(*State);
    return State->Trim.Candidates.empty() ? 1 : 0;
  }

  State->Trim.PendingCandidate.clear();
  if (State->Trim.NextCandidateIndex < State->Trim.Candidates.size()) {
    State->Trim.NextCandidateIndex += 1;
  }

  return State->Trim.NextCandidateIndex < State->Trim.Candidates.size() ? 0 : 1;
}

extern "C" __attribute__((visibility("default"))) void afl_custom_deinit(
    void *Data) {
  delete static_cast<geninput::AFLDST1MutatorState *>(Data);
}
