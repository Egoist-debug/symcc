#include "dnslab_core/cache_analysis.hpp"
#include "dnslab_core/json_parser.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <tuple>

namespace dnslab {

namespace {

const std::regex kClassRe("^(?:IN|CH|HS|CLASS[0-9]+)$");
const std::regex kTypeRe("^(?:TYPE[0-9]+|[A-Z0-9-]+)$");
const std::regex kBindViewRe("'([^']+)'");
const std::regex kBindCacheEntryRe("^([^/]+)/([^ ]+) \\[ttl ([0-9]+)\\]$");
const std::regex kClusterTokenRe("[^a-z0-9._-]+");
const std::regex kDnsmasqLogRe("^.*dnsmasq\\[[0-9]+\\]: (.*)$");
const std::regex kMaradnsFetchRe("^Fetching (.+) from cache$");
constexpr std::uint64_t kSmartdnsFileMagic = 0x6548634163536E44ULL;
constexpr std::uint32_t kSmartdnsRecordMagic = 0x64526352U;
constexpr std::uint32_t kSmartdnsDataMagic = 0x61546144U;

std::string trim(const std::string &Input) {
  const auto Begin = Input.find_first_not_of(" \t\r\n");
  if (Begin == std::string::npos) {
    return "";
  }
  const auto End = Input.find_last_not_of(" \t\r\n");
  return Input.substr(Begin, End - Begin + 1);
}

std::string joinTokens(const std::vector<std::string> &Tokens, size_t Start) {
  std::string Output;
  for (size_t Index = Start; Index < Tokens.size(); ++Index) {
    if (Tokens[Index].empty()) {
      continue;
    }
    if (!Output.empty()) {
      Output.push_back(' ');
    }
    Output += Tokens[Index];
  }
  return Output.empty() ? "_" : Output;
}

std::vector<std::string> splitWhitespace(const std::string &Input) {
  std::istringstream Stream(Input);
  std::vector<std::string> Output;
  std::string Token;
  while (Stream >> Token) {
    Output.push_back(Token);
  }
  return Output;
}

std::optional<size_t> findTtlIndex(const std::vector<std::string> &Tokens) {
  for (size_t Index = 0; Index < Tokens.size(); ++Index) {
    if (!Tokens[Index].empty() &&
        std::all_of(Tokens[Index].begin(), Tokens[Index].end(), ::isdigit)) {
      return Index;
    }
  }
  return std::nullopt;
}

bool isClassToken(const std::string &Token) {
  return std::regex_match(Token, kClassRe);
}

bool isTypeToken(std::string Token) {
  if (Token == "\\-") {
    return true;
  }
  if (Token.rfind("\\-", 0) == 0) {
    Token = Token.substr(2);
  }
  return !Token.empty() && std::regex_match(Token, kTypeRe);
}

bool looksLikeRrHeader(const std::string &Line) {
  const auto Stripped = trim(Line);
  if (Stripped.empty() || Stripped[0] == ';' || Stripped[0] == '$') {
    return false;
  }
  if (Stripped.rfind("msg ", 0) == 0) {
    return false;
  }
  const auto Tokens = splitWhitespace(Stripped);
  const auto TtlIndex = findTtlIndex(Tokens);
  if (!TtlIndex.has_value() || (*TtlIndex != 0 && *TtlIndex != 1)) {
    return false;
  }
  size_t TypeIndex = *TtlIndex + 1;
  if (TypeIndex < Tokens.size() && isClassToken(Tokens[TypeIndex])) {
    ++TypeIndex;
  }
  return TypeIndex < Tokens.size() && isTypeToken(Tokens[TypeIndex]);
}

std::string composeFlags(
    const std::vector<std::pair<std::string, std::string>> &Parts,
    bool SkipUnderscore = true) {
  std::string Output;
  for (const auto &[Key, Value] : Parts) {
    if (Value.empty() || (SkipUnderscore && Value == "_")) {
      continue;
    }
    if (!Output.empty()) {
      Output.push_back(' ');
    }
    Output += Key + "=" + Value;
  }
  return Output.empty() ? "_" : Output;
}

std::optional<std::tuple<CacheRecord, std::string, std::string>>
buildRrsetRecord(const std::string &Resolver, const std::string &View,
                 const std::string &Section, const std::string &PendingRrset,
                 const std::string &LastOwner, const std::string &LastClass) {
  const auto Tokens = splitWhitespace(trim(PendingRrset));
  const auto TtlIndex = findTtlIndex(Tokens);
  if (!TtlIndex.has_value() || (*TtlIndex != 0 && *TtlIndex != 1)) {
    return std::nullopt;
  }

  std::string Owner = *TtlIndex == 1 ? Tokens[0] : (LastOwner.empty() ? "_" : LastOwner);
  size_t TypeIndex = *TtlIndex + 1;
  std::string ClassToken = LastClass.empty() ? "_" : LastClass;
  if (TypeIndex < Tokens.size() && isClassToken(Tokens[TypeIndex])) {
    ClassToken = Tokens[TypeIndex];
    ++TypeIndex;
  }
  if (TypeIndex >= Tokens.size() || !isTypeToken(Tokens[TypeIndex])) {
    return std::nullopt;
  }

  const std::string Rrtype = Tokens[TypeIndex];
  const std::string Ttl = Tokens[*TtlIndex];
  std::istringstream RdataStream(PendingRrset);
  std::string Rdata;
  for (size_t Index = 0; Index <= TypeIndex; ++Index) {
    RdataStream >> Rdata;
  }
  std::getline(RdataStream, Rdata);
  Rdata = trim(Rdata);
  if (Rdata.empty()) {
    Rdata = "_";
  }
  CacheRecord Record{
      Resolver,
      View,
      Owner,
      Rrtype,
      Rrtype,
      Section,
      Rrtype.rfind("\\-", 0) == 0 ? "negative" : "rrset",
      Ttl,
      Rdata,
      composeFlags({{"class", ClassToken}}),
  };
  return std::make_tuple(Record, Owner == "_" ? LastOwner : Owner,
                         ClassToken == "_" ? LastClass : ClassToken);
}

std::optional<CacheRecord> buildUnboundMsgRecord(const std::string &Line) {
  const auto Tokens = splitWhitespace(trim(Line));
  if (Tokens.size() < 12) {
    return CacheRecord{"unbound", "_", "_", "_", "_", "MSG", "message",
                       "_", Line, "_"};
  }
  return CacheRecord{
      "unbound",
      "_",
      Tokens[1],
      Tokens[3],
      "_",
      "MSG",
      "message",
      Tokens[6],
      "_",
      composeFlags({{"class", Tokens[2]},
                    {"flags", Tokens[4]},
                    {"qd", Tokens[5]},
                    {"sec", Tokens[7]},
                    {"an", Tokens[8]},
                    {"ns", Tokens[9]},
                    {"ar", Tokens[10]},
                    {"bogus", Tokens[11]},
                    {"reason", joinTokens(Tokens, 12)}},
                   false),
  };
}

std::optional<CacheRecord> buildBindCacheEntryRecord(const std::string &View,
                                                     const std::string &Section,
                                                     const std::string &Line) {
  const std::string Entry = Line.substr(2);
  std::smatch Match;
  if (!std::regex_match(Entry, Match, kBindCacheEntryRe)) {
    return std::nullopt;
  }
  return CacheRecord{"bind9", View, Match[1], Match[2], "_", Section,
                     Section == "SERVFAIL" ? "servfail" : "badcache",
                     Match[3], "_", "_"};
}

template <typename T>
T readLittle(const std::vector<std::uint8_t> &Bytes, size_t Offset) {
  if (Offset + sizeof(T) > Bytes.size()) {
    throw std::runtime_error("smartdns cache 二进制截断");
  }
  T Value{};
  std::memcpy(&Value, Bytes.data() + Offset, sizeof(T));
  return Value;
}

std::string smartdnsQtypeName(int Qtype) {
  switch (Qtype) {
  case 1:
    return "A";
  case 2:
    return "NS";
  case 5:
    return "CNAME";
  case 6:
    return "SOA";
  case 12:
    return "PTR";
  case 16:
    return "TXT";
  case 28:
    return "AAAA";
  case 33:
    return "SRV";
  case 39:
    return "DNAME";
  case 65:
    return "HTTPS";
  case 257:
    return "CAA";
  default:
    return "TYPE" + std::to_string(Qtype);
  }
}

std::pair<std::string, size_t>
decodeDnsName(const std::vector<std::uint8_t> &Packet, size_t Offset) {
  std::vector<std::string> Labels;
  std::set<size_t> Seen;
  bool Jumped = false;
  size_t Cursor = Offset;
  size_t NextOffset = Offset;
  while (Cursor < Packet.size()) {
    const auto Length = Packet[Cursor];
    if (Length == 0) {
      if (!Jumped) {
        NextOffset = Cursor + 1;
      }
      std::string Name;
      for (size_t Index = 0; Index < Labels.size(); ++Index) {
        if (Index != 0) {
          Name.push_back('.');
        }
        Name += Labels[Index];
      }
      return {Name.empty() ? "." : Name, NextOffset};
    }
    if ((Length & 0xC0U) == 0xC0U) {
      if (Cursor + 1 >= Packet.size()) {
        throw std::runtime_error("smartdns cache 名称指针截断");
      }
      const size_t Pointer =
          static_cast<size_t>(((Length & 0x3FU) << 8U) | Packet[Cursor + 1]);
      if (!Seen.insert(Pointer).second) {
        throw std::runtime_error("smartdns cache 名称指针循环");
      }
      if (!Jumped) {
        NextOffset = Cursor + 2;
      }
      Cursor = Pointer;
      Jumped = true;
      continue;
    }
    ++Cursor;
    if (Length > 63) {
      throw std::runtime_error("smartdns cache 标签长度非法");
    }
    if (Cursor + Length > Packet.size()) {
      throw std::runtime_error("smartdns cache 标签截断");
    }
    // 保留标签内的点和特殊字节，不能把它们误当作标签分隔符。
    std::ostringstream Label;
    for (size_t Index = 0; Index < Length; ++Index) {
      const auto Byte = Packet[Cursor + Index];
      if (Byte >= 33 && Byte <= 126 && Byte != '"' && Byte != '.' && Byte != '\\') {
        Label << static_cast<char>(Byte);
      } else {
        Label << '\\' << std::setw(3) << std::setfill('0')
              << static_cast<unsigned int>(Byte);
      }
    }
    Labels.push_back(Label.str());
    Cursor += Length;
    if (!Jumped) {
      NextOffset = Cursor;
    }
  }
  throw std::runtime_error("smartdns cache 域名解析失败");
}

std::string smartdnsRdataText(const std::vector<std::uint8_t> &Packet,
                              size_t Offset, std::uint16_t Rrtype,
                              std::uint16_t Rdlength) {
  if (Offset + Rdlength > Packet.size()) {
    throw std::runtime_error("smartdns cache RDATA 截断");
  }
  if (Rrtype == 1 && Rdlength == 4) {
    return std::to_string(Packet[Offset]) + "." +
           std::to_string(Packet[Offset + 1]) + "." +
           std::to_string(Packet[Offset + 2]) + "." +
           std::to_string(Packet[Offset + 3]);
  }
  if (Rrtype == 28 && Rdlength == 16) {
    std::ostringstream Stream;
    Stream << std::hex;
    for (size_t Index = 0; Index < 8; ++Index) {
      if (Index != 0) {
        Stream << ":";
      }
      const auto Group = static_cast<unsigned int>(
          (Packet[Offset + (Index * 2)] << 8) |
          Packet[Offset + (Index * 2) + 1]);
      Stream << Group;
    }
    return Stream.str();
  }
  const auto End = Offset + Rdlength;
  if (Rrtype == 2 || Rrtype == 5 || Rrtype == 12 || Rrtype == 39) {
    if (Offset >= End) {
      throw std::runtime_error("smartdns cache RDATA 截断");
    }
    const auto Name = decodeDnsName(Packet, Offset);
    if (Name.second != End) {
      throw std::runtime_error("smartdns cache RDATA 长度非法");
    }
    return Name.first;
  }
  if (Rrtype == 16) {
    std::vector<std::string> Tokens;
    size_t Cursor = Offset;
    while (Cursor < End) {
      const auto Size = Packet[Cursor++];
      if (Cursor + Size > End) {
        throw std::runtime_error("smartdns cache TXT 截断");
      }
      std::ostringstream Text;
      Text << '"';
      for (size_t Index = 0; Index < Size; ++Index) {
        Text << '\\' << std::setw(3) << std::setfill('0')
             << static_cast<unsigned int>(Packet[Cursor++]);
      }
      Text << '"';
      Tokens.push_back(Text.str());
    }
    return joinTokens(Tokens, 0);
  }
  std::ostringstream Stream;
  Stream << std::hex;
  for (size_t Index = 0; Index < Rdlength; ++Index) {
    Stream << std::setw(2) << std::setfill('0')
           << static_cast<unsigned int>(Packet[Offset + Index]);
  }
  return Stream.str().empty() ? "_" : Stream.str();
}

bool looksLikeIpv4(const std::string &Token) {
  std::vector<std::string> Parts;
  std::string Current;
  std::istringstream Stream(Token);
  while (std::getline(Stream, Current, '.')) {
    Parts.push_back(Current);
  }
  return Parts.size() == 4U && std::all_of(Parts.begin(), Parts.end(), [](const std::string &Part) {
           return !Part.empty() &&
                  std::all_of(Part.begin(), Part.end(), ::isdigit);
         });
}

bool looksLikeIpv6(const std::string &Token) {
  return Token.find(':') != std::string::npos;
}

std::string stripDnsmasqLogPrefix(const std::string &Line) {
  std::smatch Match;
  const auto Stripped = trim(Line);
  if (std::regex_match(Stripped, Match, kDnsmasqLogRe)) {
    return Match[1].str();
  }
  return Stripped;
}

std::vector<CacheRecord> iterUnboundRecords(const std::vector<std::string> &Lines) {
  std::vector<CacheRecord> Records;
  std::string Section;
  std::string PendingRrset;
  std::string LastOwner;
  std::string LastClass;

  const auto FlushPending = [&]() {
    if (PendingRrset.empty()) {
      return;
    }
    const auto Built =
        buildRrsetRecord("unbound", "_", "RRSET", PendingRrset, LastOwner, LastClass);
    PendingRrset.clear();
    if (!Built.has_value()) {
      return;
    }
    Records.push_back(std::get<0>(*Built));
    LastOwner = std::get<1>(*Built);
    LastClass = std::get<2>(*Built);
  };

  for (const auto &Raw : Lines) {
    const std::string Line = Raw;
    const std::string Stripped = trim(Line);
    if (Line == "START_RRSET_CACHE") {
      Section = "RRSET";
      LastOwner.clear();
      LastClass.clear();
      continue;
    }
    if (Line == "START_MSG_CACHE") {
      FlushPending();
      Section = "MSG";
      continue;
    }
    if (Line.rfind("END_", 0) == 0 || Line == "EOF" || Stripped.empty()) {
      FlushPending();
      continue;
    }
    if (Section == "MSG" && Line.rfind("msg ", 0) == 0) {
      const auto Record = buildUnboundMsgRecord(Line);
      if (Record.has_value()) {
        Records.push_back(*Record);
      }
      continue;
    }
    if (Section == "MSG") {
      continue;
    }
    if (Section == "RRSET" && Line.rfind(";rrset", 0) == 0) {
      FlushPending();
      LastOwner.clear();
      LastClass.clear();
      continue;
    }
    if (Section == "RRSET" && Line.rfind(";", 0) == 0) {
      FlushPending();
      continue;
    }
    if (Section == "RRSET" && looksLikeRrHeader(Line)) {
      FlushPending();
      PendingRrset = Line;
      continue;
    }
    if (Section == "RRSET" && !PendingRrset.empty()) {
      PendingRrset += " " + Stripped;
    }
  }

  FlushPending();
  return Records;
}

std::vector<CacheRecord> iterDnsmasqRecords(const std::vector<std::string> &Lines) {
  std::vector<CacheRecord> Records;
  bool InCacheDump = false;

  for (const auto &Raw : Lines) {
    const std::string Line = stripDnsmasqLogPrefix(Raw);
    if (Line.rfind("Host ", 0) == 0 && Line.find("Address") != std::string::npos &&
        Line.find("Flags") != std::string::npos) {
      InCacheDump = true;
      continue;
    }
    if (!InCacheDump) {
      continue;
    }
    if (Line.rfind("------------------------------", 0) == 0) {
      continue;
    }
    if (Line.rfind("exiting on receipt of SIGTERM", 0) == 0) {
      break;
    }
    const auto Tokens = splitWhitespace(Line);
    if (Tokens.size() < 3U) {
      continue;
    }
    if (Tokens[0] == "bind") {
      continue;
    }
    std::string Rrtype = "_";
    if (looksLikeIpv4(Tokens[1])) {
      Rrtype = "A";
    } else if (looksLikeIpv6(Tokens[1])) {
      Rrtype = "AAAA";
    }
    Records.push_back(CacheRecord{
        "dnsmasq",
        "_",
        Tokens[0],
        Rrtype,
        Rrtype,
        "CACHE",
        "rrset",
        "_",
        Tokens[1],
        composeFlags({{"flags", Tokens[2]},
                      {"expires", joinTokens(Tokens, 3)}}),
    });
  }

  return Records;
}

std::string decodeMaradnsName(const std::string &Encoded) {
  std::vector<std::uint8_t> Raw(Encoded.begin(), Encoded.end());
  std::vector<std::uint8_t> Decoded;
  for (size_t Index = 0; Index < Raw.size();) {
    if (Raw[Index] == '\\' && Index + 3 < Raw.size() &&
        std::isdigit(Raw[Index + 1]) && std::isdigit(Raw[Index + 2]) &&
        std::isdigit(Raw[Index + 3])) {
      const int Value = (Raw[Index + 1] - '0') * 100 +
                        (Raw[Index + 2] - '0') * 10 +
                        (Raw[Index + 3] - '0');
      Decoded.push_back(static_cast<std::uint8_t>(Value));
      Index += 4;
      continue;
    }
    Decoded.push_back(Raw[Index]);
    ++Index;
  }
  std::string Name;
  for (size_t Cursor = 0; Cursor < Decoded.size();) {
    const auto Length = Decoded[Cursor];
    if (Length == 0) {
      break;
    }
    ++Cursor;
    if (Cursor + Length > Decoded.size()) {
      break;
    }
    if (!Name.empty()) {
      Name.push_back('.');
    }
    Name.append(reinterpret_cast<const char *>(Decoded.data() + Cursor), Length);
    Cursor += Length;
  }
  return Name;
}

std::vector<CacheRecord> iterMaradnsRecords(const std::vector<std::string> &Lines) {
  std::vector<CacheRecord> Records;
  for (const auto &Raw : Lines) {
    const auto Line = trim(Raw);
    if (Line.rfind("CACHE_ENTRY\t", 0) == 0) {
      const auto Tokens = splitWhitespace(
          std::regex_replace(Line, std::regex("\t"), " "));
      if (Tokens.size() >= 4U) {
        Records.push_back(CacheRecord{
            "maradns",
            "_",
            Tokens[1],
            Tokens[2],
            Tokens[2],
            "CACHE",
            "rrset",
            "_",
            Tokens[3],
            "source=deadwood-log",
        });
      }
      continue;
    }
    std::smatch Match;
    if (!std::regex_match(Line, Match, kMaradnsFetchRe)) {
      continue;
    }
    Records.push_back(CacheRecord{
        "maradns",
        "_",
        decodeMaradnsName(Match[1].str()),
        "A",
        "A",
        "CACHE",
        "rrset",
        "_",
        "_",
        "source=deadwood-log",
    });
  }
  return Records;
}

std::vector<CacheRecord>
iterKnotResolverRecords(const std::vector<std::string> &Lines) {
  std::vector<CacheRecord> Records;
  for (const auto &Raw : Lines) {
    const auto Line = trim(Raw);
    if (Line.rfind("CACHE_ENTRY\t", 0) != 0) {
      continue;
    }
    const auto Tokens =
        splitWhitespace(std::regex_replace(Line, std::regex("\t"), " "));
    if (Tokens.size() < 4U) {
      continue;
    }
    Records.push_back(CacheRecord{
        "knot-resolver",
        "_",
        Tokens[1],
        Tokens[2],
        Tokens[2],
        "CACHE",
        "rrset",
        "_",
        Tokens[3],
        "source=kresd-harness",
    });
  }
  return Records;
}

std::vector<CacheRecord> iterSmartdnsRecords(
    const std::vector<std::uint8_t> &Bytes) {
  if (Bytes.size() < 48U) {
    throw std::runtime_error("smartdns cache 文件过短");
  }
  if (readLittle<std::uint64_t>(Bytes, 0) != kSmartdnsFileMagic) {
    throw std::runtime_error("smartdns cache 文件 magic 非法");
  }
  const auto CacheNumber = readLittle<std::uint32_t>(Bytes, 40);
  size_t Offset = 48;
  std::vector<CacheRecord> Records;
  for (std::uint32_t Index = 0; Index < CacheNumber; ++Index) {
    if (Offset + 352U + 24U > Bytes.size()) {
      throw std::runtime_error("smartdns cache record 截断");
    }
    if (readLittle<std::uint32_t>(Bytes, Offset) != kSmartdnsRecordMagic) {
      throw std::runtime_error("smartdns cache record magic 非法");
    }
    const size_t InfoBase = Offset + 8U;
    const auto DomainBytes = std::string(
        reinterpret_cast<const char *>(Bytes.data() + InfoBase), 256U);
    const auto Domain = DomainBytes.substr(0, DomainBytes.find('\0'));
    const auto Qtype = readLittle<std::int32_t>(Bytes, InfoBase + 256U);
    const auto QueryFlag = readLittle<std::uint32_t>(Bytes, InfoBase + 292U);
    const auto Ttl = readLittle<std::int32_t>(Bytes, InfoBase + 296U);
    const auto Rcode = readLittle<std::int32_t>(Bytes, InfoBase + 300U);
    const auto Hitnum = readLittle<std::int32_t>(Bytes, InfoBase + 304U);
    const auto Speed = readLittle<std::int32_t>(Bytes, InfoBase + 308U);
    const auto InsertTime = readLittle<std::int64_t>(Bytes, InfoBase + 328U);
    const auto ReplaceTime = readLittle<std::int64_t>(Bytes, InfoBase + 336U);

    const size_t DataBase = Offset + 352U;
    if (readLittle<std::uint32_t>(Bytes, DataBase + 16U) != kSmartdnsDataMagic) {
      throw std::runtime_error("smartdns cache data magic 非法");
    }
    const auto DataSize = readLittle<std::int64_t>(Bytes, DataBase + 8U);
    if (DataSize < 0) {
      throw std::runtime_error("smartdns cache data size 非法");
    }
    const size_t PayloadOffset = DataBase + 24U;
    const size_t PayloadEnd = PayloadOffset + static_cast<size_t>(DataSize);
    if (PayloadEnd > Bytes.size()) {
      throw std::runtime_error("smartdns cache payload 截断");
    }
    std::vector<std::uint8_t> Packet(Bytes.begin() + PayloadOffset,
                                     Bytes.begin() + PayloadEnd);

    bool AddedAnswer = false;
    if (Packet.size() >= 12U) {
      const auto Qdcount = static_cast<size_t>((Packet[4] << 8) | Packet[5]);
      const auto Ancount = static_cast<size_t>((Packet[6] << 8) | Packet[7]);
      size_t Cursor = 12U;
      for (size_t QIndex = 0; QIndex < Qdcount; ++QIndex) {
        Cursor = decodeDnsName(Packet, Cursor).second + 4U;
        if (Cursor > Packet.size()) {
          throw std::runtime_error("smartdns cache question 截断");
        }
      }
      for (size_t AIndex = 0; AIndex < Ancount; ++AIndex) {
        const auto [Name, NameEnd] = decodeDnsName(Packet, Cursor);
        Cursor = NameEnd;
        if (Cursor + 10U > Packet.size()) {
          throw std::runtime_error("smartdns cache answer 截断");
        }
        const auto Rrtype =
            static_cast<std::uint16_t>((Packet[Cursor] << 8) | Packet[Cursor + 1]);
        Cursor += 2U;
        const auto Rrclass =
            static_cast<std::uint16_t>((Packet[Cursor] << 8) | Packet[Cursor + 1]);
        Cursor += 2U;
        const auto Rrttl = static_cast<std::uint32_t>(
            (Packet[Cursor] << 24) | (Packet[Cursor + 1] << 16) |
            (Packet[Cursor + 2] << 8) | Packet[Cursor + 3]);
        Cursor += 4U;
        const auto Rdlength =
            static_cast<std::uint16_t>((Packet[Cursor] << 8) | Packet[Cursor + 1]);
        Cursor += 2U;
        const auto Rdata = smartdnsRdataText(Packet, Cursor, Rrtype, Rdlength);
        Cursor += Rdlength;
        Records.push_back(CacheRecord{
            "smartdns",
            "_",
            Name,
            smartdnsQtypeName(Qtype),
            smartdnsQtypeName(Rrtype),
            "CACHE",
            "packet",
            std::to_string(Rrttl),
            Rdata,
            composeFlags({{"class", std::to_string(Rrclass)},
                          {"rcode", std::to_string(Rcode)},
                          {"hitnum", std::to_string(Hitnum)},
                          {"speed", std::to_string(Speed)},
                          {"query_flag", std::to_string(QueryFlag)},
                          {"insert_time", std::to_string(InsertTime)},
                          {"replace_time", std::to_string(ReplaceTime)}}),
        });
        AddedAnswer = true;
      }
    }
    if (!AddedAnswer) {
      Records.push_back(CacheRecord{
          "smartdns",
          "_",
          Domain,
          smartdnsQtypeName(Qtype),
          "_",
          "CACHE",
          "packet",
          std::to_string(Ttl),
          "_",
          composeFlags({{"rcode", std::to_string(Rcode)},
                        {"hitnum", std::to_string(Hitnum)},
                        {"speed", std::to_string(Speed)},
                        {"query_flag", std::to_string(QueryFlag)},
                        {"insert_time", std::to_string(InsertTime)},
                        {"replace_time", std::to_string(ReplaceTime)}}),
      });
    }
    Offset = PayloadEnd;
  }
  return Records;
}

std::vector<CacheRecord> iterBind9Records(const std::vector<std::string> &Lines) {
  std::vector<CacheRecord> Records;
  std::string View = "_";
  std::string Section = "RRSET";
  std::string PendingRrset;
  std::string LastOwner;
  std::string LastClass;

  const auto FlushPending = [&]() {
    if (PendingRrset.empty()) {
      return;
    }
    const auto Built =
        buildRrsetRecord("bind9", View, Section, PendingRrset, LastOwner, LastClass);
    PendingRrset.clear();
    if (!Built.has_value()) {
      return;
    }
    if (Section != "ADB") {
      Records.push_back(std::get<0>(*Built));
    }
    LastOwner = std::get<1>(*Built);
    LastClass = std::get<2>(*Built);
  };

  for (const auto &Raw : Lines) {
    const std::string Line = Raw;
    const std::string Stripped = trim(Line);
    if (Line.rfind("; Cache dump of view ", 0) == 0) {
      FlushPending();
      std::smatch Match;
      View = std::regex_search(Line, Match, kBindViewRe) ? Match[1].str() : "_";
      Section = "RRSET";
      LastOwner.clear();
      LastClass.clear();
      continue;
    }
    if (Line == "; Address database dump") {
      FlushPending();
      Section = "ADB";
      LastOwner.clear();
      LastClass.clear();
      continue;
    }
    if (Line == "; Bad cache") {
      FlushPending();
      Section = "BADCACHE";
      continue;
    }
    if (Line == "; SERVFAIL cache") {
      FlushPending();
      Section = "SERVFAIL";
      continue;
    }
    if (Line.rfind("$DATE", 0) == 0 || Line.rfind("; using ", 0) == 0 ||
        Line.rfind("; [edns success/timeout]", 0) == 0 ||
        Line.rfind("; [plain success/timeout]", 0) == 0 || Line == ";" ||
        Stripped.empty()) {
      FlushPending();
      continue;
    }
    if (Section == "SERVFAIL" && Line.rfind("; ", 0) == 0) {
      FlushPending();
      const auto Record = buildBindCacheEntryRecord(View, Section, Line);
      if (Record.has_value()) {
        Records.push_back(*Record);
      }
      continue;
    }
    if (Section == "BADCACHE" && Line.rfind("; ", 0) == 0) {
      FlushPending();
      const auto Record = buildBindCacheEntryRecord(View, Section, Line);
      if (Record.has_value()) {
        Records.push_back(*Record);
      }
      continue;
    }
    if (Line.rfind(";", 0) == 0) {
      FlushPending();
      continue;
    }
    if (looksLikeRrHeader(Line)) {
      FlushPending();
      PendingRrset = Line;
      continue;
    }
    if (!PendingRrset.empty()) {
      PendingRrset += " " + Stripped;
    }
  }

  FlushPending();
  return Records;
}

std::string canonicalResolver(std::string Resolver) {
  std::transform(Resolver.begin(), Resolver.end(), Resolver.begin(), ::tolower);
  if (Resolver == "named") {
    return "bind9";
  }
  if (Resolver == "kresd") {
    return "knot-resolver";
  }
  return Resolver;
}

using StructuralKey = std::tuple<std::string, std::string, std::string, std::string,
                                 std::string, std::string, std::string, std::string,
                                 std::string>;

StructuralKey structuralKey(const CacheRecord &Record) {
  return {Record.Resolver,  Record.View,      Record.QName,
          Record.QType,     Record.RRType,    Record.Section,
          Record.CacheType, Record.RDataNorm, Record.Flags};
}

std::uint64_t decimalValue(const std::string &Text) {
  if (Text.empty() || !std::all_of(Text.begin(), Text.end(),
                                  [](char Ch) { return Ch >= '0' && Ch <= '9'; })) {
    throw std::invalid_argument("invalid_number");
  }
  return std::stoull(Text);
}

std::string semanticDomain(std::string Name) {
  if (Name == ".") {
    return Name;
  }
  if (!Name.empty() && Name.back() == '.') {
    Name.pop_back();
  }
  if (Name.empty() || Name == "_") {
    throw std::invalid_argument("unsupported_domain");
  }
  size_t LabelSize = 0;
  for (char &Ch : Name) {
    const auto Byte = static_cast<unsigned char>(Ch);
    if (Byte > 127 || std::isspace(Byte) || Ch == '\\' || Ch == '"') {
      throw std::invalid_argument("unsupported_domain");
    }
    if (Ch == '.') {
      if (!LabelSize || LabelSize > 63) {
        throw std::invalid_argument("unsupported_domain");
      }
      LabelSize = 0;
    } else {
      ++LabelSize;
      Ch = static_cast<char>(std::tolower(Byte));
    }
  }
  if (!LabelSize || LabelSize > 63) {
    throw std::invalid_argument("unsupported_domain");
  }
  return Name + ".";
}

std::string hexBytes(const std::string &Bytes) {
  std::ostringstream Stream;
  Stream << std::hex << std::setfill('0');
  for (const unsigned char Byte : Bytes) {
    Stream << std::setw(2) << static_cast<unsigned int>(Byte);
  }
  return Stream.str();
}

std::string semanticTxt(const std::string &Text) {
  std::string Wire;
  size_t Cursor = 0;
  while (Cursor < Text.size()) {
    if (std::isspace(static_cast<unsigned char>(Text[Cursor]))) {
      ++Cursor;
      continue;
    }
    if (Text[Cursor++] != '"') {
      throw std::invalid_argument("unsupported_txt");
    }
    std::string Chunk;
    while (Cursor < Text.size() && Text[Cursor] != '"') {
      auto Byte = static_cast<unsigned char>(Text[Cursor++]);
      if (Byte == '\\') {
        if (Cursor == Text.size()) {
          throw std::invalid_argument("unsupported_txt");
        }
        const auto Digits = Text.substr(Cursor, 3);
        if (Digits.size() == 3 && std::all_of(Digits.begin(), Digits.end(),
                [](char Ch) { return Ch >= '0' && Ch <= '9'; })) {
          const auto Value = decimalValue(Digits);
          if (Value > 255) {
            throw std::invalid_argument("unsupported_txt");
          }
          Chunk.push_back(static_cast<char>(Value));
          Cursor += 3;
          continue;
        }
        Byte = static_cast<unsigned char>(Text[Cursor++]);
      }
      if (Byte > 127) {
        throw std::invalid_argument("unsupported_txt");
      }
      Chunk.push_back(static_cast<char>(Byte));
    }
    if (Cursor == Text.size() || Chunk.size() > 255) {
      throw std::invalid_argument("unsupported_txt");
    }
    ++Cursor;
    Wire.push_back(static_cast<char>(Chunk.size()));
    Wire += Chunk;
  }
  if (Wire.empty()) {
    throw std::invalid_argument("unsupported_txt");
  }
  return hexBytes(Wire);
}

std::string semanticRdata(const std::string &Type, const std::string &Text) {
  if (Type == "A" || Type == "AAAA") {
    char Bytes[16];
    if (inet_pton(Type == "A" ? AF_INET : AF_INET6, Text.c_str(), Bytes) != 1) {
      throw std::invalid_argument("invalid_address");
    }
    return hexBytes(std::string(Bytes, Type == "A" ? 4 : 16));
  }
  if (Type == "TXT") {
    return semanticTxt(Text);
  }
  if (Type == "NS" || Type == "CNAME" || Type == "DNAME" || Type == "PTR") {
    return semanticDomain(Text);
  }
  // shortcut: 只比较当前共享正 RR 类型；扩展时须同步两端解码和 fixture。
  throw std::invalid_argument("unsupported_rdata");
}

using SemanticKey = std::tuple<std::string, std::string, std::string, std::string>;

std::map<std::string, std::string> recordFlags(const CacheRecord &Row) {
  std::map<std::string, std::string> Flags;
  for (const auto &Token : splitWhitespace(Row.Flags)) {
    const auto Equals = Token.find('=');
    if (Equals != std::string::npos) {
      Flags[Token.substr(0, Equals)] = Token.substr(Equals + 1);
    }
  }
  return Flags;
}

std::string semanticClass(std::string Class, const std::string &Resolver) {
  if (Class.empty() && (Resolver == "dnsmasq" || Resolver == "maradns" ||
                        Resolver == "knot-resolver")) {
    Class = "IN";
  }
  if (Class == "IN") Class = "1";
  else if (Class == "CH") Class = "3";
  else if (Class == "HS") Class = "4";
  else if (Class.rfind("CLASS", 0) == 0) Class = Class.substr(5);
  const auto ClassNumber = decimalValue(Class);
  if (ClassNumber == 0 || ClassNumber > 65535) {
    throw std::invalid_argument("unknown_class");
  }
  return std::to_string(ClassNumber);
}

std::set<SemanticKey> semanticSnapshot(const std::vector<CacheRecord> &Rows) {
  std::set<SemanticKey> Output;
  for (const auto &Row : Rows) {
    auto Flags = recordFlags(Row);
    if (Row.CacheType == "message") {
      const bool Positive = Flags["flags"] == "NOERROR" ||
                            (decimalValue(Flags["flags"]) & 0x20F) == 0;
      if (Positive && Flags["qd"] == "1" && decimalValue(Flags["an"]) > 0 &&
          std::any_of(Rows.begin(), Rows.end(), [&](const auto &Other) {
            return Other.CacheType == "rrset" &&
                   semanticDomain(Other.QName) == semanticDomain(Row.QName) &&
                   Other.RRType == Row.QType &&
                   semanticClass(recordFlags(Other)["class"], Other.Resolver) ==
                       semanticClass(Flags["class"], Row.Resolver);
          })) {
        continue;
      }
      throw std::invalid_argument("unsupported_message_state");
    }
    if ((Row.CacheType != "rrset" && Row.CacheType != "packet" &&
         Row.CacheType != "positive") ||
        (Flags.count("rcode") && Flags["rcode"] != "0")) {
      throw std::invalid_argument("unsupported_cache_state");
    }
    Output.emplace(semanticDomain(Row.QName), Row.RRType,
                   semanticClass(Flags["class"], Row.Resolver),
                   semanticRdata(Row.RRType, Row.RDataNorm));
  }
  return Output;
}

json::Value::Array semanticDelta(const std::vector<CacheRecord> &Before,
                                 const std::vector<CacheRecord> &After) {
  // 先投影为 RR 集合，避免展示或 metadata 变化污染单端语义 delta。
  const auto Left = semanticSnapshot(Before);
  const auto Right = semanticSnapshot(After);
  json::Value::Array Output;
  auto Append = [&](const auto &Rows, const auto &Other, const char *Kind) {
    for (const auto &Key : Rows) {
      if (!Other.count(Key)) {
        Output.emplace_back(json::Value::Object{
            {"kind", Kind},
            {"fields", json::Value::Object{{"qname", std::get<0>(Key)},
                {"rrtype", std::get<1>(Key)}, {"class", std::get<2>(Key)},
                {"rdata_norm", std::get<3>(Key)}}}});
      }
    }
  };
  Append(Left, Right, "removed");
  Append(Right, Left, "added");
  return Output;
}

ResolverCacheDiff buildResolverCacheDiff(const std::vector<CacheRecord> &Before,
                                         const std::vector<CacheRecord> &After,
                                         bool IncludeDetails) {
  std::map<StructuralKey, int> BeforeCounter;
  std::map<StructuralKey, int> AfterCounter;
  for (const auto &Row : Before) {
    ++BeforeCounter[structuralKey(Row)];
  }
  for (const auto &Row : After) {
    ++AfterCounter[structuralKey(Row)];
  }

  ResolverCacheDiff Output;
  Output.EntriesBefore = static_cast<int>(Before.size());
  Output.EntriesAfter = static_cast<int>(After.size());
  Output.HasCacheDiff = BeforeCounter != AfterCounter;
  Output.ObservationsBefore = Before;
  Output.ObservationsAfter = After;
  try {
    Output.SemanticDelta = semanticDelta(Before, After);
    Output.CacheComparisonStatus = "comparable";
  } catch (const std::logic_error &Error) {
    Output.CacheComparisonStatus = "incomparable";
    Output.CacheComparisonReason = Error.what();
  }
  if (!IncludeDetails) {
    return Output;
  }

  std::set<StructuralKey> Keys;
  for (const auto &[Key, Count] : BeforeCounter) {
    (void)Count;
    Keys.insert(Key);
  }
  for (const auto &[Key, Count] : AfterCounter) {
    (void)Count;
    Keys.insert(Key);
  }

  for (const auto &Key : Keys) {
    const int BeforeCount = BeforeCounter[Key];
    const int AfterCount = AfterCounter[Key];
    if (BeforeCount == AfterCount) {
      continue;
    }
    CacheDeltaItem Item;
    Item.Kind = AfterCount > BeforeCount ? "added" : "removed";
    Item.CountBefore = BeforeCount;
    Item.CountAfter = AfterCount;
    Item.Delta = std::abs(AfterCount - BeforeCount);
    Item.Fields = {
        std::get<0>(Key), std::get<1>(Key), std::get<2>(Key), std::get<3>(Key),
        std::get<4>(Key), std::get<5>(Key), std::get<6>(Key), "_",
        std::get<7>(Key), std::get<8>(Key),
    };
    Output.DeltaItems.push_back(Item);
  }

  Output.InterestingDeltaCount = static_cast<int>(Output.DeltaItems.size());
  return Output;
}

std::optional<std::string> objectString(const json::Value::Object &Object,
                                        const std::string &Key) {
  const auto Found = Object.find(Key);
  if (Found == Object.end()) {
    return std::nullopt;
  }
  if (const auto *StringValue =
          std::get_if<std::string>(&Found->second.storage())) {
    return *StringValue;
  }
  return std::nullopt;
}

const std::vector<std::string> kOracleDiffFieldNames = {
    "parse_ok",          "resolver_fetch_started", "response_accepted",
    "second_query_hit",  "cache_entry_created",    "timeout",
};

std::string stableJsonText(const json::Value &Value) { return Value.dump(0); }

const json::Value *findObjectValue(const json::Value::Object &Object,
                                   const std::string &Key) {
  const auto Found = Object.find(Key);
  if (Found == Object.end()) {
    return nullptr;
  }
  return &Found->second;
}

std::vector<std::string> oracleDiffFields(const json::Value::Object &Oracle,
                                          const std::string &LeftResolver,
                                          const std::string &RightResolver) {
  std::vector<std::string> Fields;
  for (const auto &Field : kOracleDiffFieldNames) {
    const auto *LeftValue =
        findObjectValue(Oracle, LeftResolver + "." + Field);
    const auto *RightValue =
        findObjectValue(Oracle, RightResolver + "." + Field);
    const auto LeftText = LeftValue ? stableJsonText(*LeftValue) : "null";
    const auto RightText = RightValue ? stableJsonText(*RightValue) : "null";
    if (LeftText != RightText) {
      Fields.push_back(Field);
    }
  }
  return Fields;
}

std::vector<std::string>
resolverPairOracleDiffFields(
    const std::map<std::string, json::Value::Object> &OracleByResolver,
    const std::string &LeftResolver, const std::string &RightResolver) {
  const auto LeftFound = OracleByResolver.find(LeftResolver);
  const auto RightFound = OracleByResolver.find(RightResolver);
  if (LeftFound == OracleByResolver.end() || RightFound == OracleByResolver.end()) {
    return {};
  }

  json::Value::Object Combined;
  for (const auto &[Key, Value] : LeftFound->second) {
    Combined[Key] = Value;
  }
  for (const auto &[Key, Value] : RightFound->second) {
    Combined[Key] = Value;
  }
  return oracleDiffFields(Combined, LeftResolver, RightResolver);
}

std::vector<std::string> cacheDiffMismatchFields(const ResolverCacheDiff &Left,
                                                 const ResolverCacheDiff &Right) {
  if (Left.CacheComparisonStatus != "comparable" ||
      Right.CacheComparisonStatus != "comparable") {
    return {};
  }
  return stableJsonText(Left.SemanticDelta) != stableJsonText(Right.SemanticDelta)
             ? std::vector<std::string>{"semantic_delta"} : std::vector<std::string>{};
}

bool cacheHasDiff(const CacheDiffResult &Input) {
  return !Input.ResolverDifferences.empty();
}

int interestingDeltaCount(const CacheDiffResult &Input) {
  if (!Input.Resolvers.empty()) {
    int Count = 0;
    for (const auto &[Resolver, Diff] : Input.Resolvers) {
      (void)Resolver;
      Count += Diff.InterestingDeltaCount;
    }
    return Count;
  }
  return Input.Bind9.InterestingDeltaCount + Input.Unbound.InterestingDeltaCount;
}

std::vector<std::string>
orderedExecutedResolvers(const std::map<std::string, ResolverCacheDiff> &Resolvers) {
  std::vector<std::string> Output;
  Output.reserve(Resolvers.size());
  for (const auto &[Resolver, Diff] : Resolvers) {
    (void)Diff;
    Output.push_back(Resolver);
  }
  return Output;
}

bool allResolversParseOk(
    const std::map<std::string, json::Value::Object> &OracleByResolver) {
  if (OracleByResolver.empty()) {
    return false;
  }
  for (const auto &[Resolver, Payload] : OracleByResolver) {
    const auto Status = objectString(Payload, Resolver + ".stderr_parse_status");
    if (Status != std::optional<std::string>("ok")) {
      return false;
    }
  }
  return true;
}

std::string clusterToken(const std::string &Value) {
  std::string Text = Value;
  std::transform(Text.begin(), Text.end(), Text.begin(), ::tolower);
  Text = std::regex_replace(Text, kClusterTokenRe, "-");
  while (!Text.empty() && Text.front() == '-') {
    Text.erase(Text.begin());
  }
  while (!Text.empty() && Text.back() == '-') {
    Text.pop_back();
  }
  return Text.empty() ? "_" : Text;
}

TriageRecord projectionFromStatus(const std::string &Status,
                                  const std::string &DiffClass,
                                  bool NeedsManualReview) {
  TriageRecord Output;
  Output.Status = Status;
  Output.DiffClass = DiffClass;
  if (DiffClass == "oracle_and_cache_diff" || DiffClass == "oracle_diff" ||
      DiffClass == "cache_diff_interesting") {
    Output.AnalysisState = "included";
    Output.SemanticOutcome = DiffClass;
    Output.FailureBucketPrimary = "semantic_diff";
    Output.FailureBucketDetail = DiffClass;
    Output.OracleAuditCandidate = true;
  } else if (DiffClass == "cache_diff_benign" || DiffClass == "no_diff") {
    Output.AnalysisState = "included";
    Output.SemanticOutcome = DiffClass;
    Output.FailureBucketPrimary = "valid_negative";
    Output.FailureBucketDetail = DiffClass;
  } else if (DiffClass == "cache_comparison_incomplete") {
    Output.AnalysisState = "unknown";
    Output.SemanticOutcome = DiffClass;
    Output.FailureBucketPrimary = "input_parse_failure";
    Output.FailureBucketDetail = DiffClass;
  } else if (DiffClass == "oracle_parse_incomplete") {
    Output.AnalysisState = "unknown";
    Output.SemanticOutcome = "runtime_or_parse_failure";
    Output.FailureBucketPrimary = "input_parse_failure";
    Output.FailureBucketDetail = DiffClass;
    Output.OracleAuditCandidate = false;
  } else if (DiffClass == "replay_missing_artifact" ||
             DiffClass == "replay_missing_executable") {
    Output.AnalysisState = "excluded";
    Output.ExcludeReason = "infra_failure";
    Output.SemanticOutcome = "infra_failure";
    Output.FailureBucketPrimary = "infra_artifact_failure";
    Output.FailureBucketDetail = DiffClass;
  } else if (DiffClass == "replay_subprocess_launch_error") {
    Output.AnalysisState = "excluded";
    Output.ExcludeReason = "infra_failure";
    Output.SemanticOutcome = "infra_failure";
    Output.FailureBucketPrimary = "orchestrator_compat_failure";
    Output.FailureBucketDetail = DiffClass;
  } else {
    Output.AnalysisState = "unknown";
    Output.SemanticOutcome = "runtime_or_parse_failure";
    Output.FailureBucketPrimary = "target_runtime_failure";
    Output.FailureBucketDetail = DiffClass.empty() ? "replay_subprocess_failed"
                                                   : DiffClass;
  }
  Output.CaseStudyCandidate = Output.OracleAuditCandidate && NeedsManualReview;
  Output.ManualTruthStatus =
      Output.OracleAuditCandidate ? "not_started" : "not_applicable";
  return Output;
}

std::string replayFailureDetail(
    const std::optional<FailureEvidence> &Failure) {
  const auto Reason =
      Failure.has_value() ? Failure->Reason.value_or("") : std::string();
  if (Reason == "missing_artifact") {
    return "replay_missing_artifact";
  }
  if (Reason == "missing_executable") {
    return "replay_missing_executable";
  }
  if (Reason == "subprocess_launch_error") {
    return "replay_subprocess_launch_error";
  }
  if (Reason == "timeout") {
    return "replay_timeout";
  }
  return "replay_subprocess_failed";
}

void applyReplayFailureProjection(
    TriageRecord &Output, const std::optional<FailureEvidence> &Failure) {
  const auto Detail = replayFailureDetail(Failure);
  Output.FailureBucketDetail = Detail;
  Output.OracleAuditCandidate = false;
  Output.CaseStudyCandidate = false;
  Output.ManualTruthStatus = "not_applicable";
  if (Detail == "replay_missing_artifact" ||
      Detail == "replay_missing_executable") {
    Output.AnalysisState = "excluded";
    Output.ExcludeReason = "infra_failure";
    Output.SemanticOutcome = "infra_failure";
    Output.FailureBucketPrimary = "infra_artifact_failure";
  } else if (Detail == "replay_subprocess_launch_error") {
    Output.AnalysisState = "excluded";
    Output.ExcludeReason = "infra_failure";
    Output.SemanticOutcome = "infra_failure";
    Output.FailureBucketPrimary = "orchestrator_compat_failure";
  } else {
    Output.AnalysisState = "unknown";
    Output.ExcludeReason.reset();
    Output.SemanticOutcome = "runtime_or_parse_failure";
    Output.FailureBucketPrimary = "target_runtime_failure";
  }
}

std::string cleanTsvField(std::string_view Input) {
  std::string Output;
  bool InWord = false;
  for (const unsigned char Ch : Input) {
    if (Ch == ' ' || Ch == '\t' || Ch == '\r' || Ch == '\n' || Ch == '\v' ||
        Ch == '\f') {
      if (InWord) {
        Output.push_back(' ');
        InWord = false;
      }
      continue;
    }
    Output.push_back(static_cast<char>(Ch));
    InWord = true;
  }
  if (!Output.empty() && Output.back() == ' ') {
    Output.pop_back();
  }
  return Output.empty() ? "_" : Output;
}

std::string escapeTsvRdataField(const std::string &Input) {
  std::string Output;
  Output.reserve(Input.size());
  for (const char Ch : Input) {
    if (Ch == '\t') {
      Output += "\\009";
    } else if (Ch == '\r') {
      Output += "\\013";
    } else if (Ch == '\n') {
      Output += "\\010";
    } else {
      Output.push_back(Ch);
    }
  }
  return Output;
}

} // namespace

std::vector<std::string> CacheRecord::toFields() const {
  return {cleanTsvField(Resolver), cleanTsvField(View),
          cleanTsvField(QName),    cleanTsvField(QType),
          cleanTsvField(RRType),   cleanTsvField(Section),
          cleanTsvField(CacheType), cleanTsvField(TTL),
          RDataNorm,               cleanTsvField(Flags)};
}

std::string CacheRecord::toTsv() const {
  auto Fields = toFields();
  Fields[8] = escapeTsvRdataField(Fields[8]);
  std::string Line;
  for (size_t Index = 0; Index < Fields.size(); ++Index) {
    if (Index != 0) {
      Line.push_back('\t');
    }
    Line += Fields[Index];
  }
  return Line;
}

std::vector<CacheRecord> parseCacheDump(const std::string &Resolver,
                                        const std::filesystem::path &DumpPath) {
  if (!std::filesystem::is_regular_file(DumpPath)) {
    throw std::runtime_error("cache dump 文件不存在: " + DumpPath.string());
  }
  const auto Canonical = canonicalResolver(Resolver);
  if (Canonical == "smartdns") {
    std::ifstream Input(DumpPath, std::ios::binary);
    std::vector<std::uint8_t> Bytes((std::istreambuf_iterator<char>(Input)),
                                    std::istreambuf_iterator<char>());
    return iterSmartdnsRecords(Bytes);
  }
  std::ifstream Input(DumpPath);
  std::vector<std::string> Lines;
  std::string Line;
  while (std::getline(Input, Line)) {
    Lines.push_back(Line);
  }

  if (Canonical == "unbound" || Canonical == "bind9") {
    auto Records = Canonical == "unbound" ? iterUnboundRecords(Lines)
                                          : iterBind9Records(Lines);
    const std::set<std::string> Markers = {
        "START_RRSET_CACHE", "END_RRSET_CACHE", "START_MSG_CACHE", "END_MSG_CACHE", "EOF"};
    if (Records.empty() && std::any_of(Lines.begin(), Lines.end(), [&](const auto &Text) {
          return !trim(Text).empty() && Text.front() != ';' &&
                 Text.rfind("$DATE", 0) != 0 && !Markers.count(trim(Text));
        })) {
      // 未识别的观测保留为不可比较记录，而非伪造已知空快照。
      Records.push_back({Canonical, "_", "_", "_", "_", "_", "unparsed", "_",
                         joinTokens(Lines, 0), "_"});
    }
    return Records;
  }
  if (Canonical == "maradns") {
    return iterMaradnsRecords(Lines);
  }
  if (Canonical == "dnsmasq") {
    return iterDnsmasqRecords(Lines);
  }
  if (Canonical == "knot-resolver") {
    return iterKnotResolverRecords(Lines);
  }
  throw std::runtime_error("未知 resolver: " + Resolver);
}

std::optional<std::vector<CacheRecord>>
tryParseCacheDump(const std::string &Resolver,
                  const std::filesystem::path &DumpPath) {
  std::error_code Error;
  if (!std::filesystem::is_regular_file(DumpPath, Error) ||
      std::filesystem::file_size(DumpPath, Error) == 0U || Error) {
    return std::nullopt;
  }
  try {
    return parseCacheDump(Resolver, DumpPath);
  } catch (const std::exception &) {
    return std::nullopt;
  }
}

std::filesystem::path
writeCacheTsv(const std::string &Resolver,
              const std::filesystem::path &DumpPath,
              const std::optional<std::filesystem::path> &OutputPath) {
  const auto ResolvedDump = DumpPath;
  const auto EffectiveOutput =
      OutputPath.has_value()
          ? *OutputPath
          : std::filesystem::path(ResolvedDump.string() + ".norm.tsv");
  const auto Records = parseCacheDump(Resolver, ResolvedDump);
  std::string Payload;
  for (const auto &Record : Records) {
    Payload += Record.toTsv();
    Payload.push_back('\n');
  }
  json::atomicWriteText(EffectiveOutput, Payload);
  return EffectiveOutput;
}

CacheDiffResult buildCacheDiff(const std::string &SampleId,
                               const std::vector<CacheRecord> &Bind9Before,
                               const std::vector<CacheRecord> &Bind9After,
                               const std::vector<CacheRecord> &UnboundBefore,
                               const std::vector<CacheRecord> &UnboundAfter,
                               bool Triggered) {
  std::map<std::string, std::vector<CacheRecord>> BeforeByResolver = {
      {"bind9", Bind9Before},
      {"unbound", UnboundBefore},
  };
  std::map<std::string, std::vector<CacheRecord>> AfterByResolver = {
      {"bind9", Bind9After},
      {"unbound", UnboundAfter},
  };
  return buildCacheDiff(SampleId, BeforeByResolver, AfterByResolver, Triggered,
                        "unbound");
}

CacheDiffResult buildCacheDiff(
    const std::string &SampleId,
    const std::map<std::string, std::vector<CacheRecord>> &BeforeByResolver,
    const std::map<std::string, std::vector<CacheRecord>> &AfterByResolver,
    bool Triggered, const std::string &CompatibilitySecondaryResolver) {
  CacheDiffResult Output;
  Output.SampleId = SampleId;
  Output.CacheDeltaTriggered = Triggered;
  Output.CompatibilitySecondaryResolver = CompatibilitySecondaryResolver;
  Output.Bind9.CacheComparisonReason = "missing_snapshot";
  Output.Unbound.CacheComparisonReason = "missing_snapshot";

  std::set<std::string> ResolverNames;
  for (const auto &[Resolver, Rows] : BeforeByResolver) {
    (void)Rows;
    ResolverNames.insert(Resolver);
  }
  for (const auto &[Resolver, Rows] : AfterByResolver) {
    (void)Rows;
    ResolverNames.insert(Resolver);
  }

  for (const auto &Resolver : ResolverNames) {
    const auto BeforeFound = BeforeByResolver.find(Resolver);
    const auto AfterFound = AfterByResolver.find(Resolver);
    const std::vector<CacheRecord> EmptyRows;
    const auto &BeforeRows =
        BeforeFound == BeforeByResolver.end() ? EmptyRows : BeforeFound->second;
    const auto &AfterRows =
        AfterFound == AfterByResolver.end() ? EmptyRows : AfterFound->second;
    auto Diff = buildResolverCacheDiff(BeforeRows, AfterRows, Triggered);
    if (Resolver == "maradns" || Resolver == "knot-resolver") {
      Diff.CacheComparisonStatus = "incomparable";
      Diff.CacheComparisonReason = "rdata_not_observable";
    }
    if (BeforeFound == BeforeByResolver.end() || AfterFound == AfterByResolver.end()) {
      Diff.CacheComparisonStatus = "unknown";
      Diff.CacheComparisonReason = "missing_snapshot";
    }
    if (Resolver == "bind9") {
      Output.Bind9 = Diff;
    }
    if (Resolver == CompatibilitySecondaryResolver ||
        (CompatibilitySecondaryResolver == "unbound" && Resolver == "unbound")) {
      Output.Unbound = Diff;
    }
    Output.Resolvers.emplace(Resolver, std::move(Diff));
  }

  if (!Output.Resolvers.empty()) {
    Output.ExecutedResolvers = orderedExecutedResolvers(Output.Resolvers);
    if (!Output.Resolvers.count(CompatibilitySecondaryResolver) &&
        Output.Resolvers.count("unbound")) {
      Output.Unbound = Output.Resolvers.at("unbound");
    }
  }
  Output.CacheComparisonStatus =
      Output.Resolvers.count("bind9") &&
              Output.Resolvers.count(CompatibilitySecondaryResolver)
          ? "comparable" : "unknown";
  for (const auto &[Resolver, Diff] : Output.Resolvers) {
    (void)Resolver;
    if (Diff.CacheComparisonStatus == "unknown" ||
        (Diff.CacheComparisonStatus == "incomparable" &&
         Output.CacheComparisonStatus == "comparable")) {
      Output.CacheComparisonStatus = Diff.CacheComparisonStatus;
    }
  }
  if (Output.CacheComparisonStatus != "comparable") {
    return Output;
  }
  const auto Initial = semanticSnapshot(Output.Resolvers.begin()->second.ObservationsBefore);
  for (const auto &[Resolver, Diff] : Output.Resolvers) {
    (void)Resolver;
    if (semanticSnapshot(Diff.ObservationsBefore) != Initial) {
      // 相对变化必须具有相同共同初态，不以最终快照替代语义 delta。
      Output.CacheComparisonStatus = "incomparable";
      Output.CacheComparisonReason = "initial_state_mismatch";
      return Output;
    }
  }

  for (size_t LeftIndex = 0; LeftIndex < Output.ExecutedResolvers.size();
       ++LeftIndex) {
    for (size_t RightIndex = LeftIndex + 1;
         RightIndex < Output.ExecutedResolvers.size(); ++RightIndex) {
      const auto &LeftResolver = Output.ExecutedResolvers[LeftIndex];
      const auto &RightResolver = Output.ExecutedResolvers[RightIndex];
      const auto MismatchFields = cacheDiffMismatchFields(
          Output.Resolvers.at(LeftResolver), Output.Resolvers.at(RightResolver));
      if (MismatchFields.empty()) {
        continue;
      }
      ResolverPairCacheDifference Difference;
      Difference.LeftResolver = LeftResolver;
      Difference.RightResolver = RightResolver;
      Difference.DifferenceFields = MismatchFields;
      Output.ResolverDifferences.push_back(std::move(Difference));
      Output.DiffDetected = true;
    }
  }
  return Output;
}

TriageRecord buildTriageRecord(const std::string &SampleId,
                               const json::Value::Object &OraclePayload,
                               const CacheDiffResult &CacheDiff,
                               const StateFingerprint &Fingerprint,
                               const std::optional<FailureEvidence> &Failure) {
  std::map<std::string, json::Value::Object> OracleByResolver;
  for (const auto &Resolver : CacheDiff.ExecutedResolvers) {
    json::Value::Object ResolverPayload;
    const auto Prefix = Resolver + ".";
    for (const auto &[Key, Value] : OraclePayload) {
      if (Key.rfind(Prefix, 0) == 0) {
        ResolverPayload[Key] = Value;
      }
    }
    if (!ResolverPayload.empty()) {
      OracleByResolver.emplace(Resolver, std::move(ResolverPayload));
    }
  }
  if (OracleByResolver.empty()) {
    for (const auto &Resolver : {std::string("bind9"), std::string("unbound")}) {
      json::Value::Object ResolverPayload;
      const auto Prefix = Resolver + ".";
      for (const auto &[Key, Value] : OraclePayload) {
        if (Key.rfind(Prefix, 0) == 0) {
          ResolverPayload[Key] = Value;
        }
      }
      if (!ResolverPayload.empty()) {
        OracleByResolver.emplace(Resolver, std::move(ResolverPayload));
      }
    }
  }
  return buildTriageRecord(SampleId, OracleByResolver, CacheDiff, Fingerprint,
                           Failure);
}

TriageRecord buildTriageRecord(
    const std::string &SampleId,
    const std::map<std::string, json::Value::Object> &OracleByResolver,
    const CacheDiffResult &CacheDiff, const StateFingerprint &Fingerprint,
    const std::optional<FailureEvidence> &Failure) {
  TriageRecord Output;
  Output.SampleId = SampleId;
  Output.GeneratedAt = utcTimestampNow();
  Output.CacheDeltaTriggered = CacheDiff.CacheDeltaTriggered;
  Output.DiffDetected = CacheDiff.DiffDetected;
  Output.InterestingDeltaCount = interestingDeltaCount(CacheDiff);
  Output.ExecutedResolvers = CacheDiff.ExecutedResolvers;
  if (Output.ExecutedResolvers.empty()) {
    for (const auto &[Resolver, Payload] : OracleByResolver) {
      (void)Payload;
      Output.ExecutedResolvers.push_back(Resolver);
    }
  }

  std::vector<std::string> DiffFields;
  for (size_t LeftIndex = 0; LeftIndex < Output.ExecutedResolvers.size();
       ++LeftIndex) {
    for (size_t RightIndex = LeftIndex + 1;
         RightIndex < Output.ExecutedResolvers.size(); ++RightIndex) {
      const auto &LeftResolver = Output.ExecutedResolvers[LeftIndex];
      const auto &RightResolver = Output.ExecutedResolvers[RightIndex];
      const auto OracleFields = resolverPairOracleDiffFields(
          OracleByResolver, LeftResolver, RightResolver);
      std::vector<std::string> CacheFields;
      for (const auto &Difference : CacheDiff.ResolverDifferences) {
        const bool SamePair =
            Difference.LeftResolver == LeftResolver &&
            Difference.RightResolver == RightResolver;
        const bool ReversePair =
            Difference.LeftResolver == RightResolver &&
            Difference.RightResolver == LeftResolver;
        if (SamePair || ReversePair) {
          CacheFields = Difference.DifferenceFields;
          break;
        }
      }
      if (OracleFields.empty() && CacheFields.empty()) {
        continue;
      }
      ResolverPairDifference Difference;
      Difference.LeftResolver = LeftResolver;
      Difference.RightResolver = RightResolver;
      Difference.OracleDiffFields = OracleFields;
      Difference.CacheDiffFields = CacheFields;
      Output.ResolverDifferences.push_back(Difference);
      DiffFields.insert(DiffFields.end(), OracleFields.begin(), OracleFields.end());
      if (!OracleFields.empty() || !CacheFields.empty()) {
        Output.DiffDetected = true;
      }
    }
  }
  if (!DiffFields.empty()) {
    std::sort(DiffFields.begin(), DiffFields.end());
    DiffFields.erase(std::unique(DiffFields.begin(), DiffFields.end()),
                     DiffFields.end());
  }

  std::vector<std::string> Notes;
  std::vector<std::string> Labels;
  bool NeedsManualReview = false;
  std::string Status;
  std::string DiffClass;

  if (Failure.has_value() || OracleByResolver.empty()) {
    Status = "failed_replay";
    DiffClass = "replay_incomplete";
    Labels.push_back("oracle_missing");
    if (Failure.has_value()) {
      Labels.push_back(replayFailureDetail(Failure));
    }
    Notes.push_back("oracle.json 缺失，当前样本按 replay 失败处理");
    if (Failure.has_value() && Failure->Reason.has_value()) {
      Notes.push_back("reason=" + *Failure->Reason);
    }
    NeedsManualReview = true;
  } else if (!allResolversParseOk(OracleByResolver)) {
    Status = "failed_parse";
    DiffClass = "oracle_parse_incomplete";
    Labels.push_back("oracle_parse_incomplete");
    NeedsManualReview = true;
    Notes.push_back("oracle 解析不完整");
  } else if (!DiffFields.empty()) {
    Status = "completed_oracle_diff";
    DiffClass = cacheHasDiff(CacheDiff) ? "oracle_and_cache_diff" : "oracle_diff";
    Labels.push_back("oracle_diff");
    NeedsManualReview = true;
    Notes.push_back("oracle 字段存在 resolver 间差异");
  } else if (cacheHasDiff(CacheDiff)) {
    Status = "completed_cache_changed_needs_review";
    DiffClass = "cache_diff_interesting";
    Labels.push_back("cache_diff_present");
    Labels.push_back("cache_delta_review");
    NeedsManualReview = true;
    Notes.push_back("共同 RRset 投影存在跨 resolver 语义 delta 差异");
  } else if (CacheDiff.CacheComparisonStatus != "comparable") {
    Status = "incomplete_cache_comparison";
    DiffClass = "cache_comparison_incomplete";
    Labels.push_back("cache_comparison_incomplete");
    Notes.push_back("缓存快照缺失、不支持共同投影或来自旧比较合同");
  } else {
    Status = "completed_no_diff";
    DiffClass = "no_diff";
    Notes.push_back("oracle 与 cache_diff 均未发现需升级处理的结构化差异");
  }

  if (CacheDiff.CacheDeltaTriggered) {
    Labels.push_back("cache_delta_triggered");
  }
  if (Output.InterestingDeltaCount > 0) {
    Labels.push_back("cache_delta_items_present");
  }
  if (Output.ExecutedResolvers.size() > 2 && Output.DiffDetected) {
    Labels.push_back("multi_resolver_diff");
  }

  const auto Bind9Forwarding = Fingerprint.Bind9ForwardingPath.value_or("_");
  const auto UnboundForwarding = Fingerprint.UnboundForwardingPath.value_or("_");
  if (Fingerprint.Bind9ForwardingPath.has_value() ||
      Fingerprint.UnboundForwardingPath.has_value()) {
    Labels.push_back("forwarding_path_seen");
  }
  if (Fingerprint.Bind9ForwardingPath.has_value() &&
      Fingerprint.UnboundForwardingPath.has_value() &&
      *Fingerprint.Bind9ForwardingPath != *Fingerprint.UnboundForwardingPath) {
    Labels.push_back("forwarding_path_mismatch");
    Notes.push_back("state_fingerprint 记录到 resolver forwarding_path 不一致");
    NeedsManualReview = true;
  }

  const auto Projection =
      projectionFromStatus(Status, DiffClass, NeedsManualReview);
  Output.Status = Projection.Status;
  Output.DiffClass = Projection.DiffClass;
  Output.AnalysisState = Projection.AnalysisState;
  Output.ExcludeReason = Projection.ExcludeReason;
  Output.SemanticOutcome = Projection.SemanticOutcome;
  Output.FailureTaxonomyVersion = Projection.FailureTaxonomyVersion;
  Output.FailureBucketPrimary = Projection.FailureBucketPrimary;
  Output.FailureBucketDetail = Projection.FailureBucketDetail;
  Output.OracleAuditCandidate = Projection.OracleAuditCandidate;
  Output.CaseStudyCandidate = Projection.CaseStudyCandidate;
  Output.ManualTruthStatus = Projection.ManualTruthStatus;
  if (Status == "failed_replay") {
    applyReplayFailureProjection(Output, Failure);
  }
  Output.FilterLabels = Labels;
  Output.NeedsManualReview = NeedsManualReview;
  Output.Notes = Notes;

  std::string LabelToken;
  for (size_t Index = 0; Index < Labels.size(); ++Index) {
    if (Index != 0) {
      LabelToken.push_back(',');
    }
    LabelToken += clusterToken(Labels[Index]);
  }
  if (LabelToken.empty()) {
    LabelToken = "_";
  }
  Output.ClusterKey = clusterToken(Status) + "|" + clusterToken(DiffClass) + "|" +
                      LabelToken + "|fp:" + clusterToken(Bind9Forwarding) + "->" +
                      clusterToken(UnboundForwarding);
  return Output;
}

json::Value toJson(const CacheDeltaItem &Input) {
  json::Value::Object Output;
  Output["kind"] = Input.Kind;
  Output["count_before"] = Input.CountBefore;
  Output["count_after"] = Input.CountAfter;
  Output["delta"] = Input.Delta;
  json::Value::Object Fields;
  Fields["resolver"] = Input.Fields.Resolver;
  Fields["view"] = Input.Fields.View;
  Fields["qname"] = Input.Fields.QName;
  Fields["qtype"] = Input.Fields.QType;
  Fields["rrtype"] = Input.Fields.RRType;
  Fields["section"] = Input.Fields.Section;
  Fields["cache_type"] = Input.Fields.CacheType;
  Fields["rdata_norm"] = Input.Fields.RDataNorm;
  Fields["flags"] = Input.Fields.Flags;
  Output["fields"] = Fields;
  return Output;
}

json::Value toJson(const ResolverCacheDiff &Input) {
  json::Value::Object Output;
  Output["entries_before"] = Input.EntriesBefore;
  Output["entries_after"] = Input.EntriesAfter;
  Output["has_cache_diff"] = Input.HasCacheDiff;
  Output["interesting_delta_count"] = Input.InterestingDeltaCount;
  json::Value::Array DeltaItems;
  for (const auto &Item : Input.DeltaItems) {
    DeltaItems.emplace_back(toJson(Item));
  }
  Output["delta_items"] = DeltaItems;
  Output["cache_comparison_status"] = Input.CacheComparisonStatus;
  if (!Input.CacheComparisonReason.empty()) {
    Output["cache_comparison_reason"] = Input.CacheComparisonReason;
  }
  Output["semantic_delta"] = Input.SemanticDelta;
  auto Observations = [](const std::vector<CacheRecord> &Rows) {
    json::Value::Array Values;
    for (const auto &Row : Rows) {
      Values.emplace_back(json::Value::Object{
          {"resolver", Row.Resolver}, {"view", Row.View}, {"qname", Row.QName},
          {"qtype", Row.QType}, {"rrtype", Row.RRType}, {"section", Row.Section},
          {"cache_type", Row.CacheType}, {"ttl", Row.TTL},
          {"rdata_norm", Row.RDataNorm}, {"flags", Row.Flags}});
    }
    return Values;
  };
  Output["observations_before"] = Observations(Input.ObservationsBefore);
  Output["observations_after"] = Observations(Input.ObservationsAfter);
  return Output;
}

json::Value toJson(const ResolverPairCacheDifference &Input) {
  json::Value::Object Output;
  Output["left_resolver"] = Input.LeftResolver;
  Output["right_resolver"] = Input.RightResolver;
  json::Value::Array Fields;
  for (const auto &Field : Input.DifferenceFields) {
    Fields.emplace_back(Field);
  }
  Output["difference_fields"] = Fields;
  return Output;
}

json::Value toJson(const ResolverPairDifference &Input) {
  json::Value::Object Output;
  Output["left_resolver"] = Input.LeftResolver;
  Output["right_resolver"] = Input.RightResolver;
  json::Value::Array OracleFields;
  for (const auto &Field : Input.OracleDiffFields) {
    OracleFields.emplace_back(Field);
  }
  Output["oracle_diff_fields"] = OracleFields;
  json::Value::Array CacheFields;
  for (const auto &Field : Input.CacheDiffFields) {
    CacheFields.emplace_back(Field);
  }
  Output["cache_diff_fields"] = CacheFields;
  return Output;
}

json::Value toJson(const CacheDiffResult &Input) {
  json::Value::Object Output;
  Output["schema_version"] = kSchemaVersion;
  Output["generated_at"] = utcTimestampNow();
  Output["sample_id"] = Input.SampleId;
  Output["cache_delta_triggered"] = Input.CacheDeltaTriggered;
  Output["diff_detected"] = Input.DiffDetected;
  Output["cache_comparison_version"] = 1;
  Output["cache_comparison_status"] = Input.CacheComparisonStatus;
  if (!Input.CacheComparisonReason.empty()) {
    Output["cache_comparison_reason"] = Input.CacheComparisonReason;
  }
  Output["compatibility_secondary_resolver"] =
      Input.CompatibilitySecondaryResolver;
  json::Value::Array ExecutedResolvers;
  for (const auto &Resolver : Input.ExecutedResolvers) {
    ExecutedResolvers.emplace_back(Resolver);
  }
  Output["executed_resolvers"] = ExecutedResolvers;
  Output["bind9"] = toJson(Input.Bind9);
  Output["unbound"] = toJson(Input.Unbound);
  json::Value::Object Resolvers;
  for (const auto &[Resolver, Diff] : Input.Resolvers) {
    Resolvers[Resolver] = toJson(Diff);
  }
  Output["resolvers"] = Resolvers;
  json::Value::Array Differences;
  for (const auto &Difference : Input.ResolverDifferences) {
    Differences.emplace_back(toJson(Difference));
  }
  Output["resolver_diffs"] = Differences;
  return Output;
}

json::Value toJson(const TriageRecord &Input) {
  json::Value::Object Output;
  Output["schema_version"] = kSchemaVersion;
  Output["generated_at"] = Input.GeneratedAt;
  Output["sample_id"] = Input.SampleId;
  Output["status"] = Input.Status;
  Output["diff_class"] = Input.DiffClass;
  Output["analysis_state"] = Input.AnalysisState;
  json::setOptional(Output, "exclude_reason", Input.ExcludeReason);
  Output["semantic_outcome"] = Input.SemanticOutcome;
  Output["failure_taxonomy_version"] = Input.FailureTaxonomyVersion;
  Output["failure_bucket_primary"] = Input.FailureBucketPrimary;
  Output["failure_bucket_detail"] = Input.FailureBucketDetail;
  json::Value::Array Labels;
  for (const auto &Label : Input.FilterLabels) {
    Labels.emplace_back(Label);
  }
  Output["filter_labels"] = Labels;
  Output["cluster_key"] = Input.ClusterKey;
  Output["cache_delta_triggered"] = Input.CacheDeltaTriggered;
  Output["diff_detected"] = Input.DiffDetected;
  Output["interesting_delta_count"] = Input.InterestingDeltaCount;
  Output["needs_manual_review"] = Input.NeedsManualReview;
  Output["oracle_audit_candidate"] = Input.OracleAuditCandidate;
  Output["case_study_candidate"] = Input.CaseStudyCandidate;
  Output["manual_truth_status"] = Input.ManualTruthStatus;
  json::Value::Array ExecutedResolvers;
  for (const auto &Resolver : Input.ExecutedResolvers) {
    ExecutedResolvers.emplace_back(Resolver);
  }
  Output["executed_resolvers"] = ExecutedResolvers;
  json::Value::Array ResolverDiffs;
  for (const auto &Difference : Input.ResolverDifferences) {
    ResolverDiffs.emplace_back(toJson(Difference));
  }
  Output["resolver_diffs"] = ResolverDiffs;
  json::Value::Array Notes;
  for (const auto &Note : Input.Notes) {
    Notes.emplace_back(Note);
  }
  Output["notes"] = Notes;
  return Output;
}

namespace {

bool jsonCacheComparable(const json::Value::Object &CacheDiff) {
  const auto Ver =
      json::getStrictInt64(json::findField(CacheDiff, "cache_comparison_version"));
  const auto Status =
      json::getNonEmptyString(json::findField(CacheDiff, "cache_comparison_status"));
  const auto Diff =
      json::getStrictBool(json::findField(CacheDiff, "diff_detected"));
  const auto *ResolverDiffs = json::findField(CacheDiff, "resolver_diffs");
  return Ver == std::optional<std::int64_t>(1) &&
         Status == std::optional<std::string>("comparable") &&
         Diff.has_value() && ResolverDiffs != nullptr &&
         std::holds_alternative<json::Value::Array>(ResolverDiffs->storage());
}

bool jsonCacheHasDiff(const json::Value::Object &CacheDiff) {
  if (!jsonCacheComparable(CacheDiff)) {
    return false;
  }
  const auto Diff =
      json::getStrictBool(json::findField(CacheDiff, "diff_detected"));
  const auto *ResolverDiffs = json::findField(CacheDiff, "resolver_diffs");
  const auto &Arr = std::get<json::Value::Array>(ResolverDiffs->storage());
  return Diff == std::optional<bool>(true) && !Arr.empty();
}

int jsonInterestingDeltaCount(const json::Value::Object &CacheDiff) {
  int Total = 0;
  for (const auto *ResolverName : {"bind9", "unbound"}) {
    const auto *Item = json::findField(CacheDiff, ResolverName);
    if (Item == nullptr ||
        !std::holds_alternative<json::Value::Object>(Item->storage())) {
      continue;
    }
    const auto &Obj = std::get<json::Value::Object>(Item->storage());
    if (const auto Count =
            json::getStrictInt64(json::findField(Obj, "interesting_delta_count"));
        Count.has_value() && *Count >= 0) {
      Total += static_cast<int>(*Count);
    } else if (const auto *DeltaItems = json::findField(Obj, "delta_items");
               DeltaItems != nullptr &&
               std::holds_alternative<json::Value::Array>(
                   DeltaItems->storage())) {
      Total += static_cast<int>(
          std::get<json::Value::Array>(DeltaItems->storage()).size());
    }
  }
  return Total;
}

std::pair<std::string, std::string>
triageResolversFromJson(const json::Value::Object &Oracle,
                        const json::Value::Object *SampleMeta) {
  static const std::vector<std::string> kKnownSecondaries = {
      "maradns", "smartdns", "knot-resolver", "dnsmasq", "unbound",
  };
  if (SampleMeta != nullptr) {
    const auto *ArtifactsVal = json::findField(*SampleMeta, "artifacts");
    if (ArtifactsVal != nullptr &&
        std::holds_alternative<json::Value::Object>(ArtifactsVal->storage())) {
      const auto &Artifacts =
          std::get<json::Value::Object>(ArtifactsVal->storage());
      for (const auto &Candidate : kKnownSecondaries) {
        if (Artifacts.count(Candidate + "_before_cache") ||
            Artifacts.count(Candidate + "_after_cache") ||
            Artifacts.count(Candidate + "_stderr")) {
          return {"bind9", Candidate};
        }
      }
    }
  }
  for (const auto &Candidate : kKnownSecondaries) {
    if (json::getNonEmptyString(
            json::findField(Oracle, Candidate + ".stderr_parse_status"))
            .has_value()) {
      return {"bind9", Candidate};
    }
  }
  return {"bind9", "unbound"};
}

std::optional<FailureEvidence>
extractSampleFailureFromMeta(const json::Value::Object *SampleMeta) {
  if (SampleMeta == nullptr) {
    return std::nullopt;
  }
  const auto *FailureVal = json::findField(*SampleMeta, "failure");
  if (FailureVal == nullptr ||
      !std::holds_alternative<json::Value::Object>(FailureVal->storage())) {
    return std::nullopt;
  }
  const auto &FObj = std::get<json::Value::Object>(FailureVal->storage());
  FailureEvidence Evidence;
  Evidence.Kind = json::getNonEmptyString(json::findField(FObj, "kind"));
  Evidence.Reason = json::getNonEmptyString(json::findField(FObj, "reason"));
  Evidence.Message = json::getNonEmptyString(json::findField(FObj, "message"));
  Evidence.Stage = json::getNonEmptyString(json::findField(FObj, "stage"));
  Evidence.Resolver = json::getNonEmptyString(json::findField(FObj, "resolver"));
  Evidence.ArtifactPath =
      json::getNonEmptyString(json::findField(FObj, "artifact_path"));
  Evidence.StderrPath =
      json::getNonEmptyString(json::findField(FObj, "stderr_path"));
  Evidence.ExecutablePath =
      json::getNonEmptyString(json::findField(FObj, "executable_path"));
  if (const auto Rc = json::getStrictInt64(json::findField(FObj, "returncode"))) {
    Evidence.ReturnCode = static_cast<int>(*Rc);
  }
  if (!Evidence.Reason.has_value()) {
    const auto Status =
        json::getNonEmptyString(json::findField(*SampleMeta, "status"));
    if (Status == std::optional<std::string>("failed")) {
      // 检查超时字段。
      if (const auto Timeout =
              json::getStrictInt64(json::findField(FObj, "timeout_sec"));
          Timeout.has_value()) {
        Evidence.Reason = "timeout";
      } else if (Evidence.Message.has_value() &&
                 Evidence.Message->find("超时") != std::string::npos) {
        Evidence.Reason = "timeout";
      }
    }
  }
  if (!Evidence.Kind.has_value() && !Evidence.Reason.has_value() &&
      !Evidence.Message.has_value() && !Evidence.ReturnCode.has_value()) {
    return std::nullopt;
  }
  return Evidence;
}

std::string buildReplayFailureNoteText(const FailureEvidence &Failure) {
  std::vector<std::string> Parts;
  Parts.push_back("reason=" + Failure.Reason.value_or("subprocess_failed"));
  if (Failure.Stage.has_value()) Parts.push_back("stage=" + *Failure.Stage);
  if (Failure.Resolver.has_value())
    Parts.push_back("resolver=" + *Failure.Resolver);
  if (Failure.ArtifactPath.has_value())
    Parts.push_back("artifact_path=" + *Failure.ArtifactPath);
  if (Failure.StderrPath.has_value())
    Parts.push_back("stderr_path=" + *Failure.StderrPath);
  if (Failure.ExecutablePath.has_value())
    Parts.push_back("executable_path=" + *Failure.ExecutablePath);
  if (Failure.ReturnCode.has_value())
    Parts.push_back("returncode=" + std::to_string(*Failure.ReturnCode));
  std::string Joined = "replay 失败证据: ";
  for (size_t Index = 0; Index < Parts.size(); ++Index) {
    if (Index != 0) Joined += ", ";
    Joined += Parts[Index];
  }
  return Joined;
}

bool fingerprintIsPartial(const json::Value::Object &Fingerprint) {
  static const char *const kRequired[] = {
      "bind9.forwarding_path",     "bind9.retry_seen",
      "bind9.msg_cache_seen",      "bind9.rrset_cache_seen",
      "bind9.negative_cache_seen", "unbound.forwarding_path",
      "unbound.retry_seen",        "unbound.msg_cache_seen",
      "unbound.rrset_cache_seen",  "unbound.negative_cache_seen",
  };
  for (const char *Field : kRequired) {
    const auto *Val = json::findField(Fingerprint, Field);
    if (Val == nullptr ||
        std::holds_alternative<std::nullptr_t>(Val->storage())) {
      return true;
    }
  }
  return false;
}

void appendUniqueLabel(std::vector<std::string> &Labels,
                       const std::string &Label) {
  if (std::find(Labels.begin(), Labels.end(), Label) == Labels.end()) {
    Labels.push_back(Label);
  }
}

json::Value::Object
buildTriageJsonInternal(const std::string &SampleId,
                        const json::Value::Object &OraclePayload,
                        const json::Value::Object &CacheDiffPayload,
                        const json::Value::Object &FingerprintPayload,
                        const json::Value::Object *SampleMetaPayload,
                        bool CheckPartialFingerprint) {
  const auto Resolvers =
      triageResolversFromJson(OraclePayload, SampleMetaPayload);
  const auto &Primary = Resolvers.first;
  const auto &Secondary = Resolvers.second;

  const auto PrimaryStatus = json::getNonEmptyString(
      json::findField(OraclePayload, Primary + ".stderr_parse_status"));
  const auto SecondaryStatus = json::getNonEmptyString(
      json::findField(OraclePayload, Secondary + ".stderr_parse_status"));
  const bool ArtifactMissing =
      !PrimaryStatus.has_value() && !SecondaryStatus.has_value();
  const bool ParseIncomplete =
      PrimaryStatus != std::optional<std::string>("ok") ||
      SecondaryStatus != std::optional<std::string>("ok");

  const bool CacheTriggered =
      json::getStrictBool(json::findField(CacheDiffPayload, "cache_delta_triggered"))
          .value_or(false);
  const bool CacheComparable = jsonCacheComparable(CacheDiffPayload);
  const bool CacheDiffPresent = jsonCacheHasDiff(CacheDiffPayload);
  const int DeltaCount = jsonInterestingDeltaCount(CacheDiffPayload);

  const auto Failure = extractSampleFailureFromMeta(SampleMetaPayload);

  const auto Bind9Forwarding = json::getNonEmptyString(
      json::findField(FingerprintPayload, "bind9.forwarding_path"));
  const auto UnboundForwarding = json::getNonEmptyString(
      json::findField(FingerprintPayload, "unbound.forwarding_path"));
  const bool ForwardingMismatch =
      Bind9Forwarding.has_value() && UnboundForwarding.has_value() &&
      *Bind9Forwarding != *UnboundForwarding;

  std::vector<std::string> Labels;
  std::vector<std::string> Notes;
  bool NeedsManualReview = false;
  std::string Status;
  std::string DiffClass;

  if (ArtifactMissing) {
    Status = "failed_replay";
    DiffClass = "replay_incomplete";
    appendUniqueLabel(Labels, "oracle_missing");
    if (Failure.has_value()) {
      appendUniqueLabel(Labels, replayFailureDetail(Failure));
    }
    Notes.push_back("oracle.json 缺失，当前样本按 replay 失败处理");
    if (Failure.has_value()) {
      Notes.push_back(buildReplayFailureNoteText(*Failure));
    }
    NeedsManualReview = true;
  } else if (ParseIncomplete) {
    Status = "failed_parse";
    DiffClass = "oracle_parse_incomplete";
    appendUniqueLabel(Labels, "oracle_parse_incomplete");
    Notes.push_back("oracle 解析不完整: " + Primary + "=" +
                    PrimaryStatus.value_or("missing") + ", " + Secondary +
                    "=" + SecondaryStatus.value_or("missing"));
    NeedsManualReview = true;
  } else {
    const auto DiffFields =
        oracleDiffFields(OraclePayload, Primary, Secondary);
    if (!DiffFields.empty()) {
      Status = "completed_oracle_diff";
      DiffClass =
          CacheDiffPresent ? "oracle_and_cache_diff" : "oracle_diff";
      appendUniqueLabel(Labels, "oracle_diff");
      std::string Joined;
      for (size_t Index = 0; Index < DiffFields.size(); ++Index) {
        if (Index != 0) Joined += ", ";
        Joined += DiffFields[Index];
      }
      Notes.push_back("oracle 字段存在 resolver 间差异: " + Joined);
      NeedsManualReview = true;
    } else if (CacheDiffPresent) {
      Status = "completed_cache_changed_needs_review";
      DiffClass = "cache_diff_interesting";
      appendUniqueLabel(Labels, "cache_diff_present");
      appendUniqueLabel(Labels, "cache_delta_review");
      Notes.push_back("共同 RRset 投影存在跨 resolver 语义 delta 差异");
      NeedsManualReview = true;
    } else if (!CacheComparable) {
      Status = "incomplete_cache_comparison";
      DiffClass = "cache_comparison_incomplete";
      appendUniqueLabel(Labels, "cache_comparison_incomplete");
      Notes.push_back("缓存快照缺失、不支持共同投影或来自旧比较合同");
    } else {
      Status = "completed_no_diff";
      DiffClass = "no_diff";
      Notes.push_back("oracle 与 cache_diff 均未发现需升级处理的结构化差异");
    }
  }

  if (CacheTriggered) {
    appendUniqueLabel(Labels, "cache_delta_triggered");
  }
  if (DeltaCount > 0) {
    appendUniqueLabel(Labels, "cache_delta_items_present");
  }
  if (CheckPartialFingerprint && fingerprintIsPartial(FingerprintPayload)) {
    appendUniqueLabel(Labels, "partial_fingerprint");
  }
  if (Bind9Forwarding.has_value() || UnboundForwarding.has_value()) {
    appendUniqueLabel(Labels, "forwarding_path_seen");
  }
  if (ForwardingMismatch) {
    appendUniqueLabel(Labels, "forwarding_path_mismatch");
    Notes.push_back("state_fingerprint 记录到 resolver forwarding_path 不一致");
    NeedsManualReview = true;
  }

  auto Projection = projectionFromStatus(Status, DiffClass, NeedsManualReview);
  if (Status == "failed_replay") {
    applyReplayFailureProjection(Projection, Failure);
  }

  std::string LabelToken;
  for (size_t Index = 0; Index < Labels.size(); ++Index) {
    if (Index != 0) LabelToken.push_back(',');
    LabelToken += clusterToken(Labels[Index]);
  }
  if (LabelToken.empty()) LabelToken = "_";
  const std::string ClusterKey =
      clusterToken(Status) + "|" + clusterToken(DiffClass) + "|" +
      LabelToken + "|fp:" + clusterToken(Bind9Forwarding.value_or("_")) +
      "->" + clusterToken(UnboundForwarding.value_or("_"));

  json::Value::Object Output;
  Output["schema_version"] = kSchemaVersion;
  Output["generated_at"] = utcTimestampNow();
  Output["sample_id"] = SampleId;
  Output["status"] = Projection.Status;
  Output["diff_class"] = Projection.DiffClass;
  Output["cache_comparison_status"] =
      json::getNonEmptyString(
          json::findField(CacheDiffPayload, "cache_comparison_status"))
          .value_or("unknown");
  Output["analysis_state"] = Projection.AnalysisState;
  json::setOptional(Output, "exclude_reason", Projection.ExcludeReason);
  Output["semantic_outcome"] = Projection.SemanticOutcome;
  Output["failure_taxonomy_version"] = Projection.FailureTaxonomyVersion;
  Output["failure_bucket_primary"] = Projection.FailureBucketPrimary;
  Output["failure_bucket_detail"] = Projection.FailureBucketDetail;

  json::Value::Array LabelArr;
  for (const auto &Label : Labels) LabelArr.emplace_back(Label);
  Output["filter_labels"] = std::move(LabelArr);
  Output["cluster_key"] = ClusterKey;
  Output["cache_delta_triggered"] = CacheTriggered;
  Output["interesting_delta_count"] = DeltaCount;
  Output["needs_manual_review"] = NeedsManualReview;
  Output["oracle_audit_candidate"] = Projection.OracleAuditCandidate;
  Output["case_study_candidate"] = Projection.CaseStudyCandidate;
  Output["manual_truth_status"] = Projection.ManualTruthStatus;
  json::Value::Array NotesArr;
  for (const auto &Note : Notes) NotesArr.emplace_back(Note);
  Output["notes"] = std::move(NotesArr);
  return Output;
}

json::Value::Object loadTriageTruthSource(const std::filesystem::path &Path) {
  try {
    return json::loadRequiredJsonObject(Path);
  } catch (const json::JsonArtifactError &Err) {
    const std::string Reason = Err.status();
    std::error_code AbsErr;
    const auto AbsPath = std::filesystem::weakly_canonical(Path, AbsErr);
    const std::string PathStr =
        AbsErr ? Path.lexically_normal().string() : AbsPath.string();
    throw TriageError("triage truth-source 无效: file=" +
                      Path.filename().string() + " path=" + PathStr +
                      " reason=" + Reason + " detail=" + Err.what());
  }
}

std::string resolveTriageSampleId(
    const std::filesystem::path &SampleDir,
    const std::vector<const json::Value::Object *> &Payloads) {
  for (const auto *Payload : Payloads) {
    if (Payload == nullptr) continue;
    if (const auto Id =
            json::getNonEmptyString(json::findField(*Payload, "sample_id"));
        Id.has_value()) {
      return *Id;
    }
  }
  return SampleDir.filename().string();
}

} // namespace

json::Value::Object
buildTriageJson(const std::string &SampleId,
                const json::Value::Object &OraclePayload,
                const json::Value::Object &CacheDiffPayload,
                const json::Value::Object &FingerprintPayload,
                const json::Value::Object *SampleMetaPayload) {
  return buildTriageJsonInternal(SampleId, OraclePayload, CacheDiffPayload,
                                 FingerprintPayload, SampleMetaPayload, false);
}

json::Value::Object rewriteTriagePayload(
    const std::filesystem::path &SampleDir,
    const json::Value::Object *OracleOverride,
    const json::Value::Object *CacheDiffOverride,
    const json::Value::Object *FingerprintOverride,
    const json::Value::Object *SampleMetaOverride,
    const json::Value::Object *ExistingTriageOverride) {
  const auto Oracle = OracleOverride != nullptr
                          ? *OracleOverride
                          : loadTriageTruthSource(SampleDir / "oracle.json");
  const auto CacheDiff =
      CacheDiffOverride != nullptr
          ? *CacheDiffOverride
          : loadTriageTruthSource(SampleDir / "cache_diff.json");
  const auto Fingerprint =
      FingerprintOverride != nullptr
          ? *FingerprintOverride
          : loadTriageTruthSource(SampleDir / "state_fingerprint.json");
  const auto SampleMeta =
      SampleMetaOverride != nullptr
          ? *SampleMetaOverride
          : loadTriageTruthSource(SampleDir / "sample.meta.json");

  json::Value::Object ExistingTriage;
  if (ExistingTriageOverride != nullptr) {
    ExistingTriage = *ExistingTriageOverride;
  } else if (std::filesystem::exists(SampleDir / "triage.json")) {
    ExistingTriage = loadTriageTruthSource(SampleDir / "triage.json");
  }

  const auto SampleId = resolveTriageSampleId(
      SampleDir,
      {&ExistingTriage, &SampleMeta, &Oracle, &CacheDiff, &Fingerprint});
  const auto Rebuilt =
      buildTriageJsonInternal(SampleId, Oracle, CacheDiff, Fingerprint,
                              &SampleMeta, true);

  json::Value::Object Merged = Rebuilt;
  for (const auto &[Key, Value] : ExistingTriage) {
    Merged[Key] = Value;
  }
  for (const char *CanonicalKey : {
           "sample_id",
           "status",
           "diff_class",
           "cache_comparison_status",
           "filter_labels",
           "cluster_key",
           "cache_delta_triggered",
           "interesting_delta_count",
           "needs_manual_review",
           "analysis_state",
           "exclude_reason",
           "semantic_outcome",
           "failure_taxonomy_version",
           "failure_bucket_primary",
           "failure_bucket_detail",
           "oracle_audit_candidate",
           "case_study_candidate",
           "manual_truth_status",
           "notes",
       }) {
    Merged[CanonicalKey] = Rebuilt.at(CanonicalKey);
  }
  return Merged;
}

int rewriteTriageRoot(const std::filesystem::path &Root) {
  std::error_code Error;
  const auto Resolved = std::filesystem::weakly_canonical(Root, Error);
  const auto EffectiveRoot = Error ? std::filesystem::absolute(Root).lexically_normal()
                                   : Resolved;
  if (!std::filesystem::exists(EffectiveRoot) ||
      !std::filesystem::is_directory(EffectiveRoot)) {
    throw TriageError("follow_diff 根目录不存在或不是目录: " +
                      EffectiveRoot.string());
  }

  std::vector<std::filesystem::path> SampleDirs;
  for (const auto &Entry : std::filesystem::directory_iterator(EffectiveRoot)) {
    if (Entry.is_directory()) {
      SampleDirs.push_back(Entry.path());
    }
  }
  std::sort(SampleDirs.begin(), SampleDirs.end());

  size_t Rewritten = 0;
  for (const auto &SampleDir : SampleDirs) {
    const auto Payload = rewriteTriagePayload(SampleDir);
    json::atomicWriteJson(SampleDir / "triage.json", json::Value(Payload));
    ++Rewritten;
  }
  std::cout << "dns-diff: triage rewrite 完成 root=" << EffectiveRoot.string()
            << " rewritten=" << Rewritten << '\n';
  return 0;
}

} // namespace dnslab
