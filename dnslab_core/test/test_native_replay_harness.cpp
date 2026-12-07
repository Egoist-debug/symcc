#include "dnslab_core/follow_diff.hpp"
#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/native_replay_harness.hpp"
#include "dnslab_core/oracle.hpp"
#include "dnslab_core/replay_failure.hpp"
#include "dnslab_core/resolver_adapter.hpp"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <arpa/inet.h>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <netinet/in.h>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;

Bytes baseQuery() {
  return {
      0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',
      0x03, 'c',  'o',  'm',  0x00, 0x00, 0x01, 0x00, 0x01,
  };
}

Bytes baseRrA() {
  return {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
          0x01, 0x2C, 0x00, 0x04, 0xC0, 0x00, 0x02, 0x01};
}

Bytes baseSoa() {
  return {0xC0, 0x0C, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x01,
          0x2C, 0x00, 0x18, 0xC0, 0x0C, 0xC0, 0x0C, 0x00, 0x00,
          0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x00, 0x00,
          0x3C, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x00, 0x00, 0x3C};
}

Bytes makeResponse(uint8_t Rcode = 0, bool Answer = true) {
  const Bytes Q = baseQuery();
  Bytes Out;
  Out.push_back(Q[0]);
  Out.push_back(Q[1]);
  const uint16_t Flags = static_cast<uint16_t>(0x8180U | (Rcode & 0x0FU));
  Out.push_back(static_cast<uint8_t>((Flags >> 8U) & 0xFFU));
  Out.push_back(static_cast<uint8_t>(Flags & 0xFFU));
  Out.push_back(0x00);
  Out.push_back(0x01);
  Out.push_back(0x00);
  Out.push_back(Answer ? 0x01 : 0x00);
  Out.push_back(0x00);
  Out.push_back(0x00);
  Out.push_back(0x00);
  Out.push_back(0x00);
  Out.insert(Out.end(), Q.begin() + 12, Q.end());
  if (Answer) {
    const Bytes Rr = baseRrA();
    Out.insert(Out.end(), Rr.begin(), Rr.end());
  }
  return Out;
}

dnslab::ReplaySessionOutcome runSimulatedSession(
    const std::optional<Bytes> &ClientResponse,
    const std::optional<Bytes> &FetchQuery = baseQuery(),
    bool SendFailure = false, bool ShortSend = false,
    const Bytes &PostCheckQuery = {},
    const std::optional<Bytes> &PostResponse = std::nullopt,
    bool HasReplies = true, bool PostFetch = false,
    bool PostTimeout = false) {
  const Bytes Q = baseQuery();
  dnslab::HarnessTranscript Transcript;
  Transcript.ClientQuery = Q;
  if (HasReplies) {
    Transcript.Responses.push_back(makeResponse());
  }
  Transcript.PostCheckQuery = PostCheckQuery;

  dnslab::ReplayUpstream Upstream(Transcript.ClientQuery, Transcript.Responses);
  auto DispatchUpstreamOnce = [&]() {
    if (!FetchQuery.has_value()) {
      return;
    }
    Upstream.reply(*FetchQuery, [&](const Bytes &Packet) -> bool {
      if (SendFailure) {
        throw std::runtime_error("模拟发送失败");
      }
      if (ShortSend) {
        return Packet.size() - 1U == Packet.size();
      }
      return true;
    });
  };

  auto FirstFn = [&](const Bytes &, double) -> std::optional<Bytes> {
    DispatchUpstreamOnce();
    return ClientResponse;
  };
  auto PostFn = [&](const Bytes &, double) -> std::optional<Bytes> {
    if (PostFetch) {
      DispatchUpstreamOnce();
    }
    if (PostTimeout) {
      return std::nullopt;
    }
    return PostResponse.has_value() ? PostResponse : ClientResponse;
  };

  return dnslab::executeReplayExchange(Transcript, Upstream, FirstFn, PostFn,
                                       1.0);
}

std::filesystem::path makeTempDir(const std::string &Name) {
  const auto Dir = std::filesystem::temp_directory_path() / Name;
  std::filesystem::remove_all(Dir);
  std::filesystem::create_directories(Dir);
  return Dir;
}

} // namespace

int main() {
  const Bytes Q = baseQuery();
  const Bytes Valid = makeResponse();

  // 1. All 29 client response negative-control cases (from test_replay_harness_negative_control.py)
  {
    Bytes TxtPayload;
    for (int I = 0; I < 15; ++I) {
      TxtPayload.push_back(0xFF);
      TxtPayload.insert(TxtPayload.end(), 255U, 'a');
    }
    TxtPayload.push_back(0xC6);
    TxtPayload.insert(TxtPayload.end(), 198U, 'a');

    Bytes Large = Valid;
    Large[7] = 0x02;
    Large.push_back(0xC0);
    Large.push_back(0x0C);
    Large.push_back(0x00);
    Large.push_back(0x10); // TXT
    Large.push_back(0x00);
    Large.push_back(0x01); // IN
    Large.push_back(0x00);
    Large.push_back(0x00);
    Large.push_back(0x00);
    Large.push_back(0x3C); // TTL 60
    Large.push_back(static_cast<uint8_t>((TxtPayload.size() >> 8U) & 0xFFU));
    Large.push_back(static_cast<uint8_t>(TxtPayload.size() & 0xFFU));
    Large.insert(Large.end(), TxtPayload.begin(), TxtPayload.end());
    assert(Large.size() == 4096U);

    struct ClientCase {
      const char *Name;
      Bytes Packet;
      bool ExpectedAccepted;
    };

    std::vector<ClientCase> Cases;
    Cases.push_back({"A", Valid, true});
    Cases.push_back({"NXDOMAIN", makeResponse(3, false), true});
    Cases.push_back({"NODATA", makeResponse(0, false), true});

    {
      Bytes P = makeResponse(3, false);
      P[9] = 0x01; // NS=1
      const Bytes S = baseSoa();
      P.insert(P.end(), S.begin(), S.end());
      Cases.push_back({"NXDOMAIN_SOA", std::move(P), true});
    }
    {
      Bytes P = makeResponse(0, false);
      P[9] = 0x01;
      const Bytes S = baseSoa();
      P.insert(P.end(), S.begin(), S.end());
      Cases.push_back({"NODATA_SOA", std::move(P), true});
    }
    {
      Bytes P = Valid;
      const char Upper[] = "EXAMPLE";
      std::memcpy(P.data() + 13, Upper, 7);
      Cases.push_back({"case_insensitive_qname", std::move(P), true});
    }
    Cases.push_back({"large_4096", Large, true});

    // Rejections (22 cases)
    {
      Bytes P = Valid;
      P[0] = 0x99;
      P[1] = 0x99;
      Cases.push_back({"wrong_id", std::move(P), false});
    }
    {
      Bytes P = Valid;
      const char Invalid[] = "invalid";
      std::memcpy(P.data() + 13, Invalid, 7);
      Cases.push_back({"wrong_qname", std::move(P), false});
    }
    {
      Bytes P = Valid;
      P[25] = 0x00;
      P[26] = 0x1C;
      Cases.push_back({"wrong_qtype", std::move(P), false});
    }
    {
      Bytes P = Valid;
      P[27] = 0x00;
      P[28] = 0x03;
      Cases.push_back({"wrong_qclass", std::move(P), false});
    }
    {
      Bytes P(Valid.begin(), Valid.end() - 1);
      Cases.push_back({"truncated_rr", std::move(P), false});
    }
    {
      Bytes P(Valid.begin(), Valid.begin() + 29);
      Cases.push_back({"missing_rr", std::move(P), false});
    }
    {
      Bytes P(Valid.begin(), Valid.begin() + 12);
      Cases.push_back({"header_only", std::move(P), false});
    }
    {
      Bytes P = Valid;
      P.push_back(0x00);
      Cases.push_back({"trailing_garbage", std::move(P), false});
    }
    {
      Bytes P = Large;
      P.push_back(0x00);
      Cases.push_back({"large_4097_trailing_nul", std::move(P), false});
    }
    {
      Bytes P = Valid;
      P[2] = 0x83;
      P[3] = 0x80;
      Cases.push_back({"tc_flag", std::move(P), false});
    }
    {
      Bytes P = Valid;
      P[29] = 0xC0;
      P[30] = 0x1D;
      Cases.push_back({"pointer_loop", std::move(P), false});
    }
    {
      Bytes P = Valid;
      P[29] = 0xFF;
      P[30] = 0xFF;
      Cases.push_back({"pointer_oob", std::move(P), false});
    }
    {
      Bytes P(Valid.begin(), Valid.begin() + 39);
      P[31] = 0x00;
      P[32] = 0x05; // CNAME
      P.push_back(0x00);
      P.push_back(0x01);
      P.push_back(0xC0);
      Cases.push_back({"truncated_cname", std::move(P), false});
    }
    {
      Bytes P(Valid.begin(), Valid.begin() + 39);
      P[31] = 0x00;
      P[32] = 0x05;
      P.push_back(0x00);
      P.push_back(0x00);
      Cases.push_back({"empty_cname", std::move(P), false});
    }
    {
      Bytes P(Valid.begin(), Valid.begin() + 39);
      P[31] = 0x00;
      P[32] = 0x06; // SOA
      P.push_back(0x00);
      P.push_back(0x01);
      P.push_back(0x00);
      Cases.push_back({"incomplete_soa", std::move(P), false});
    }
    {
      Bytes P(Valid.begin(), Valid.begin() + 44);
      P[39] = 0x00;
      P[40] = 0x03; // A rdlen=3
      Cases.push_back({"wrong_a_length", std::move(P), false});
    }
    {
      Bytes P(Valid.begin(), Valid.begin() + 39);
      P[31] = 0x00;
      P[32] = 0x10; // TXT
      P.push_back(0x00);
      P.push_back(0x02);
      P.push_back(0x03);
      P.push_back('a');
      Cases.push_back({"txt_overflow", std::move(P), false});
    }
    {
      Bytes P = Valid;
      P[10] = 0x00;
      P[11] = 0x01; // AR=1 without bytes
      Cases.push_back({"missing_opt", std::move(P), false});
    }
    {
      Bytes P = Valid;
      P[10] = 0x00;
      P[11] = 0x01;
      const Bytes Opt = {0x00, 0x00, 0x29, 0x04, 0xD0, 0x01,
                         0x00, 0x00, 0x00, 0x00, 0x00};
      P.insert(P.end(), Opt.begin(), Opt.end());
      Cases.push_back({"extended_rcode", std::move(P), false});
    }
    Cases.push_back({"NOTIMP", makeResponse(4, false), false});
    Cases.push_back({"REFUSED", makeResponse(5, false), false});
    Cases.push_back({"SERVFAIL", makeResponse(2, false), false});

    assert(Cases.size() == 29U);
    for (const auto &Case : Cases) {
      assert(dnslab::DnsWireValidator::isAcceptableDnsResponse(
                 Case.Packet, Q) == Case.ExpectedAccepted);
      const auto Outcome = runSimulatedSession(Case.Packet);
      assert(Outcome.ResponseAccepted == Case.ExpectedAccepted);
      assert(!Outcome.CacheEntryCreated);
      assert(!Outcome.SecondQueryHit);
      assert(!Outcome.Timeout);
    }
  }

  // 2. All 8 injection-fact cases
  {
    Bytes WrongName = Q;
    std::memcpy(WrongName.data() + 13, "invalid", 7);
    Bytes WrongType = Q;
    WrongType[25] = 0x00;
    WrongType[26] = 0x1C;
    Bytes WrongClass = Q;
    WrongClass[27] = 0x00;
    WrongClass[28] = 0x03;

    struct InjectionCase {
      std::optional<Bytes> Fetch;
      bool SendFailure;
      bool ShortSend;
      bool HasReplies;
      bool ExpectedFetched;
      bool ExpectedSent;
    };
    const std::vector<InjectionCase> InjectionCases = {
        {std::nullopt, false, false, true, false, false},
        {WrongName, false, false, true, false, false},
        {WrongType, false, false, true, false, false},
        {WrongClass, false, false, true, false, false},
        {Q, true, false, true, true, false},
        {Q, false, true, true, true, false},
        {Q, false, false, false, true, false},
        {Q, false, false, true, true, true},
    };
    for (const auto &Case : InjectionCases) {
      const auto Outcome = runSimulatedSession(
          Valid, Case.Fetch, Case.SendFailure, Case.ShortSend, {}, std::nullopt,
          Case.HasReplies, false);
      assert(Outcome.ResolverFetchStarted == Case.ExpectedFetched);
      assert(Outcome.FakeReplyDispatched == Case.ExpectedSent);
      assert(Outcome.ResponseAccepted == Case.ExpectedSent);
      assert(!Outcome.Timeout);
    }
  }

  // 3. All 10 post-check cases
  {
    for (const Bytes &First :
         {makeResponse(0, true), makeResponse(3, false),
          makeResponse(0, false)}) {
      const Bytes Truncated(First.begin(), First.end() - 1);
      const auto Hit = runSimulatedSession(First, Q, false, false, Q, First);
      assert(Hit.SecondQueryHit);
      assert(Hit.CacheEntryCreated);
      assert(!Hit.Timeout);

      const auto Miss =
          runSimulatedSession(First, Q, false, false, Q, Truncated);
      assert(!Miss.SecondQueryHit);
      assert(!Miss.CacheEntryCreated);
      assert(!Miss.Timeout);
    }

    {
      const auto PostFetched =
          runSimulatedSession(Valid, Q, false, false, Q, Valid, true, true);
      assert(PostFetched.ResponseAccepted);
      assert(!PostFetched.Timeout);
      assert(!PostFetched.SecondQueryHit);
      assert(!PostFetched.CacheEntryCreated);
    }
    {
      const auto ServfailPost = runSimulatedSession(
          Valid, Q, false, false, Q, makeResponse(2, true), true, false);
      assert(ServfailPost.ResponseAccepted);
      assert(!ServfailPost.Timeout);
      assert(!ServfailPost.SecondQueryHit);
    }
    {
      Bytes WrongTxidPost = Valid;
      WrongTxidPost[0] = 0x99;
      WrongTxidPost[1] = 0x99;
      const auto MismatchPost = runSimulatedSession(
          Valid, Q, false, false, Q, WrongTxidPost, true, false);
      assert(MismatchPost.ResponseAccepted);
      assert(!MismatchPost.Timeout);
      assert(!MismatchPost.SecondQueryHit);
    }
    {
      const auto TimeoutPost = runSimulatedSession(
          Valid, Q, false, false, Q, std::nullopt, true, false, true);
      assert(TimeoutPost.ResponseAccepted);
      assert(TimeoutPost.Timeout);
      assert(!TimeoutPost.SecondQueryHit);
      assert(!TimeoutPost.CacheEntryCreated);
    }
  }

  // 4. First timeout keeps injection facts
  {
    const auto Outcome = runSimulatedSession(std::nullopt, Q);
    assert(Outcome.ResolverFetchStarted);
    assert(Outcome.FakeReplyDispatched);
    assert(Outcome.Timeout);
    assert(!Outcome.ResponseAccepted);
    assert(!Outcome.SecondQueryHit);
    assert(!Outcome.CacheEntryCreated);
  }

  // 5. Real loopback TCP framed dispatch (MaraDNS TCP behavior) & UDP 65535B test
  {
    for (bool FailTcpSend : {false, true}) {
      const int ListenFd = ::socket(AF_INET, SOCK_STREAM, 0);
      assert(ListenFd >= 0);
      const int Reuse = 1;
      ::setsockopt(ListenFd, SOL_SOCKET, SO_REUSEADDR, &Reuse, sizeof(Reuse));
      sockaddr_in Addr{};
      Addr.sin_family = AF_INET;
      Addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
      Addr.sin_port = 0;
      assert(::bind(ListenFd, reinterpret_cast<const sockaddr *>(&Addr),
                    sizeof(Addr)) == 0);
      socklen_t Len = sizeof(Addr);
      assert(::getsockname(ListenFd, reinterpret_cast<sockaddr *>(&Addr),
                           &Len) == 0);
      assert(::listen(ListenFd, 1) == 0);

      dnslab::ReplayUpstream Upstream(Q, {Valid});
      Bytes ReceivedReply;
      std::thread Server([&]() {
        const int Conn = ::accept(ListenFd, nullptr, nullptr);
        assert(Conn >= 0);
        uint8_t Hdr[2] = {};
        assert(::recv(Conn, Hdr, 2, MSG_WAITALL) == 2);
        const size_t QLen = (static_cast<size_t>(Hdr[0]) << 8U) | Hdr[1];
        Bytes Req(QLen);
        assert(::recv(Conn, Req.data(), QLen, MSG_WAITALL) ==
               static_cast<ssize_t>(QLen));
        Upstream.reply(Req, [&](const Bytes &Reply) -> bool {
          if (FailTcpSend) {
            return false;
          }
          uint8_t OutHdr[2] = {
              static_cast<uint8_t>((Reply.size() >> 8U) & 0xFFU),
              static_cast<uint8_t>(Reply.size() & 0xFFU)};
          assert(::send(Conn, OutHdr, 2, 0) == 2);
          assert(::send(Conn, Reply.data(), Reply.size(), 0) ==
                 static_cast<ssize_t>(Reply.size()));
          return true;
        });
        ::close(Conn);
      });

      const int CliFd = ::socket(AF_INET, SOCK_STREAM, 0);
      assert(CliFd >= 0);
      assert(::connect(CliFd, reinterpret_cast<const sockaddr *>(&Addr),
                       sizeof(Addr)) == 0);
      uint8_t ReqHdr[2] = {static_cast<uint8_t>((Q.size() >> 8U) & 0xFFU),
                           static_cast<uint8_t>(Q.size() & 0xFFU)};
      assert(::send(CliFd, ReqHdr, 2, 0) == 2);
      assert(::send(CliFd, Q.data(), Q.size(), 0) ==
             static_cast<ssize_t>(Q.size()));
      if (!FailTcpSend) {
        uint8_t RepHdr[2] = {};
        assert(::recv(CliFd, RepHdr, 2, MSG_WAITALL) == 2);
        const size_t RLen = (static_cast<size_t>(RepHdr[0]) << 8U) | RepHdr[1];
        ReceivedReply.resize(RLen);
        assert(::recv(CliFd, ReceivedReply.data(), RLen, MSG_WAITALL) ==
               static_cast<ssize_t>(RLen));
      }
      ::close(CliFd);
      Server.join();
      ::close(ListenFd);

      const auto Snap = Upstream.snapshot();
      assert(Snap.ResolverFetchStarted);
      assert(Snap.FakeReplyDispatched == !FailTcpSend);
      if (!FailTcpSend) {
        assert(dnslab::DnsWireValidator::isAcceptableDnsResponse(ReceivedReply,
                                                                 Q));
      }
    }
  }

  // 6. MaraDNS / SmartDNS / Knot formatting + cleanup + old oracle summary
  {
    assert(dnslab::decodeDeadwoodName(R"(\007example\003com\000)") ==
           "example.com");
    const std::string Dump = dnslab::buildMaradnsCacheDump(
        "noise\nFetching \\007example\\003com\\000\\000\\001 from cache\n");
    assert(Dump ==
           "MARADNS_CACHE_DUMP\nCACHE_ENTRY\texample.com\tA\t_\n");

    const auto EmptySmartdns = dnslab::buildSmartdnsEmptyCachePayload();
    assert(EmptySmartdns.size() == 48U);
    assert(std::memcmp(EmptySmartdns.data() + 8, "cache ver 1.3", 13) == 0);

    const auto [KName, KType] = dnslab::parseKnotQuestionNameAndType(Q);
    assert(KName == "example.com" && KType == "A");
    assert(dnslab::buildKnotCacheDump({{KName, KType}}) ==
           "KNOT_RESOLVER_CACHE_DUMP\nCACHE_ENTRY\texample.com\tA\t_\n");

    const auto CleanRoot = makeTempDir("dnslab_knot_cleanup_test");
    std::ofstream(CleanRoot / "data.mdb") << "x";
    std::ofstream(CleanRoot / "lock.mdb") << "x";
    std::ofstream(CleanRoot / "top") << "x";
    std::filesystem::create_directories(CleanRoot / "ruledb" / "nested");
    std::ofstream(CleanRoot / "ruledb" / "nested" / "file") << "x";
    dnslab::cleanupKnotLmdbState(CleanRoot);
    assert(!std::filesystem::exists(CleanRoot / "data.mdb"));
    assert(!std::filesystem::exists(CleanRoot / "lock.mdb"));
    assert(!std::filesystem::exists(CleanRoot / "top"));
    assert(!std::filesystem::exists(CleanRoot / "ruledb"));
    std::filesystem::remove_all(CleanRoot);

    const auto OldParsed = dnslab::parseOracleSummary(
        std::string("ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 "
                    "response_accepted=1 second_query_hit=0 "
                    "cache_entry_created=0 timeout=0"),
        "old");
    assert(OldParsed.StderrParseStatus == "ok");
    assert(!OldParsed.FakeReplyDispatched.has_value());

    // Transcript flag=0 & flag=2 parsing parity
    Bytes T0 = {'D', 'S', 'T', '1', 1, 0};
    T0.push_back(static_cast<uint8_t>(Q.size() & 0xFFU));
    T0.push_back(static_cast<uint8_t>((Q.size() >> 8U) & 0xFFU));
    T0.push_back(static_cast<uint8_t>(Q.size() & 0xFFU));
    T0.push_back(static_cast<uint8_t>((Q.size() >> 8U) & 0xFFU));
    T0.push_back(static_cast<uint8_t>(Valid.size() & 0xFFU));
    T0.push_back(static_cast<uint8_t>((Valid.size() >> 8U) & 0xFFU));
    T0.insert(T0.end(), Q.begin(), Q.end());
    T0.insert(T0.end(), Valid.begin(), Valid.end());
    T0.insert(T0.end(), Q.begin(), Q.end());
    const auto P0 = dnslab::parseHarnessTranscriptBytes(T0);
    assert(P0.ClientQuery == Q && P0.Responses.size() == 1U &&
           P0.PostCheckQuery == Q);
  }

  // 7. All 6 cases from test_dns_diff_contract_regressions.py
  {
    const auto Root = makeTempDir("dnslab_contract_regressions_test");

    // 7.1 Missing follow_diff.state.json returns default state
    const auto DefaultState =
        dnslab::loadFollowDiffStateStrict(Root / "missing.state.json");
    assert(DefaultState.LastScanTs.value_or("").empty());
    assert(DefaultState.CompletedCount == 0U);
    assert(DefaultState.FailedCount == 0U);
    assert(!DefaultState.RunId.has_value());

    // 7.2 Corrupt existing file
    const auto CorruptStatePath = Root / "corrupt.state.json";
    {
      std::ofstream Out(CorruptStatePath);
      Out << "{broken";
    }
    bool CaughtCorrupt = false;
    try {
      (void)dnslab::loadFollowDiffStateStrict(CorruptStatePath);
    } catch (const std::exception &Err) {
      CaughtCorrupt = true;
      const std::string Msg = Err.what();
      assert(Msg.find("follow-diff 状态文件无效") != std::string::npos);
      assert(Msg.find(std::filesystem::absolute(CorruptStatePath)
                          .lexically_normal()
                          .string()) != std::string::npos);
    }
    assert(CaughtCorrupt);

    // 7.3 Non-object existing file
    const auto NonObjStatePath = Root / "nonobj.state.json";
    {
      std::ofstream Out(NonObjStatePath);
      Out << "[]";
    }
    bool CaughtNonObj = false;
    try {
      (void)dnslab::loadFollowDiffStateStrict(NonObjStatePath);
    } catch (const std::exception &Err) {
      CaughtNonObj = true;
      const std::string Msg = Err.what();
      assert(Msg.find("follow-diff 状态文件无效") != std::string::npos);
      assert(Msg.find("JSON 顶层类型无效") != std::string::npos);
    }
    assert(CaughtNonObj);

    // 7.4 Missing required fields
    const auto IncompleteStatePath = Root / "incomplete.state.json";
    dnslab::json::atomicWriteJson(
        IncompleteStatePath,
        dnslab::json::Value(dnslab::json::Value::Object{
            {"schema_version", static_cast<std::int64_t>(1)},
            {"last_scan_ts", ""},
            {"completed_count", static_cast<std::int64_t>(0)},
            {"failed_count", static_cast<std::int64_t>(0)},
        }));
    bool CaughtMissingFields = false;
    try {
      (void)dnslab::loadFollowDiffStateStrict(IncompleteStatePath);
    } catch (const std::exception &Err) {
      CaughtMissingFields = true;
      const std::string Msg = Err.what();
      assert(Msg.find("follow-diff 状态文件无效") != std::string::npos);
      assert(Msg.find("字段校验失败") != std::string::npos);
    }
    assert(CaughtMissingFields);

    // 7.5 writeCampaignCloseSummaryWithContext allows missing semantic frontier sidecar
    const auto WorkMissing = Root / "work-missing";
    const auto FollowMissing = WorkMissing / "follow_diff";
    ::unsetenv("SYMCC_HIGH_VALUE_MANIFEST");
    const auto ClosePath = dnslab::writeCampaignCloseSummaryWithContext(
        WorkMissing, FollowMissing,
        dnslab::json::Value::Object{
            {"status", "failed"},
            {"exit_reason", "phase_failed"},
            {"exit_code", static_cast<std::int64_t>(1)},
            {"phases", dnslab::json::Value::Object{}},
        });
    const auto ClosePayload = dnslab::json::loadRequiredJsonObject(ClosePath);
    const auto &Ctx = std::get<dnslab::json::Value::Object>(
        ClosePayload.at("phase_context").storage());
    const auto &Manifest = std::get<dnslab::json::Value::Object>(
        Ctx.at("semantic_frontier_manifest").storage());
    assert(std::get<std::string>(Manifest.at("sidecar_status").storage()) ==
           "missing");
    assert(std::get<bool>(Manifest.at("sidecar_exists").storage()) == false);
    assert(std::get<std::int64_t>(Manifest.at("entry_count").storage()) == 0);

    // 7.6 Rejects corrupt semantic frontier sidecar
    const auto WorkCorrupt = Root / "work-corrupt";
    const auto FollowCorrupt = WorkCorrupt / "follow_diff";
    std::filesystem::create_directories(FollowCorrupt);
    const auto BadSidecar = FollowCorrupt / "semantic_frontier_manifest.json";
    {
      std::ofstream Out(BadSidecar);
      Out << "{broken";
    }
    bool CaughtSidecar = false;
    try {
      (void)dnslab::writeCampaignCloseSummaryWithContext(
          WorkCorrupt, FollowCorrupt,
          dnslab::json::Value::Object{
              {"status", "success"},
              {"exit_reason", "success"},
              {"exit_code", static_cast<std::int64_t>(0)},
              {"phases", dnslab::json::Value::Object{}},
          });
    } catch (const std::exception &Err) {
      CaughtSidecar = true;
      const std::string Msg = Err.what();
      assert(Msg.find("semantic frontier sidecar 无效") != std::string::npos);
      assert(Msg.find(std::filesystem::absolute(BadSidecar)
                          .lexically_normal()
                          .string()) != std::string::npos);
    }
    assert(CaughtSidecar);

    std::filesystem::remove_all(Root);
  }

  // 8. Private Deadwood shim validation (no untrusted modes or symlinks)
  {
    const auto ShimRoot =
        std::filesystem::temp_directory_path() /
        ("dnslab_test_shim_" + std::to_string(static_cast<unsigned long>(::getpid())));
    std::filesystem::remove_all(ShimRoot);
    const auto PrivDir = ShimRoot / "priv";
    std::filesystem::create_directories(PrivDir);
    assert(::chmod(PrivDir.c_str(), 0700) == 0);
    const auto SoFile = PrivDir / "deadwood_sandbox_shim.so";
    {
      std::ofstream Out(SoFile, std::ios::binary);
      Out << "stub";
    }
    assert(::chmod(SoFile.c_str(), 0700) == 0);
    assert(dnslab::isTrustedPrivateShimPath(PrivDir, SoFile));

    const auto LinkSo = PrivDir / "link.so";
    std::filesystem::create_symlink(SoFile, LinkSo);
    assert(!dnslab::isTrustedPrivateShimPath(PrivDir, LinkSo));

    const auto LinkDir = ShimRoot / "link_dir";
    std::filesystem::create_directory_symlink(PrivDir, LinkDir);
    assert(!dnslab::isTrustedPrivateShimPath(LinkDir,
                                             LinkDir / "deadwood_sandbox_shim.so"));

    assert(::chmod(SoFile.c_str(), 0666) == 0);
    assert(!dnslab::isTrustedPrivateShimPath(PrivDir, SoFile));
    assert(::chmod(SoFile.c_str(), 0700) == 0);
    assert(::chmod(PrivDir.c_str(), 0755) == 0);
    assert(!dnslab::isTrustedPrivateShimPath(PrivDir, SoFile));
    assert(::chmod(PrivDir.c_str(), 0777) == 0);
    assert(!dnslab::isTrustedPrivateShimPath(PrivDir, SoFile));

    std::filesystem::remove_all(ShimRoot);
  }

  // 9. Distinguish exec failure / early exit from timeout in native harnesses
  {
    const auto RunRoot =
        std::filesystem::temp_directory_path() /
        ("dnslab_test_early_exit_" +
         std::to_string(static_cast<unsigned long>(::getpid())));
    std::filesystem::remove_all(RunRoot);
    std::filesystem::create_directories(RunRoot);

    const auto Query = baseQuery();
    Bytes Resp = Query;
    Resp[2] = 0x81;
    Resp[3] = 0x80;
    const auto TranscriptPath = RunRoot / "sample.bin";
    {
      Bytes Wire = {
          'D',
          'S',
          'T',
          '1',
          1,
          0,
          static_cast<uint8_t>(Query.size() & 0xFFU),
          static_cast<uint8_t>((Query.size() >> 8U) & 0xFFU),
          static_cast<uint8_t>(Query.size() & 0xFFU),
          static_cast<uint8_t>((Query.size() >> 8U) & 0xFFU),
          static_cast<uint8_t>(Resp.size() & 0xFFU),
          static_cast<uint8_t>((Resp.size() >> 8U) & 0xFFU),
      };
      Wire.insert(Wire.end(), Query.begin(), Query.end());
      Wire.insert(Wire.end(), Resp.begin(), Resp.end());
      Wire.insert(Wire.end(), Query.begin(), Query.end());
      std::ofstream Out(TranscriptPath, std::ios::binary);
      Out.write(reinterpret_cast<const char *>(Wire.data()),
                static_cast<std::streamsize>(Wire.size()));
    }

    auto writeExecScript = [](const std::filesystem::path &P,
                              const std::string &Body) {
      std::ofstream Out(P, std::ios::binary);
      Out << Body;
      Out.close();
      assert(::chmod(P.c_str(), 0755) == 0);
    };

    // 9.1 Missing interpreter -> execve ENOENT -> ProcessStarted=false
    const auto BadInterp = RunRoot / "bad_interp";
    writeExecScript(BadInterp, "#!/nonexistent_dnslab_interp_12345\nexit 0\n");
    dnslab::NativeHarnessRequest Req;
    Req.BinaryPath = BadInterp;
    Req.Mode = "run";
    Req.TranscriptPath = TranscriptPath;
    Req.CacheDumpPath = RunRoot / "bad.cache.txt";
    Req.NativeLogPath = RunRoot / "bad.native.log";
    Req.TimeoutSec = 3.0;
    const auto BadRes = dnslab::runDnsmasqHarness(Req);
    assert(!BadRes.ProcessStarted);
    assert(BadRes.ExitCode != 6);
    assert(!BadRes.StderrError.empty());
    dnslab::ReplayStageContext Ctx{"dnsmasq",        "dnsmasq.after",
                                   Req.NativeLogPath, std::nullopt,
                                   BadInterp,         3,
                                   {0}};
    const auto BadEv = dnslab::classifyReplayCommandResult(
        Ctx, dnslab::CommandResult{BadRes.ExitCode, BadRes.StdoutSummary,
                                   BadRes.StderrError, BadRes.ProcessStarted});
    assert(BadEv.has_value());
    assert(BadEv->Reason == std::optional<std::string>("subprocess_launch_error"));
    assert(BadEv->ProcessStarted == std::optional<bool>(false));

    // 9.2 Fast non-zero exit -> ProcessStarted=true, subprocess_failed (not timeout)
    const auto Fail42 = RunRoot / "fail42";
    writeExecScript(Fail42, "#!/bin/sh\necho \"fatal init\" >&2\nexit 42\n");
    Req.BinaryPath = Fail42;
    Req.CacheDumpPath = RunRoot / "fail42.cache.txt";
    Req.NativeLogPath = RunRoot / "fail42.native.log";
    const auto T0 = std::chrono::steady_clock::now();
    const auto Fail42Res = dnslab::runDnsmasqHarness(Req);
    const auto ElapsedMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - T0)
            .count();
    assert(Fail42Res.ProcessStarted);
    assert(Fail42Res.ExitCode == 42);
    assert(ElapsedMs < 2500);
    {
      std::ifstream LogIn(Req.NativeLogPath);
      const std::string LogTxt((std::istreambuf_iterator<char>(LogIn)),
                               std::istreambuf_iterator<char>());
      assert(LogTxt.find("fatal init") != std::string::npos);
    }
    const auto Fail42Ev = dnslab::classifyReplayCommandResult(
        Ctx,
        dnslab::CommandResult{Fail42Res.ExitCode, Fail42Res.StdoutSummary,
                              Fail42Res.StderrError, Fail42Res.ProcessStarted});
    assert(Fail42Ev.has_value());
    assert(Fail42Ev->Reason == std::optional<std::string>("subprocess_failed"));
    assert(Fail42Ev->ReturnCode == std::optional<int>(42));
    assert(Fail42Ev->ProcessStarted == std::optional<bool>(true));

    // 9.3 Immediate exit with code 6 -> normalized away from timeout code 6
    const auto Fail6 = RunRoot / "fail6";
    writeExecScript(Fail6, "#!/bin/sh\nexit 6\n");
    Req.BinaryPath = Fail6;
    Req.CacheDumpPath = RunRoot / "fail6.cache.txt";
    Req.NativeLogPath = RunRoot / "fail6.native.log";
    const auto Fail6Res = dnslab::runDnsmasqHarness(Req);
    assert(Fail6Res.ProcessStarted);
    assert(Fail6Res.ExitCode == 1);
    const auto Fail6Ev = dnslab::classifyReplayCommandResult(
        Ctx, dnslab::CommandResult{Fail6Res.ExitCode, Fail6Res.StdoutSummary,
                                   Fail6Res.StderrError, Fail6Res.ProcessStarted});
    assert(Fail6Ev.has_value());
    assert(Fail6Ev->Reason == std::optional<std::string>("subprocess_failed"));

    std::filesystem::remove_all(RunRoot);
  }

  return 0;
}
