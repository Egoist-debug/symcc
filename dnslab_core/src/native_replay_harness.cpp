#include "dnslab_core/native_replay_harness.hpp"

#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/process.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace dnslab {

namespace {

constexpr size_t kMaxDnsUdpPacketBytes = 65535;
constexpr uint16_t kRrTypeA = 1;
constexpr uint16_t kRrTypeNs = 2;
constexpr uint16_t kRrTypeCname = 5;
constexpr uint16_t kRrTypeSoa = 6;
constexpr uint16_t kRrTypePtr = 12;
constexpr uint16_t kRrTypeMx = 15;
constexpr uint16_t kRrTypeTxt = 16;
constexpr uint16_t kRrTypeAaaa = 28;
constexpr uint16_t kRrTypeSrv = 33;
constexpr uint16_t kRrTypeDname = 39;
constexpr uint16_t kRrTypeOpt = 41;

uint16_t readU16Le(const std::vector<uint8_t> &Data, size_t Offset) {
  return static_cast<uint16_t>(Data[Offset]) |
         (static_cast<uint16_t>(Data[Offset + 1]) << 8U);
}

uint16_t readU16Be(const std::vector<uint8_t> &Data, size_t Offset) {
  return (static_cast<uint16_t>(Data[Offset]) << 8U) |
         static_cast<uint16_t>(Data[Offset + 1]);
}

uint32_t readU32Be(const std::vector<uint8_t> &Data, size_t Offset) {
  return (static_cast<uint32_t>(Data[Offset]) << 24U) |
         (static_cast<uint32_t>(Data[Offset + 1]) << 16U) |
         (static_cast<uint32_t>(Data[Offset + 2]) << 8U) |
         static_cast<uint32_t>(Data[Offset + 3]);
}

std::vector<uint8_t> readBinaryFile(const std::filesystem::path &Path) {
  std::ifstream Input(Path, std::ios::binary);
  if (!Input) {
    throw std::runtime_error("无法读取文件: " + Path.string());
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(Input)),
                              std::istreambuf_iterator<char>());
}

void writeBinaryFile(const std::filesystem::path &Path,
                     const std::vector<uint8_t> &Bytes) {
  if (!Path.parent_path().empty()) {
    std::filesystem::create_directories(Path.parent_path());
  }
  std::ofstream Output(Path, std::ios::binary | std::ios::trunc);
  if (!Output) {
    throw std::runtime_error("无法写入二进制文件: " + Path.string());
  }
  Output.write(reinterpret_cast<const char *>(Bytes.data()),
               static_cast<std::streamsize>(Bytes.size()));
  Output.flush();
  if (!Output) {
    throw std::runtime_error("写入二进制文件失败: " + Path.string());
  }
}

class ScopedFd {
public:
  ScopedFd() = default;
  explicit ScopedFd(int Fd) : Fd_(Fd) {}
  ~ScopedFd() { reset(); }

  ScopedFd(const ScopedFd &) = delete;
  ScopedFd &operator=(const ScopedFd &) = delete;

  ScopedFd(ScopedFd &&Other) noexcept : Fd_(Other.Fd_) { Other.Fd_ = -1; }
  ScopedFd &operator=(ScopedFd &&Other) noexcept {
    if (this != &Other) {
      reset();
      Fd_ = Other.Fd_;
      Other.Fd_ = -1;
    }
    return *this;
  }

  int get() const { return Fd_; }
  bool valid() const { return Fd_ >= 0; }

  void reset(int NewFd = -1) {
    if (Fd_ >= 0) {
      ::close(Fd_);
    }
    Fd_ = NewFd;
  }

private:
  int Fd_ = -1;
};

int createLoopbackUdpSocket(uint16_t Port, uint16_t *BoundPort = nullptr) {
  const int Fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (Fd < 0) {
    throw std::runtime_error("创建 UDP socket 失败: " +
                             std::string(std::strerror(errno)));
  }
  sockaddr_in Addr{};
  Addr.sin_family = AF_INET;
  Addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
  Addr.sin_port = ::htons(Port);
  if (::bind(Fd, reinterpret_cast<const sockaddr *>(&Addr), sizeof(Addr)) !=
      0) {
    const int Saved = errno;
    ::close(Fd);
    throw std::runtime_error("绑定 UDP 端口失败: " +
                             std::string(std::strerror(Saved)));
  }
  if (BoundPort != nullptr) {
    sockaddr_in Actual{};
    socklen_t Len = sizeof(Actual);
    if (::getsockname(Fd, reinterpret_cast<sockaddr *>(&Actual), &Len) != 0) {
      const int Saved = errno;
      ::close(Fd);
      throw std::runtime_error("读取 UDP 绑定端口失败: " +
                               std::string(std::strerror(Saved)));
    }
    *BoundPort = ::ntohs(Actual.sin_port);
  }
  return Fd;
}

uint16_t chooseEphemeralLoopbackPort() {
  uint16_t Port = 0;
  ScopedFd Sock(createLoopbackUdpSocket(0, &Port));
  return Port;
}

int createLoopbackTcpListener(uint16_t Port) {
  const int Fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (Fd < 0) {
    throw std::runtime_error("创建 TCP socket 失败: " +
                             std::string(std::strerror(errno)));
  }
  const int Reuse = 1;
  ::setsockopt(Fd, SOL_SOCKET, SO_REUSEADDR, &Reuse, sizeof(Reuse));
  sockaddr_in Addr{};
  Addr.sin_family = AF_INET;
  Addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
  Addr.sin_port = ::htons(Port);
  if (::bind(Fd, reinterpret_cast<const sockaddr *>(&Addr), sizeof(Addr)) !=
      0) {
    const int Saved = errno;
    ::close(Fd);
    throw std::runtime_error("绑定 TCP 端口失败: " +
                             std::string(std::strerror(Saved)));
  }
  if (::listen(Fd, 4) != 0) {
    const int Saved = errno;
    ::close(Fd);
    throw std::runtime_error("监听 TCP 端口失败: " +
                             std::string(std::strerror(Saved)));
  }
  return Fd;
}

void setSocketRecvTimeout(int Fd, double TimeoutSec) {
  const double Clamped = std::max(0.01, TimeoutSec);
  const auto WholeSec = static_cast<long>(Clamped);
  const auto MicroSec = static_cast<long>((Clamped - WholeSec) * 1000000.0);
  timeval Tv{};
  Tv.tv_sec = WholeSec;
  Tv.tv_usec = MicroSec;
  ::setsockopt(Fd, SOL_SOCKET, SO_RCVTIMEO, &Tv, sizeof(Tv));
}

bool sendAllTcp(int Fd, const uint8_t *Data, size_t Size) {
  size_t Sent = 0;
  while (Sent < Size) {
    const ssize_t Chunk =
        ::send(Fd, Data + Sent, Size - Sent, MSG_NOSIGNAL);
    if (Chunk <= 0) {
      if (Chunk < 0 && errno == EINTR) {
        continue;
      }
      return false;
    }
    Sent += static_cast<size_t>(Chunk);
  }
  return true;
}

bool recvExactTcp(int Fd, uint8_t *Data, size_t Size) {
  size_t ReadTotal = 0;
  while (ReadTotal < Size) {
    const ssize_t Chunk = ::recv(Fd, Data + ReadTotal, Size - ReadTotal, 0);
    if (Chunk <= 0) {
      if (Chunk < 0 && errno == EINTR) {
        continue;
      }
      return false;
    }
    ReadTotal += static_cast<size_t>(Chunk);
  }
  return true;
}

std::optional<std::vector<uint8_t>>
udpClientSendAndRecv(int CliFd, uint16_t ListenPort,
                     const std::vector<uint8_t> &Query, double TimeoutSec,
                     const std::function<bool()> &AbortCheck = {}) {
  sockaddr_in Dest{};
  Dest.sin_family = AF_INET;
  Dest.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
  Dest.sin_port = ::htons(ListenPort);
  const ssize_t Sent = ::sendto(CliFd, Query.data(), Query.size(), 0,
                                reinterpret_cast<const sockaddr *>(&Dest),
                                sizeof(Dest));
  if (Sent != static_cast<ssize_t>(Query.size())) {
    throw std::runtime_error("客户端 UDP sendto 失败");
  }

  const auto Deadline =
      std::chrono::steady_clock::now() +
      std::chrono::duration_cast<std::chrono::steady_clock::duration>(
          std::chrono::duration<double>(std::max(0.01, TimeoutSec)));
  pollfd Pfd{};
  Pfd.fd = CliFd;
  Pfd.events = POLLIN;
  while (true) {
    if (AbortCheck && AbortCheck()) {
      return std::nullopt;
    }
    const auto Now = std::chrono::steady_clock::now();
    if (Now >= Deadline) {
      return std::nullopt;
    }
    const auto RemainingMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(Deadline - Now)
            .count();
    const int SliceMs = static_cast<int>(
        std::max<long long>(1, std::min<long long>(50, RemainingMs)));
    const int Ready = ::poll(&Pfd, 1, SliceMs);
    if (Ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      throw std::runtime_error("客户端 UDP poll 失败");
    }
    if (Ready == 0) {
      continue;
    }
    std::vector<uint8_t> Buffer(kMaxDnsUdpPacketBytes);
    const ssize_t Received =
        ::recvfrom(CliFd, Buffer.data(), Buffer.size(), 0, nullptr, nullptr);
    if (Received < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      throw std::runtime_error("客户端 UDP recvfrom 失败");
    }
    Buffer.resize(static_cast<size_t>(Received));
    return Buffer;
  }
}

class UdpUpstreamServer {
public:
  UdpUpstreamServer(uint16_t Port, ReplayUpstream &Upstream)
      : Sock_(createLoopbackUdpSocket(Port)), Upstream_(Upstream) {
    Thread_ = std::thread([this] { run(); });
  }

  ~UdpUpstreamServer() { stop(); }

  UdpUpstreamServer(const UdpUpstreamServer &) = delete;
  UdpUpstreamServer &operator=(const UdpUpstreamServer &) = delete;

  void stop() {
    if (Stopped_.exchange(true)) {
      return;
    }
    ::shutdown(Sock_.get(), SHUT_RDWR);
    if (Thread_.joinable()) {
      Thread_.join();
    }
    Sock_.reset();
  }

private:
  void run() {
    std::vector<uint8_t> Buffer(kMaxDnsUdpPacketBytes);
    while (!Stopped_.load()) {
      const int Fd = Sock_.get();
      if (Fd < 0) {
        break;
      }
      pollfd Pfd{};
      Pfd.fd = Fd;
      Pfd.events = POLLIN;
      const int Ready = ::poll(&Pfd, 1, 50);
      if (Ready <= 0) {
        continue;
      }
      sockaddr_in Peer{};
      socklen_t PeerLen = sizeof(Peer);
      const ssize_t Received = ::recvfrom(
          Fd, Buffer.data(), Buffer.size(), 0,
          reinterpret_cast<sockaddr *>(&Peer), &PeerLen);
      if (Received < 0) {
        if (Stopped_.load() || errno == EBADF) {
          break;
        }
        continue;
      }
      std::vector<uint8_t> Packet(Buffer.begin(), Buffer.begin() + Received);
      Upstream_.reply(Packet, [Fd, &Peer, PeerLen](const std::vector<uint8_t> &Reply) {
        const ssize_t Sent =
            ::sendto(Fd, Reply.data(), Reply.size(), 0,
                     reinterpret_cast<const sockaddr *>(&Peer), PeerLen);
        return Sent >= 0 && static_cast<size_t>(Sent) == Reply.size();
      });
    }
  }

  ScopedFd Sock_;
  ReplayUpstream &Upstream_;
  std::atomic<bool> Stopped_{false};
  std::thread Thread_;
};

class TcpUpstreamServer {
public:
  TcpUpstreamServer(uint16_t Port, double ClientTimeoutSec,
                    ReplayUpstream &Upstream)
      : ListenSock_(createLoopbackTcpListener(Port)),
        ClientTimeoutSec_(ClientTimeoutSec), Upstream_(Upstream) {
    Thread_ = std::thread([this] { run(); });
  }

  ~TcpUpstreamServer() { stop(); }

  TcpUpstreamServer(const TcpUpstreamServer &) = delete;
  TcpUpstreamServer &operator=(const TcpUpstreamServer &) = delete;

  void stop() {
    if (Stopped_.exchange(true)) {
      return;
    }
    ::shutdown(ListenSock_.get(), SHUT_RDWR);
    if (Thread_.joinable()) {
      Thread_.join();
    }
    ListenSock_.reset();
  }

private:
  void run() {
    while (!Stopped_.load()) {
      const int ListenFd = ListenSock_.get();
      if (ListenFd < 0) {
        break;
      }
      pollfd Pfd{};
      Pfd.fd = ListenFd;
      Pfd.events = POLLIN;
      const int Ready = ::poll(&Pfd, 1, 50);
      if (Ready <= 0) {
        continue;
      }
      ScopedFd Conn(::accept(ListenFd, nullptr, nullptr));
      if (!Conn.valid()) {
        if (Stopped_.load() || errno == EBADF) {
          break;
        }
        continue;
      }
      setSocketRecvTimeout(Conn.get(), ClientTimeoutSec_);
      uint8_t Header[2] = {};
      if (!recvExactTcp(Conn.get(), Header, 2)) {
        continue;
      }
      const size_t Length =
          (static_cast<size_t>(Header[0]) << 8U) |
          static_cast<size_t>(Header[1]);
      std::vector<uint8_t> Packet(Length);
      if (Length > 0 && !recvExactTcp(Conn.get(), Packet.data(), Length)) {
        continue;
      }
      Upstream_.reply(Packet, [&Conn](const std::vector<uint8_t> &Reply) {
        std::vector<uint8_t> Framed;
        Framed.reserve(2 + Reply.size());
        Framed.push_back(static_cast<uint8_t>((Reply.size() >> 8U) & 0xFFU));
        Framed.push_back(static_cast<uint8_t>(Reply.size() & 0xFFU));
        Framed.insert(Framed.end(), Reply.begin(), Reply.end());
        return sendAllTcp(Conn.get(), Framed.data(), Framed.size());
      });
    }
  }

  ScopedFd ListenSock_;
  double ClientTimeoutSec_ = 5.0;
  ReplayUpstream &Upstream_;
  std::atomic<bool> Stopped_{false};
  std::thread Thread_;
};

int decodeWaitStatus(int Status) {
  if (WIFEXITED(Status)) {
    return WEXITSTATUS(Status);
  }
  if (WIFSIGNALED(Status)) {
    return 128 + WTERMSIG(Status);
  }
  return 1;
}

int normalizeEarlyExitCode(int ChildExitCode) {
  // 避免将子进程意外退出码 (0 或 6/124/137) 误分类为成功或超时。
  if (ChildExitCode == 0 || ChildExitCode == 6 || ChildExitCode == 124 ||
      ChildExitCode == 137) {
    return 1;
  }
  return ChildExitCode;
}

class ScopedChildProcess {
public:
  enum class StdioMode {
    DevNullStdoutPipeStderr,
    MergeStdoutStderrToPipe,
  };

  ScopedChildProcess() = default;
  ~ScopedChildProcess() { terminateAndWait(); }

  ScopedChildProcess(const ScopedChildProcess &) = delete;
  ScopedChildProcess &operator=(const ScopedChildProcess &) = delete;

  bool start(const std::vector<std::string> &Args,
             const std::optional<std::filesystem::path> &WorkingDirectory,
             const std::map<std::string, std::string> &EnvOverrides,
             StdioMode Mode) {
    if (Args.empty()) {
      throw std::invalid_argument("子进程参数列表不能为空");
    }
    int PipeFds[2] = {-1, -1};
    if (::pipe2(PipeFds, O_CLOEXEC) != 0) {
      throw std::runtime_error("创建子进程输出管道失败");
    }
    ScopedFd ReadEnd(PipeFds[0]);
    ScopedFd WriteEnd(PipeFds[1]);

    int ExecPipeFds[2] = {-1, -1};
    if (::pipe2(ExecPipeFds, O_CLOEXEC) != 0) {
      throw std::runtime_error("创建子进程 exec 状态管道失败");
    }
    ScopedFd ExecReadEnd(ExecPipeFds[0]);
    ScopedFd ExecWriteEnd(ExecPipeFds[1]);

    std::vector<char *> Argv;
    Argv.reserve(Args.size() + 1);
    for (const auto &Arg : Args) {
      Argv.push_back(const_cast<char *>(Arg.c_str()));
    }
    Argv.push_back(nullptr);

    const pid_t ChildPid = ::fork();
    if (ChildPid < 0) {
      throw std::runtime_error("fork 子进程失败");
    }
    if (ChildPid == 0) {
      ReadEnd.reset();
      ExecReadEnd.reset();
      auto reportExecErrAndExit = [&](int ErrCode) -> void {
        const ssize_t Written =
            ::write(ExecWriteEnd.get(), &ErrCode, sizeof(ErrCode));
        (void)Written;
        ExecWriteEnd.reset();
        ::_exit(127);
      };
      const int DevNull = ::open("/dev/null", O_RDWR);
      if (DevNull >= 0) {
        ::dup2(DevNull, STDIN_FILENO);
        if (Mode == StdioMode::DevNullStdoutPipeStderr) {
          ::dup2(DevNull, STDOUT_FILENO);
        }
        if (DevNull > STDERR_FILENO) {
          ::close(DevNull);
        }
      }
      if (Mode == StdioMode::MergeStdoutStderrToPipe) {
        ::dup2(WriteEnd.get(), STDOUT_FILENO);
      }
      ::dup2(WriteEnd.get(), STDERR_FILENO);
      WriteEnd.reset();

      if (WorkingDirectory.has_value()) {
        if (::chdir(WorkingDirectory->c_str()) != 0) {
          reportExecErrAndExit(errno);
        }
      }
      for (const auto &[Key, Value] : EnvOverrides) {
        ::setenv(Key.c_str(), Value.c_str(), 1);
      }
      ::execvp(Argv[0], Argv.data());
      reportExecErrAndExit(errno);
    }

    WriteEnd.reset();
    ExecWriteEnd.reset();

    int ExecErr = 0;
    size_t ErrBytesRead = 0;
    char *ErrBuf = reinterpret_cast<char *>(&ExecErr);
    while (ErrBytesRead < sizeof(ExecErr)) {
      const ssize_t Count = ::read(ExecReadEnd.get(), ErrBuf + ErrBytesRead,
                                   sizeof(ExecErr) - ErrBytesRead);
      if (Count > 0) {
        ErrBytesRead += static_cast<size_t>(Count);
        continue;
      }
      if (Count < 0 && errno == EINTR) {
        continue;
      }
      break;
    }
    ExecReadEnd.reset();

    if (ErrBytesRead > 0) {
      int Status = 0;
      while (::waitpid(ChildPid, &Status, 0) < 0 && errno == EINTR) {
      }
      ReadEnd.reset();
      Started_ = false;
      Reaped_ = true;
      ExitCode_ = 127;
      Pid_ = -1;
      StartErrorMessage_ = (ErrBytesRead == sizeof(ExecErr) && ExecErr != 0)
                               ? std::strerror(ExecErr)
                               : "execve 失败";
      return false;
    }

    StartErrorMessage_.clear();
    Started_ = true;
    Reaped_ = false;
    ExitCode_ = 0;
    Pid_ = ChildPid;
    PipeRead_ = std::move(ReadEnd);
    ReaderThread_ = std::thread([this] {
      std::array<char, 4096> Buf{};
      while (true) {
        const ssize_t Count =
            ::read(PipeRead_.get(), Buf.data(), Buf.size());
        if (Count > 0) {
          std::lock_guard<std::mutex> Lock(LogMutex_);
          CapturedLog_.append(Buf.data(), static_cast<size_t>(Count));
          continue;
        }
        if (Count < 0 && errno == EINTR) {
          continue;
        }
        break;
      }
      PipeRead_.reset();
    });
    return true;
  }

  bool hasExitedEarly(int *ExitCodeOut = nullptr) {
    if (!Started_) {
      if (ExitCodeOut != nullptr) {
        *ExitCodeOut = ExitCode_;
      }
      return true;
    }
    if (Reaped_) {
      if (ExitCodeOut != nullptr) {
        *ExitCodeOut = ExitCode_;
      }
      return true;
    }
    int Status = 0;
    const pid_t Ret = ::waitpid(Pid_, &Status, WNOHANG);
    if (Ret == Pid_) {
      Reaped_ = true;
      ExitCode_ = decodeWaitStatus(Status);
      if (ExitCodeOut != nullptr) {
        *ExitCodeOut = ExitCode_;
      }
      return true;
    }
    if (Ret < 0 && errno == ECHILD) {
      Reaped_ = true;
      ExitCode_ = 1;
      if (ExitCodeOut != nullptr) {
        *ExitCodeOut = ExitCode_;
      }
      return true;
    }
    return false;
  }

  bool waitForStartupOrEarlyExit(std::chrono::milliseconds Duration) {
    const auto Deadline = std::chrono::steady_clock::now() + Duration;
    while (std::chrono::steady_clock::now() < Deadline) {
      if (hasExitedEarly()) {
        return false;
      }
      const auto Remaining =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              Deadline - std::chrono::steady_clock::now());
      if (Remaining <= std::chrono::milliseconds(0)) {
        break;
      }
      std::this_thread::sleep_for(
          std::min(std::chrono::milliseconds(20), Remaining));
    }
    return !hasExitedEarly();
  }

  const std::string &startErrorMessage() const { return StartErrorMessage_; }

  void sendSignal(int SignalNumber) const {
    if (Pid_ > 0 && Started_ && !Reaped_) {
      ::kill(Pid_, SignalNumber);
    }
  }

  void terminateAndWait() {
    if (Pid_ <= 0 || !Started_) {
      if (ReaderThread_.joinable()) {
        ReaderThread_.join();
      }
      Pid_ = -1;
      return;
    }
    if (!Reaped_) {
      ::kill(Pid_, SIGTERM);
      const auto Deadline =
          std::chrono::steady_clock::now() + std::chrono::seconds(5);
      while (std::chrono::steady_clock::now() < Deadline) {
        int Status = 0;
        const pid_t Ret = ::waitpid(Pid_, &Status, WNOHANG);
        if (Ret == Pid_) {
          Reaped_ = true;
          ExitCode_ = decodeWaitStatus(Status);
          break;
        }
        if (Ret < 0 && errno == ECHILD) {
          Reaped_ = true;
          break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
      if (!Reaped_) {
        ::kill(Pid_, SIGKILL);
        int Status = 0;
        if (::waitpid(Pid_, &Status, 0) == Pid_) {
          ExitCode_ = decodeWaitStatus(Status);
        }
        Reaped_ = true;
      }
    }
    if (ReaderThread_.joinable()) {
      ReaderThread_.join();
    }
    Pid_ = -1;
  }

  std::string capturedLog() const {
    std::lock_guard<std::mutex> Lock(LogMutex_);
    return CapturedLog_;
  }

private:
  pid_t Pid_ = -1;
  bool Started_ = false;
  bool Reaped_ = false;
  int ExitCode_ = 0;
  std::string StartErrorMessage_;
  ScopedFd PipeRead_;
  std::thread ReaderThread_;
  mutable std::mutex LogMutex_;
  std::string CapturedLog_;
};

NativeHarnessResult makeStartFailureResult(
    const std::filesystem::path &NativeLogPath, const std::string &StartErr) {
  const std::string Message = "resolver 启动失败: " + StartErr;
  json::atomicWriteText(NativeLogPath, Message + "\n");
  NativeHarnessResult Result;
  Result.ExitCode = 127;
  Result.ProcessStarted = false;
  Result.StderrError = Message;
  return Result;
}

NativeHarnessResult makeEarlyExitResult(
    ScopedChildProcess &Proc, const std::filesystem::path &NativeLogPath,
    int ChildCode) {
  Proc.terminateAndWait();
  json::atomicWriteText(NativeLogPath, Proc.capturedLog());
  NativeHarnessResult Result;
  Result.ExitCode = normalizeEarlyExitCode(ChildCode);
  Result.ProcessStarted = true;
  Result.StderrError =
      "resolver 进程提前退出 (exit_code=" + std::to_string(ChildCode) + ")";
  return Result;
}

std::filesystem::path ensureDeadwoodSandboxShim() {
  struct PrivateShimCache {
    std::filesystem::path DirPath;
    std::filesystem::path SoPath;
    ~PrivateShimCache() {
      if (!DirPath.empty()) {
        try {
          std::error_code Ignore;
          std::filesystem::remove_all(DirPath, Ignore);
        } catch (...) {
        }
      }
    }
  };
  static std::mutex ShimMutex;
  static PrivateShimCache Cache;
  std::lock_guard<std::mutex> Lock(ShimMutex);

  if (!Cache.DirPath.empty() && !Cache.SoPath.empty() &&
      isTrustedPrivateShimPath(Cache.DirPath, Cache.SoPath)) {
    return Cache.SoPath;
  }

  std::string Template = (std::filesystem::temp_directory_path() /
                          "dnslab_deadwood_shim_XXXXXX")
                             .string();
  std::vector<char> DirBuf(Template.begin(), Template.end());
  DirBuf.push_back('\0');
  char *Created = ::mkdtemp(DirBuf.data());
  if (Created == nullptr) {
    throw std::runtime_error("创建 Deadwood 私有 shim 目录失败: " +
                             std::string(std::strerror(errno)));
  }
  const std::filesystem::path CacheDir(Created);
  if (::chmod(CacheDir.c_str(), 0700) != 0) {
    const int SavedErr = errno;
    std::error_code Ignore;
    std::filesystem::remove_all(CacheDir, Ignore);
    throw std::runtime_error("设置 Deadwood 私有 shim 目录权限失败: " +
                             std::string(std::strerror(SavedErr)));
  }

  const auto SoPath = CacheDir / "deadwood_sandbox_shim.so";
  const auto SrcPath = CacheDir / "deadwood_sandbox_shim.c";
  const auto TmpSoPath =
      CacheDir / ("deadwood_sandbox_shim.so.tmp." + std::to_string(::getpid()));
  try {
    json::atomicWriteText(
        SrcPath,
        "#define _GNU_SOURCE\n"
        "#include <errno.h>\n"
        "#include <sys/types.h>\n"
        "#include <unistd.h>\n"
        "int chroot(const char *path) { (void)path; return 0; }\n"
        "int setgid(gid_t gid) { if (gid == 0) { errno = EPERM; return -1; } return 0; }\n"
        "int setuid(uid_t uid) { if (uid == 0) { errno = EPERM; return -1; } return 0; }\n"
        "int setgroups(size_t size, const gid_t *list) { (void)size; (void)list; return 0; }\n");

    const CommandResult Compile = runProcess(
        {{"cc", "-shared", "-fPIC", SrcPath.string(), "-o", TmpSoPath.string()},
         std::nullopt,
         {},
         std::filesystem::path("/dev/null")});
    if (!Compile.ProcessStarted || Compile.ExitCode != 0 ||
        !std::filesystem::is_regular_file(TmpSoPath)) {
      throw std::runtime_error(
          "编译 Deadwood LD_PRELOAD 沙箱 shim 失败 (cc 不可用或报错): " +
          Compile.StderrText);
    }
    if (::chmod(TmpSoPath.c_str(), 0700) != 0) {
      throw std::runtime_error("设置 Deadwood shim 权限失败: " +
                               std::string(std::strerror(errno)));
    }
    std::filesystem::rename(TmpSoPath, SoPath);
    if (!isTrustedPrivateShimPath(CacheDir, SoPath)) {
      throw std::runtime_error("Deadwood shim 安全属性校验失败: " +
                               SoPath.string());
    }
  } catch (...) {
    std::error_code Ignore;
    std::filesystem::remove_all(CacheDir, Ignore);
    throw;
  }

  Cache.DirPath = CacheDir;
  Cache.SoPath = SoPath;
  return Cache.SoPath;
}

std::string qtypeToName(uint16_t QType) {
  switch (QType) {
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
  case 15:
    return "MX";
  case 16:
    return "TXT";
  case 28:
    return "AAAA";
  case 33:
    return "SRV";
  case 65:
    return "HTTPS";
  default:
    return "TYPE" + std::to_string(QType);
  }
}

void writeSummaryBool(std::ostringstream &Stream, const char *Key, bool Value) {
  Stream << ' ' << Key << '=' << (Value ? 1 : 0);
}

} // namespace

HarnessTranscript
parseHarnessTranscriptBytes(const std::vector<uint8_t> &Data) {
  if (Data.size() < 8U || Data[0] != 'D' || Data[1] != 'S' ||
      Data[2] != 'T' || Data[3] != '1') {
    throw std::runtime_error("invalid DST1 transcript header");
  }
  const uint8_t ResponseCount = Data[4];
  if (ResponseCount > 16U) {
    throw std::runtime_error("unsupported response count: " +
                             std::to_string(ResponseCount));
  }

  size_t QueryLen = 0;
  size_t PostLen = 0;
  bool PostToEof = false;
  size_t Offset = 0;
  const uint8_t Flag = Data[5];
  if (Data.size() >= 10U && Flag == 0U) {
    QueryLen = readU16Le(Data, 6);
    PostLen = readU16Le(Data, 8);
    Offset = 10;
  } else if (Flag == 2U) {
    QueryLen = readU16Le(Data, 6);
    PostToEof = true;
    Offset = 8;
  } else {
    throw std::runtime_error("unsupported transcript header flag: " +
                             std::to_string(Flag));
  }

  std::vector<uint16_t> Lengths;
  Lengths.reserve(ResponseCount);
  for (uint8_t Index = 0; Index < ResponseCount; ++Index) {
    if (Offset + 2U > Data.size()) {
      throw std::runtime_error("truncated response length table");
    }
    Lengths.push_back(readU16Le(Data, Offset));
    Offset += 2U;
  }

  if (Offset + QueryLen > Data.size()) {
    throw std::runtime_error("truncated client query");
  }
  HarnessTranscript Output;
  Output.ClientQuery.assign(Data.begin() + static_cast<ptrdiff_t>(Offset),
                            Data.begin() +
                                static_cast<ptrdiff_t>(Offset + QueryLen));
  Offset += QueryLen;

  Output.Responses.reserve(ResponseCount);
  for (const uint16_t Length : Lengths) {
    if (Offset + Length > Data.size()) {
      throw std::runtime_error("truncated forged response");
    }
    Output.Responses.emplace_back(
        Data.begin() + static_cast<ptrdiff_t>(Offset),
        Data.begin() + static_cast<ptrdiff_t>(Offset + Length));
    Offset += Length;
  }

  if (PostToEof) {
    Output.PostCheckQuery.assign(Data.begin() + static_cast<ptrdiff_t>(Offset),
                                 Data.end());
  } else {
    if (Offset + PostLen != Data.size()) {
      throw std::runtime_error("truncated post-check query");
    }
    Output.PostCheckQuery.assign(
        Data.begin() + static_cast<ptrdiff_t>(Offset),
        Data.begin() + static_cast<ptrdiff_t>(Offset + PostLen));
  }
  return Output;
}

HarnessTranscript
parseHarnessTranscriptFile(const std::filesystem::path &TranscriptPath) {
  return parseHarnessTranscriptBytes(readBinaryFile(TranscriptPath));
}

ParsedWireName DnsWireValidator::parseWireName(const std::vector<uint8_t> &Packet,
                                               size_t Offset) {
  ParsedWireName Result;
  std::set<size_t> Seen;
  std::optional<size_t> End;
  size_t Expanded = 1U;

  while (true) {
    if (Offset >= Packet.size() || Seen.count(Offset) > 0U) {
      throw std::runtime_error("DNS name 越界或指针环");
    }
    Seen.insert(Offset);
    const uint8_t Length = Packet[Offset];
    if ((Length & 0xC0U) == 0xC0U) {
      if (Offset + 1U >= Packet.size()) {
        throw std::runtime_error("DNS pointer 截断");
      }
      const size_t Target =
          (static_cast<size_t>(Length & 0x3FU) << 8U) |
          static_cast<size_t>(Packet[Offset + 1U]);
      if (Target < 12U || Target >= Offset) {
        throw std::runtime_error("DNS pointer 未指向先前的 name");
      }
      if (!End.has_value()) {
        End = Offset + 2U;
      }
      Offset = Target;
      continue;
    }
    if ((Length & 0xC0U) != 0U || Offset + 1U + Length > Packet.size()) {
      throw std::runtime_error("DNS label 非法");
    }
    ++Offset;
    if (Length == 0U) {
      Result.WireEnd = End.value_or(Offset);
      return Result;
    }
    Expanded += static_cast<size_t>(Length) + 1U;
    if (Expanded > 255U) {
      throw std::runtime_error("DNS name 过长");
    }
    std::string Label;
    Label.reserve(Length);
    for (uint8_t Index = 0; Index < Length; ++Index) {
      Label.push_back(static_cast<char>(
          std::tolower(static_cast<unsigned char>(Packet[Offset + Index]))));
    }
    Result.Labels.push_back(std::move(Label));
    Offset += Length;
  }
}

ParsedQuestion
DnsWireValidator::parseQuestion(const std::vector<uint8_t> &Packet) {
  if (Packet.size() < 12U || Packet[4] != 0x00U || Packet[5] != 0x01U) {
    throw std::runtime_error("需要且仅需要一个 Question");
  }
  auto Name = parseWireName(Packet, 12U);
  if (Name.WireEnd + 4U > Packet.size()) {
    throw std::runtime_error("Question 截断");
  }
  ParsedQuestion Question;
  Question.Labels = std::move(Name.Labels);
  Question.TypeAndClass.assign(
      Packet.begin() + static_cast<ptrdiff_t>(Name.WireEnd),
      Packet.begin() + static_cast<ptrdiff_t>(Name.WireEnd + 4U));
  Question.NextOffset = Name.WireEnd + 4U;
  return Question;
}

bool DnsWireValidator::matchingQuestion(const std::vector<uint8_t> &Packet,
                                        const std::vector<uint8_t> &Query) {
  try {
    const auto Left = parseQuestion(Packet);
    const auto Right = parseQuestion(Query);
    return Left.Labels == Right.Labels &&
           Left.TypeAndClass == Right.TypeAndClass;
  } catch (const std::exception &) {
    return false;
  }
}

bool DnsWireValidator::isAcceptableDnsResponse(
    const std::vector<uint8_t> &Packet, const std::vector<uint8_t> &Query) {
  try {
    const auto Question = parseQuestion(Packet);
    size_t Offset = Question.NextOffset;

    const uint16_t Flags = readU16Be(Packet, 2);
    const uint16_t Answers = readU16Be(Packet, 6);
    const uint16_t Authority = readU16Be(Packet, 8);
    const uint16_t Additional = readU16Be(Packet, 10);

    if ((Flags & 0x8000U) == 0U || (Flags & 0x7A00U) != 0U) {
      return false;
    }
    const uint16_t Rcode = Flags & 0x000FU;
    if (Rcode != 0U && Rcode != 3U) {
      return false;
    }

    if (!Query.empty()) {
      if (Packet[0] != Query[0] || Packet[1] != Query[1]) {
        return false;
      }
      const auto ExpectedQ = parseQuestion(Query);
      if (Question.Labels != ExpectedQ.Labels ||
          Question.TypeAndClass != ExpectedQ.TypeAndClass) {
        return false;
      }
    }

    const size_t TotalRrs =
        static_cast<size_t>(Answers) + Authority + Additional;
    for (size_t Index = 0; Index < TotalRrs; ++Index) {
      const auto Owner = parseWireName(Packet, Offset);
      Offset = Owner.WireEnd;
      if (Offset + 10U > Packet.size()) {
        return false;
      }
      const uint16_t RRType = readU16Be(Packet, Offset);
      const uint32_t Ttl = readU32Be(Packet, Offset + 4U);
      const uint16_t Length = readU16Be(Packet, Offset + 8U);
      Offset += 10U;
      const size_t End = Offset + Length;
      if (End > Packet.size()) {
        return false;
      }

      if (RRType == kRrTypeA && Length != 4U) {
        return false;
      }
      if (RRType == kRrTypeAaaa && Length != 16U) {
        return false;
      }
      if (RRType == kRrTypeNs || RRType == kRrTypeCname ||
          RRType == kRrTypeSoa || RRType == kRrTypePtr ||
          RRType == kRrTypeMx || RRType == kRrTypeSrv ||
          RRType == kRrTypeDname) {
        const size_t Prefix =
            RRType == kRrTypeMx ? 2U : (RRType == kRrTypeSrv ? 6U : 0U);
        if (Offset + Prefix > End) {
          return false;
        }
        size_t Cursor = parseWireName(Packet, Offset + Prefix).WireEnd;
        if (RRType == kRrTypeSoa) {
          Cursor = parseWireName(Packet, Cursor).WireEnd;
          Cursor += 20U;
        }
        if (Cursor != End) {
          return false;
        }
      }
      if (RRType == kRrTypeTxt) {
        if (Length == 0U) {
          return false;
        }
        size_t Cursor = Offset;
        while (Cursor < End) {
          Cursor += 1U + static_cast<size_t>(Packet[Cursor]);
        }
        if (Cursor != End) {
          return false;
        }
      }
      if (RRType == kRrTypeOpt) {
        if ((Ttl >> 24U) != 0U) {
          return false;
        }
        size_t Cursor = Offset;
        while (Cursor < End) {
          if (Cursor + 4U > End) {
            return false;
          }
          const uint16_t OptLen = readU16Be(Packet, Cursor + 2U);
          Cursor += 4U + OptLen;
        }
        if (Cursor != End) {
          return false;
        }
      }
      Offset = End;
    }

    return Offset == Packet.size();
  } catch (const std::exception &) {
    return false;
  }
}

ReplayUpstream::ReplayUpstream(std::vector<uint8_t> Query,
                               std::vector<std::vector<uint8_t>> Responses)
    : Query_(std::move(Query)), Responses_(std::move(Responses)) {}

bool ReplayUpstream::reply(const std::vector<uint8_t> &Packet,
                           const SendCallback &Send) {
  std::lock_guard<std::mutex> Lock(Mutex_);
  Queries_.push_back(Packet);
  const bool Matched =
      Packet.size() >= 12U && (Packet[2] & 0xF8U) == 0U &&
      DnsWireValidator::matchingQuestion(Packet, Query_);
  if (Matched) {
    MatchingQueries_.push_back(Packet);
  }
  if (Responses_.empty()) {
    return false;
  }
  const size_t ReplyIndex =
      std::min(Queries_.size() - 1U, Responses_.size() - 1U);
  auto Reply = Responses_[ReplyIndex];
  if (Reply.size() >= 2U && Packet.size() >= 2U) {
    Reply[0] = Packet[0];
    Reply[1] = Packet[1];
  }
  try {
    const bool Sent = Send && Send(Reply);
    if (Sent && Matched) {
      Dispatched_ = true;
    }
    return Sent && Matched;
  } catch (const std::exception &) {
    return false;
  }
}

UpstreamSnapshot ReplayUpstream::snapshot() const {
  std::lock_guard<std::mutex> Lock(Mutex_);
  UpstreamSnapshot Output;
  Output.UpstreamQueriesSeen = Queries_.size();
  Output.ResolverFetchStarted = !MatchingQueries_.empty();
  Output.FakeReplyDispatched = Dispatched_;
  return Output;
}

size_t ReplayUpstream::matchingQueryCount() const {
  std::lock_guard<std::mutex> Lock(Mutex_);
  return MatchingQueries_.size();
}

std::string ReplaySessionOutcome::formatOracleSummary() const {
  std::ostringstream Stream;
  Stream << "ORACLE_SUMMARY";
  writeSummaryBool(Stream, "parse_ok", ParseOk);
  writeSummaryBool(Stream, "resolver_fetch_started", ResolverFetchStarted);
  writeSummaryBool(Stream, "fake_reply_dispatched", FakeReplyDispatched);
  writeSummaryBool(Stream, "response_accepted", ResponseAccepted);
  writeSummaryBool(Stream, "second_query_hit", SecondQueryHit);
  writeSummaryBool(Stream, "cache_entry_created", CacheEntryCreated);
  writeSummaryBool(Stream, "timeout", Timeout);
  return Stream.str();
}

ReplaySessionOutcome executeReplayExchange(
    const HarnessTranscript &Transcript, ReplayUpstream &Upstream,
    const ClientExchangeFn &SendFirstQuery,
    const ClientExchangeFn &SendPostCheckQuery, double TimeoutSec) {
  ReplaySessionOutcome Outcome;
  Outcome.ParseOk = true;

  std::optional<std::vector<uint8_t>> FirstResponse;
  try {
    FirstResponse = SendFirstQuery(Transcript.ClientQuery, TimeoutSec);
  } catch (const std::exception &) {
    Outcome.Timeout = true;
  }

  if (!FirstResponse.has_value() || FirstResponse->empty()) {
    Outcome.Timeout = true;
    const auto Snap = Upstream.snapshot();
    Outcome.UpstreamQueriesAfterFirst = Snap.UpstreamQueriesSeen;
    Outcome.UpstreamQueriesTotal = Snap.UpstreamQueriesSeen;
    Outcome.ResolverFetchStarted = Snap.ResolverFetchStarted;
    Outcome.FakeReplyDispatched = Snap.FakeReplyDispatched;
    return Outcome;
  }

  const auto FirstSnap = Upstream.snapshot();
  Outcome.UpstreamQueriesAfterFirst = FirstSnap.UpstreamQueriesSeen;
  Outcome.ResolverFetchStarted = FirstSnap.ResolverFetchStarted;
  Outcome.FakeReplyDispatched = FirstSnap.FakeReplyDispatched;
  Outcome.ResponseAccepted =
      Outcome.ResolverFetchStarted && Outcome.FakeReplyDispatched &&
      DnsWireValidator::isAcceptableDnsResponse(*FirstResponse,
                                                Transcript.ClientQuery);

  if (!Transcript.PostCheckQuery.empty()) {
    std::optional<std::vector<uint8_t>> PostResponse;
    try {
      PostResponse =
          SendPostCheckQuery(Transcript.PostCheckQuery, TimeoutSec);
    } catch (const std::exception &) {
      Outcome.Timeout = true;
    }
    if (!PostResponse.has_value() || PostResponse->empty()) {
      Outcome.Timeout = true;
      Outcome.UpstreamQueriesTotal = Upstream.snapshot().UpstreamQueriesSeen;
      return Outcome;
    }
    const auto PostSnap = Upstream.snapshot();
    Outcome.UpstreamQueriesTotal = PostSnap.UpstreamQueriesSeen;
    Outcome.SecondQueryHit =
        Outcome.ResponseAccepted &&
        DnsWireValidator::isAcceptableDnsResponse(*PostResponse,
                                                  Transcript.PostCheckQuery) &&
        PostSnap.UpstreamQueriesSeen == FirstSnap.UpstreamQueriesSeen;
    Outcome.CacheEntryCreated = Outcome.SecondQueryHit;
  } else {
    Outcome.UpstreamQueriesTotal = FirstSnap.UpstreamQueriesSeen;
  }

  return Outcome;
}

NativeHarnessResult runDnsmasqHarness(const NativeHarnessRequest &Request) {
  if (Request.Mode != "run" && Request.Mode != "dump") {
    throw std::invalid_argument("dnsmasq harness 非法 mode: " + Request.Mode);
  }

  HarnessTranscript Transcript;
  bool ParseOk = false;
  if (Request.Mode == "run") {
    if (!Request.TranscriptPath.has_value()) {
      throw std::invalid_argument("run mode requires TranscriptPath");
    }
    Transcript = parseHarnessTranscriptFile(*Request.TranscriptPath);
    ParseOk = true;
  }

  const uint16_t UpstreamPort = chooseEphemeralLoopbackPort();
  const uint16_t ListenPort = chooseEphemeralLoopbackPort();

  ReplayUpstream Upstream(Transcript.ClientQuery, Transcript.Responses);
  UdpUpstreamServer UpstreamServer(UpstreamPort, Upstream);

  ScopedChildProcess Proc;
  const std::vector<std::string> Args = {
      Request.BinaryPath.string(),
      "--no-daemon",
      "--log-queries",
      "--log-facility=-",
      "--port",
      std::to_string(ListenPort),
      "--listen-address=127.0.0.1",
      "--bind-interfaces",
      "--no-hosts",
      "--no-resolv",
      "--server=127.0.0.1#" + std::to_string(UpstreamPort),
      "--cache-size=1000",
      "--conf-file=/dev/null",
  };
  if (!Proc.start(Args, std::nullopt, {},
                  ScopedChildProcess::StdioMode::DevNullStdoutPipeStderr)) {
    UpstreamServer.stop();
    return makeStartFailureResult(Request.NativeLogPath,
                                  Proc.startErrorMessage());
  }
  const bool StillAlive =
      Proc.waitForStartupOrEarlyExit(std::chrono::milliseconds(400));

  ReplaySessionOutcome Outcome;
  Outcome.ParseOk = ParseOk;
  if (Request.Mode == "run") {
    if (!StillAlive) {
      int ChildCode = 0;
      Proc.hasExitedEarly(&ChildCode);
      UpstreamServer.stop();
      return makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
    }
    ScopedFd CliSock(createLoopbackUdpSocket(0));
    auto AbortFn = [&Proc]() { return Proc.hasExitedEarly(); };
    auto QueryFn = [Fd = CliSock.get(), ListenPort, &AbortFn](
                       const std::vector<uint8_t> &Query, double TimeoutSec) {
      return udpClientSendAndRecv(Fd, ListenPort, Query, TimeoutSec, AbortFn);
    };
    Outcome = executeReplayExchange(Transcript, Upstream, QueryFn, QueryFn,
                                    Request.TimeoutSec);
    if (Outcome.Timeout && Proc.hasExitedEarly()) {
      int ChildCode = 0;
      Proc.hasExitedEarly(&ChildCode);
      UpstreamServer.stop();
      return makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
    }
  } else {
    if (!StillAlive) {
      int ChildCode = 0;
      Proc.hasExitedEarly(&ChildCode);
      if (ChildCode != 0) {
        UpstreamServer.stop();
        return makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
      }
    }
    Outcome.ParseOk = true;
    Outcome.UpstreamQueriesTotal = Upstream.snapshot().UpstreamQueriesSeen;
  }

  if (!Outcome.Timeout) {
    Proc.sendSignal(SIGUSR1);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
  }
  Proc.terminateAndWait();
  UpstreamServer.stop();

  const std::string RawStderr = Proc.capturedLog();
  json::atomicWriteText(Request.NativeLogPath, RawStderr);
  json::atomicWriteText(Request.CacheDumpPath, RawStderr);

  std::ostringstream Summary;
  Summary << Outcome.formatOracleSummary() << '\n'
          << "dnsmasq_native_stderr=" << Request.NativeLogPath.string() << '\n'
          << "dnsmasq_cache_dump=" << Request.CacheDumpPath.string() << '\n'
          << "dnsmasq_upstream_queries=" << Outcome.UpstreamQueriesTotal
          << '\n';

  NativeHarnessResult Result;
  Result.ExitCode = Outcome.Timeout ? 6 : 0;
  Result.StdoutSummary = Summary.str();
  Result.ProcessStarted = true;
  return Result;
}

NativeHarnessResult runSmartdnsHarness(const NativeHarnessRequest &Request) {
  if (Request.Mode != "run" && Request.Mode != "dump") {
    throw std::invalid_argument("smartdns harness 非法 mode: " + Request.Mode);
  }

  HarnessTranscript Transcript;
  bool ParseOk = false;
  if (Request.Mode == "run") {
    if (!Request.TranscriptPath.has_value()) {
      throw std::invalid_argument("run mode requires TranscriptPath");
    }
    Transcript = parseHarnessTranscriptFile(*Request.TranscriptPath);
    ParseOk = true;
  }

  const auto RunRoot = Request.CacheDumpPath.parent_path();
  if (!RunRoot.empty()) {
    std::filesystem::create_directories(RunRoot);
  }
  const auto CacheFile = RunRoot / "smartdns.cache";
  const auto ConfigPath = RunRoot / "smartdns.conf";

  const uint16_t ListenPort = chooseEphemeralLoopbackPort();
  const uint16_t UpstreamPort = chooseEphemeralLoopbackPort();

  std::ostringstream ConfigText;
  ConfigText << "bind :" << ListenPort << '\n'
             << "server 127.0.0.1:" << UpstreamPort << '\n'
             << "speed-check-mode none\n"
             << "response-mode fastest-response\n"
             << "dualstack-ip-selection no\n"
             << "log-console yes\n"
             << "cache-persist yes\n"
             << "cache-file " << CacheFile.string() << '\n';
  json::atomicWriteText(ConfigPath, ConfigText.str());

  ReplayUpstream Upstream(Transcript.ClientQuery, Transcript.Responses);
  UdpUpstreamServer UpstreamServer(UpstreamPort, Upstream);

  ScopedChildProcess Proc;
  if (!Proc.start({Request.BinaryPath.string(), "-f", "-c", ConfigPath.string()},
                  std::nullopt, {},
                  ScopedChildProcess::StdioMode::MergeStdoutStderrToPipe)) {
    UpstreamServer.stop();
    return makeStartFailureResult(Request.NativeLogPath,
                                  Proc.startErrorMessage());
  }
  const bool StillAlive =
      Proc.waitForStartupOrEarlyExit(std::chrono::milliseconds(800));

  ReplaySessionOutcome Outcome;
  Outcome.ParseOk = ParseOk;
  if (Request.Mode == "run") {
    if (!StillAlive) {
      int ChildCode = 0;
      Proc.hasExitedEarly(&ChildCode);
      UpstreamServer.stop();
      return makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
    }
    ScopedFd CliSock(createLoopbackUdpSocket(0));
    auto AbortFn = [&Proc]() { return Proc.hasExitedEarly(); };
    auto QueryFn = [Fd = CliSock.get(), ListenPort, &AbortFn](
                       const std::vector<uint8_t> &Query, double TimeoutSec) {
      return udpClientSendAndRecv(Fd, ListenPort, Query, TimeoutSec, AbortFn);
    };
    Outcome = executeReplayExchange(Transcript, Upstream, QueryFn, QueryFn,
                                    Request.TimeoutSec);
    if (Outcome.Timeout && Proc.hasExitedEarly()) {
      int ChildCode = 0;
      Proc.hasExitedEarly(&ChildCode);
      UpstreamServer.stop();
      return makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
    }
  } else {
    if (!StillAlive) {
      int ChildCode = 0;
      Proc.hasExitedEarly(&ChildCode);
      if (ChildCode != 0) {
        UpstreamServer.stop();
        return makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
      }
    }
    Outcome.ParseOk = true;
    Outcome.UpstreamQueriesTotal = Upstream.snapshot().UpstreamQueriesSeen;
  }

  Proc.terminateAndWait();
  UpstreamServer.stop();

  json::atomicWriteText(Request.NativeLogPath, Proc.capturedLog());
  std::error_code Error;
  if (std::filesystem::is_regular_file(CacheFile, Error) &&
      std::filesystem::file_size(CacheFile, Error) >= 48U && !Error) {
    if (CacheFile != Request.CacheDumpPath) {
      std::filesystem::create_directories(Request.CacheDumpPath.parent_path());
      std::filesystem::copy_file(
          CacheFile, Request.CacheDumpPath,
          std::filesystem::copy_options::overwrite_existing);
    }
  } else {
    writeBinaryFile(Request.CacheDumpPath, buildSmartdnsEmptyCachePayload());
  }

  std::ostringstream Summary;
  Summary << Outcome.formatOracleSummary() << '\n'
          << "smartdns_native_log=" << Request.NativeLogPath.string() << '\n'
          << "smartdns_cache_file=" << CacheFile.string() << '\n'
          << "smartdns_upstream_queries=" << Outcome.UpstreamQueriesTotal
          << '\n';

  NativeHarnessResult Result;
  Result.ExitCode = Outcome.Timeout ? 6 : 0;
  Result.StdoutSummary = Summary.str();
  Result.ProcessStarted = true;
  return Result;
}

NativeHarnessResult runMaradnsHarness(const NativeHarnessRequest &Request) {
  if (Request.Mode != "run" && Request.Mode != "dump") {
    throw std::invalid_argument("maradns harness 非法 mode: " + Request.Mode);
  }

  HarnessTranscript Transcript;
  bool ParseOk = false;
  if (Request.Mode == "run") {
    if (!Request.TranscriptPath.has_value()) {
      throw std::invalid_argument("run mode requires TranscriptPath");
    }
    Transcript = parseHarnessTranscriptFile(*Request.TranscriptPath);
    ParseOk = true;
  }

  const auto RunRoot = Request.CacheDumpPath.parent_path();
  if (!RunRoot.empty()) {
    std::filesystem::create_directories(RunRoot);
  }
  const auto CacheFile = RunRoot / "dw_cache";
  const auto ConfigPath = RunRoot / "dwood3rc";
  const auto PreloadPath = ensureDeadwoodSandboxShim();

  const uint16_t ListenPort = chooseEphemeralLoopbackPort();
  const uint16_t UpstreamPort = chooseEphemeralLoopbackPort();

  ReplayUpstream Upstream(Transcript.ClientQuery, Transcript.Responses);
  UdpUpstreamServer UdpServer(UpstreamPort, Upstream);
  TcpUpstreamServer TcpServer(UpstreamPort, Request.TimeoutSec, Upstream);

  std::ostringstream ConfigText;
  ConfigText << "bind_address=\"127.0.0.1\"\n"
             << "chroot_dir=\"" << RunRoot.string() << "\"\n"
             << "dns_port = " << ListenPort << '\n'
             << "root_servers = {}\n"
             << "upstream_servers = {}\n"
             << "upstream_port = " << UpstreamPort << '\n'
             << "recursive_acl = \"127.0.0.1/16\"\n"
             << "num_retries = 1\n"
             << "filter_rfc1918 = 0\n"
             << "cache_file = \"dw_cache\"\n"
             << "verbose_level = 1000\n"
             << "maradns_uid = " << static_cast<unsigned long>(::getuid())
             << '\n'
             << "maradns_gid = " << static_cast<unsigned long>(::getgid())
             << '\n';
  if (!Transcript.ClientQuery.empty()) {
    const std::string QName =
        decodeDnsWireNameWithTrailingDot(Transcript.ClientQuery);
    if (!QName.empty() && QName != ".") {
      ConfigText << "upstream_servers[\"" << QName << "\"] = \"127.0.0.1\"\n";
    }
  }
  ConfigText << "root_servers[\".\"] = \"127.0.0.1\"\n";
  json::atomicWriteText(ConfigPath, ConfigText.str());

  ScopedChildProcess Proc;
  if (!Proc.start({Request.BinaryPath.string(), "-f", ConfigPath.string()},
                  RunRoot, {{"LD_PRELOAD", PreloadPath.string()}},
                  ScopedChildProcess::StdioMode::MergeStdoutStderrToPipe)) {
    TcpServer.stop();
    UdpServer.stop();
    return makeStartFailureResult(Request.NativeLogPath,
                                  Proc.startErrorMessage());
  }
  const bool StillAlive =
      Proc.waitForStartupOrEarlyExit(std::chrono::milliseconds(1000));

  ReplaySessionOutcome Outcome;
  Outcome.ParseOk = ParseOk;
  if (Request.Mode == "run") {
    if (!StillAlive) {
      int ChildCode = 0;
      Proc.hasExitedEarly(&ChildCode);
      TcpServer.stop();
      UdpServer.stop();
      return makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
    }
    ScopedFd CliSock(createLoopbackUdpSocket(0));
    auto AbortFn = [&Proc]() { return Proc.hasExitedEarly(); };
    auto FirstRetryFn = [Fd = CliSock.get(), ListenPort, &AbortFn](
                            const std::vector<uint8_t> &Query,
                            double TimeoutSec)
        -> std::optional<std::vector<uint8_t>> {
      const auto Deadline =
          std::chrono::steady_clock::now() +
          std::chrono::duration<double>(std::max(0.05, TimeoutSec));
      while (std::chrono::steady_clock::now() < Deadline) {
        if (AbortFn()) {
          return std::nullopt;
        }
        const double RemainingSec =
            std::chrono::duration<double>(Deadline -
                                          std::chrono::steady_clock::now())
                .count();
        const double StepTimeout =
            std::min(0.25, std::max(0.05, RemainingSec));
        if (auto Resp = udpClientSendAndRecv(Fd, ListenPort, Query, StepTimeout,
                                             AbortFn)) {
          return Resp;
        }
      }
      return std::nullopt;
    };
    auto PostCheckFn = [Fd = CliSock.get(), ListenPort, &AbortFn](
                           const std::vector<uint8_t> &Query,
                           double TimeoutSec) {
      return udpClientSendAndRecv(Fd, ListenPort, Query, TimeoutSec, AbortFn);
    };
    Outcome = executeReplayExchange(Transcript, Upstream, FirstRetryFn,
                                    PostCheckFn, Request.TimeoutSec);
    if (Outcome.Timeout && Proc.hasExitedEarly()) {
      int ChildCode = 0;
      Proc.hasExitedEarly(&ChildCode);
      TcpServer.stop();
      UdpServer.stop();
      return makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
    }
  } else {
    if (!StillAlive) {
      int ChildCode = 0;
      Proc.hasExitedEarly(&ChildCode);
      if (ChildCode != 0) {
        TcpServer.stop();
        UdpServer.stop();
        return makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
      }
    }
    Outcome.ParseOk = true;
    Outcome.UpstreamQueriesTotal = Upstream.snapshot().UpstreamQueriesSeen;
  }

  if (!Outcome.Timeout) {
    Proc.sendSignal(SIGUSR1);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
  }
  Proc.terminateAndWait();
  TcpServer.stop();
  UdpServer.stop();

  const std::string RawLog = Proc.capturedLog();
  json::atomicWriteText(Request.NativeLogPath, RawLog);
  json::atomicWriteText(Request.CacheDumpPath, buildMaradnsCacheDump(RawLog));

  std::ostringstream Summary;
  Summary << Outcome.formatOracleSummary() << '\n'
          << "maradns_native_log=" << Request.NativeLogPath.string() << '\n'
          << "maradns_cache_file=" << CacheFile.string() << '\n'
          << "maradns_upstream_queries=" << Outcome.UpstreamQueriesTotal
          << '\n';

  NativeHarnessResult Result;
  Result.ExitCode = Outcome.Timeout ? 6 : 0;
  Result.StdoutSummary = Summary.str();
  Result.ProcessStarted = true;
  return Result;
}

NativeHarnessResult
runKnotResolverHarness(const NativeHarnessRequest &Request) {
  if (Request.Mode != "run" && Request.Mode != "dump") {
    throw std::invalid_argument("knot-resolver harness 非法 mode: " +
                                Request.Mode);
  }

  const auto RunRoot = Request.CacheDumpPath.parent_path();
  if (!RunRoot.empty()) {
    std::filesystem::create_directories(RunRoot);
  }

  if (Request.Mode == "dump") {
    json::atomicWriteText(Request.CacheDumpPath, buildKnotCacheDump({}));
    json::atomicWriteText(Request.NativeLogPath, "");
    NativeHarnessResult Result;
    Result.ExitCode = 0;
    Result.ProcessStarted = true;
    Result.StdoutSummary =
        "ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=0 "
        "fake_reply_dispatched=0 response_accepted=0 second_query_hit=0 "
        "cache_entry_created=0 timeout=0\n"
        "knot_resolver_native_log=" +
        Request.NativeLogPath.string() + "\n";
    return Result;
  }

  if (!Request.TranscriptPath.has_value()) {
    throw std::invalid_argument("run mode requires TranscriptPath");
  }
  const auto Transcript = parseHarnessTranscriptFile(*Request.TranscriptPath);
  const auto QInfo = parseKnotQuestionNameAndType(Transcript.ClientQuery);

  const uint16_t ListenPort = chooseEphemeralLoopbackPort();
  const uint16_t UpstreamPort = chooseEphemeralLoopbackPort();
  const auto ConfigPath = RunRoot / "kresd.config.lua";
  std::ostringstream Lua;
  Lua << "modules = { 'policy' }\n"
      << "cache.open(20 * MB)\n"
      << "trust_anchors.remove('.')\n"
      << "mode('permissive')\n"
      << "policy.add(policy.all(policy.STUB('127.0.0.1@" << UpstreamPort
      << "')))\n";
  json::atomicWriteText(ConfigPath, Lua.str());

  ReplayUpstream Upstream(Transcript.ClientQuery, Transcript.Responses);
  UdpUpstreamServer UpstreamServer(UpstreamPort, Upstream);

  std::map<std::string, std::string> EnvOverrides;
  if (Request.KnotLibraryDir.has_value() && !Request.KnotLibraryDir->empty()) {
    std::string LdVal = Request.KnotLibraryDir->string();
    if (const char *Existing = std::getenv("LD_LIBRARY_PATH");
        Existing != nullptr && *Existing != '\0') {
      LdVal += ':';
      LdVal += Existing;
    }
    EnvOverrides["LD_LIBRARY_PATH"] = LdVal;
  }

  ScopedChildProcess Proc;
  if (!Proc.start({Request.BinaryPath.string(), "-n", "-q", "-a",
                   "127.0.0.1@" + std::to_string(ListenPort), "-c",
                   ConfigPath.string(), RunRoot.string()},
                  std::nullopt, EnvOverrides,
                  ScopedChildProcess::StdioMode::MergeStdoutStderrToPipe)) {
    UpstreamServer.stop();
    cleanupKnotLmdbState(RunRoot);
    return makeStartFailureResult(Request.NativeLogPath,
                                  Proc.startErrorMessage());
  }
  const bool StillAlive =
      Proc.waitForStartupOrEarlyExit(std::chrono::milliseconds(1000));
  if (!StillAlive) {
    int ChildCode = 0;
    Proc.hasExitedEarly(&ChildCode);
    UpstreamServer.stop();
    const auto EarlyResult =
        makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
    cleanupKnotLmdbState(RunRoot);
    return EarlyResult;
  }

  ScopedFd CliSock(createLoopbackUdpSocket(0));
  auto AbortFn = [&Proc]() { return Proc.hasExitedEarly(); };
  auto QueryFn = [Fd = CliSock.get(), ListenPort, &AbortFn](
                     const std::vector<uint8_t> &Query, double TimeoutSec) {
    return udpClientSendAndRecv(Fd, ListenPort, Query, TimeoutSec, AbortFn);
  };
  const auto Outcome = executeReplayExchange(Transcript, Upstream, QueryFn,
                                             QueryFn, Request.TimeoutSec);
  if (Outcome.Timeout && Proc.hasExitedEarly()) {
    int ChildCode = 0;
    Proc.hasExitedEarly(&ChildCode);
    UpstreamServer.stop();
    const auto EarlyResult =
        makeEarlyExitResult(Proc, Request.NativeLogPath, ChildCode);
    cleanupKnotLmdbState(RunRoot);
    return EarlyResult;
  }

  Proc.terminateAndWait();
  UpstreamServer.stop();

  std::vector<std::pair<std::string, std::string>> Entries;
  if (Outcome.CacheEntryCreated) {
    Entries.push_back(QInfo);
  }
  json::atomicWriteText(Request.CacheDumpPath, buildKnotCacheDump(Entries));
  json::atomicWriteText(Request.NativeLogPath, Proc.capturedLog());
  cleanupKnotLmdbState(RunRoot);

  std::ostringstream Summary;
  Summary << Outcome.formatOracleSummary() << '\n'
          << "knot_resolver_native_log=" << Request.NativeLogPath.string()
          << '\n'
          << "knot_resolver_upstream_queries=" << Outcome.UpstreamQueriesTotal
          << '\n'
          << "knot_resolver_matching_queries="
          << Upstream.matchingQueryCount() << '\n';

  NativeHarnessResult Result;
  Result.ExitCode = Outcome.Timeout ? 6 : 0;
  Result.StdoutSummary = Summary.str();
  Result.ProcessStarted = true;
  return Result;
}

std::string decodeDeadwoodName(const std::string &Encoded) {
  std::vector<uint8_t> Raw;
  Raw.reserve(Encoded.size());
  for (size_t Index = 0; Index < Encoded.size();) {
    if (Encoded[Index] == '\\' && Index + 3U < Encoded.size() &&
        Encoded[Index + 1U] >= '0' && Encoded[Index + 1U] <= '9' &&
        Encoded[Index + 2U] >= '0' && Encoded[Index + 2U] <= '9' &&
        Encoded[Index + 3U] >= '0' && Encoded[Index + 3U] <= '9') {
      const int Val = (Encoded[Index + 1U] - '0') * 100 +
                      (Encoded[Index + 2U] - '0') * 10 +
                      (Encoded[Index + 3U] - '0');
      Raw.push_back(static_cast<uint8_t>(Val & 0xFF));
      Index += 4U;
      continue;
    }
    Raw.push_back(static_cast<uint8_t>(Encoded[Index]));
    ++Index;
  }

  std::vector<std::string> Labels;
  size_t Cursor = 0;
  while (Cursor < Raw.size()) {
    const uint8_t Length = Raw[Cursor];
    if (Length == 0U) {
      break;
    }
    ++Cursor;
    if (Cursor + Length > Raw.size()) {
      return Encoded;
    }
    std::string Label;
    Label.reserve(Length);
    for (uint8_t I = 0; I < Length; ++I) {
      const uint8_t Byte = Raw[Cursor + I];
      Label.push_back(Byte < 0x80U ? static_cast<char>(Byte) : '?');
    }
    Labels.push_back(std::move(Label));
    Cursor += Length;
  }
  std::ostringstream Stream;
  for (size_t I = 0; I < Labels.size(); ++I) {
    if (I > 0U) {
      Stream << '.';
    }
    Stream << Labels[I];
  }
  return Stream.str();
}

std::string decodeDnsWireNameWithTrailingDot(const std::vector<uint8_t> &Packet) {
  if (Packet.size() < 13U) {
    return "";
  }
  std::vector<std::string> Labels;
  size_t Cursor = 12U;
  while (Cursor < Packet.size()) {
    const uint8_t Length = Packet[Cursor];
    if (Length == 0U) {
      break;
    }
    ++Cursor;
    if (Cursor + Length > Packet.size()) {
      return "";
    }
    std::string Label;
    Label.reserve(Length);
    for (uint8_t I = 0; I < Length; ++I) {
      const uint8_t Byte = Packet[Cursor + I];
      Label.push_back(Byte < 0x80U ? static_cast<char>(Byte) : '?');
    }
    Labels.push_back(std::move(Label));
    Cursor += Length;
  }
  if (Labels.empty()) {
    return "";
  }
  std::ostringstream Stream;
  for (size_t I = 0; I < Labels.size(); ++I) {
    if (I > 0U) {
      Stream << '.';
    }
    Stream << Labels[I];
  }
  Stream << '.';
  return Stream.str();
}

std::string buildMaradnsCacheDump(const std::string &RawLog) {
  std::ostringstream Out;
  Out << "MARADNS_CACHE_DUMP\n";
  std::istringstream Lines(RawLog);
  std::string Line;
  while (std::getline(Lines, Line)) {
    const auto First = Line.find_first_not_of(" \t\r\n");
    if (First == std::string::npos) {
      continue;
    }
    const auto Last = Line.find_last_not_of(" \t\r\n");
    const std::string Trimmed = Line.substr(First, Last - First + 1U);
    constexpr const char *Prefix = "Fetching ";
    constexpr size_t PrefixLen = 9U;
    if (Trimmed.compare(0, PrefixLen, Prefix) == 0) {
      const auto Pos = Trimmed.find(" from cache", PrefixLen);
      if (Pos != std::string::npos) {
        const std::string Encoded =
            Trimmed.substr(PrefixLen, Pos - PrefixLen);
        const std::string QName = decodeDeadwoodName(Encoded);
        Out << "CACHE_ENTRY\t" << QName << "\tA\t_\n";
      }
    }
  }
  return Out.str();
}

std::pair<std::string, std::string>
parseKnotQuestionNameAndType(const std::vector<uint8_t> &Packet) {
  if (Packet.size() < 12U) {
    return {"_", "_"};
  }
  if (readU16Be(Packet, 4) == 0U) {
    return {"_", "_"};
  }
  size_t Offset = 12U;
  std::vector<std::string> Labels;
  while (Offset < Packet.size()) {
    const uint8_t Length = Packet[Offset++];
    if (Length == 0U) {
      break;
    }
    if (Offset + Length > Packet.size()) {
      return {"_", "_"};
    }
    std::string Label;
    Label.reserve(Length);
    for (uint8_t I = 0; I < Length; ++I) {
      const uint8_t Byte = Packet[Offset + I];
      Label.push_back(Byte < 0x80U ? static_cast<char>(Byte) : '?');
    }
    Labels.push_back(std::move(Label));
    Offset += Length;
  }
  std::string QName = "_";
  if (!Labels.empty()) {
    std::ostringstream Stream;
    for (size_t I = 0; I < Labels.size(); ++I) {
      if (I > 0U) {
        Stream << '.';
      }
      Stream << Labels[I];
    }
    QName = Stream.str();
  }
  if (Offset + 4U > Packet.size()) {
    return {QName, "_"};
  }
  const uint16_t QType = readU16Be(Packet, Offset);
  return {QName, qtypeToName(QType)};
}

std::string buildKnotCacheDump(
    const std::vector<std::pair<std::string, std::string>> &Entries) {
  std::ostringstream Stream;
  Stream << "KNOT_RESOLVER_CACHE_DUMP\n";
  for (const auto &[QName, QType] : Entries) {
    Stream << "CACHE_ENTRY\t" << QName << '\t' << QType << "\t_\n";
  }
  return Stream.str();
}

std::vector<uint8_t> buildSmartdnsEmptyCachePayload() {
  std::vector<uint8_t> Payload(48U, 0U);
  // 0x6548634163536E44ULL in little-endian: "DnScAcHe" -> 44 6e 53 63 41 63 48 65
  const uint64_t Magic = 0x6548634163536E44ULL;
  for (size_t I = 0; I < 8U; ++I) {
    Payload[I] = static_cast<uint8_t>((Magic >> (I * 8U)) & 0xFFU);
  }
  constexpr const char *Version = "cache ver 1.3";
  std::memcpy(Payload.data() + 8U, Version, 13U);
  // bytes 40..43 count = 0, bytes 44..47 padding = 0
  return Payload;
}

void cleanupKnotLmdbState(const std::filesystem::path &RunRoot) {
  std::error_code Error;
  if (!std::filesystem::exists(RunRoot, Error)) {
    return;
  }
  std::vector<std::filesystem::path> RuleDirs;
  std::vector<std::filesystem::path> StaleFiles;
  for (const auto &Entry :
       std::filesystem::recursive_directory_iterator(RunRoot, Error)) {
    const auto Name = Entry.path().filename().string();
    if (Name == "ruledb" && Entry.is_directory(Error)) {
      RuleDirs.push_back(Entry.path());
    } else if ((Name == "data.mdb" || Name == "lock.mdb" || Name == "top") &&
               !Entry.is_directory(Error)) {
      StaleFiles.push_back(Entry.path());
    }
  }
  for (const auto &File : StaleFiles) {
    std::filesystem::remove(File, Error);
  }
  for (const auto &Dir : RuleDirs) {
    std::filesystem::remove_all(Dir, Error);
  }
}

bool isTrustedPrivateShimPath(const std::filesystem::path &DirPath,
                              const std::filesystem::path &FilePath) {
  if (DirPath.empty() || FilePath.empty()) {
    return false;
  }
  std::filesystem::path CleanDir = DirPath;
  while (CleanDir.filename().empty() && CleanDir != CleanDir.root_path()) {
    CleanDir = CleanDir.parent_path();
  }
  if (FilePath.parent_path() != CleanDir) {
    return false;
  }
  struct stat DirSt {};
  if (::lstat(CleanDir.c_str(), &DirSt) != 0) {
    return false;
  }
  const uid_t MyUid = ::geteuid();
  if (!S_ISDIR(DirSt.st_mode) || DirSt.st_uid != MyUid ||
      (DirSt.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
    return false;
  }
  struct stat FileSt {};
  if (::lstat(FilePath.c_str(), &FileSt) != 0) {
    return false;
  }
  if (!S_ISREG(FileSt.st_mode) || FileSt.st_uid != MyUid ||
      (FileSt.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    return false;
  }
  return true;
}

} // namespace dnslab
