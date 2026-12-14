#include "process.hpp"

#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace symcc_fuzzing {

static volatile sig_atomic_t active_process_group = 0;

void interruptActiveProcess() {
  const pid_t process_group = static_cast<pid_t>(active_process_group);
  if (process_group > 0) {
    ::kill(-process_group, SIGTERM);
  }
}

static void ensure_subreaper() {
  static bool initialized = false;
  if (!initialized) {
    ::prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    initialized = true;
  }
}

static void reap_orphan_children() {
  const pid_t self = ::getpid();
  const pid_t tid = static_cast<pid_t>(::syscall(SYS_gettid));
  const std::string children_path =
      "/proc/" + std::to_string(self) + "/task/" + std::to_string(tid) + "/children";
  for (int round = 0; round < 8; ++round) {
    int st = 0;
    while (::waitpid(-1, &st, WNOHANG) > 0) {}

    std::ifstream in(children_path);
    if (!in) break;
    std::vector<pid_t> kids;
    pid_t cpid = 0;
    while (in >> cpid) {
      if (cpid > 0) kids.push_back(cpid);
    }
    if (kids.empty()) break;

    for (pid_t c : kids) {
      ::kill(c, SIGKILL);
    }
    for (pid_t c : kids) {
      ::waitpid(c, &st, 0);
    }
  }
}

static void set_env(const std::map<std::string, std::string>& extra_env) {
  for (const auto& [k, v] : extra_env) {
    ::setenv(k.c_str(), v.c_str(), 1);
  }
}

ProcessResult run_process(const std::vector<std::string>& argv,
                          const std::map<std::string, std::string>& extra_env,
                          const std::optional<std::filesystem::path>& stdin_file,
                          bool capture_stderr,
                          const std::optional<std::filesystem::path>& working_dir) {
  ProcessResult out;

  int stderr_pipe[2] = {-1, -1};
  if (capture_stderr) {
    if (::pipe(stderr_pipe) != 0) {
      throw std::runtime_error("pipe() failed: " + std::string(std::strerror(errno)));
    }
  }

  ensure_subreaper();

  pid_t pid = ::fork();
  if (pid < 0) {
    throw std::runtime_error("fork() failed: " + std::string(std::strerror(errno)));
  }

  if (pid == 0) {
    // Child
    ::setpgid(0, 0);
    // 设置工作目录
    if (working_dir.has_value()) {
      if (::chdir(working_dir->c_str()) != 0) {
        _exit(127);
      }
    }
    set_env(extra_env);

    // stdout -> /dev/null
    int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      ::dup2(devnull, STDOUT_FILENO);
      ::close(devnull);
    }

    if (capture_stderr) {
      ::close(stderr_pipe[0]);
      ::dup2(stderr_pipe[1], STDERR_FILENO);
      ::close(stderr_pipe[1]);
    } else {
      int devnull2 = ::open("/dev/null", O_WRONLY);
      if (devnull2 >= 0) {
        ::dup2(devnull2, STDERR_FILENO);
        ::close(devnull2);
      }
    }

    if (stdin_file.has_value()) {
      int in = ::open(stdin_file->c_str(), O_RDONLY);
      if (in >= 0) {
        ::dup2(in, STDIN_FILENO);
        ::close(in);
      }
    } else {
      int devnull_in = ::open("/dev/null", O_RDONLY);
      if (devnull_in >= 0) {
        ::dup2(devnull_in, STDIN_FILENO);
        ::close(devnull_in);
      }
    }

    std::vector<char*> cargv;
    cargv.reserve(argv.size() + 1);
    for (const auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
    cargv.push_back(nullptr);

    ::execvp(cargv[0], cargv.data());
    _exit(127);
  }

  // Parent
  ::setpgid(pid, pid);
  active_process_group = static_cast<sig_atomic_t>(pid);
  if (capture_stderr) {
    ::close(stderr_pipe[1]);
    char buf[4096];
    ssize_t n = 0;
    while ((n = ::read(stderr_pipe[0], buf, sizeof(buf))) > 0) {
      out.stderr_output.append(buf, static_cast<std::size_t>(n));
    }
    ::close(stderr_pipe[0]);
  }

  int status = 0;
  pid_t waited = -1;
  do {
    waited = ::waitpid(pid, &status, 0);
  } while (waited < 0 && errno == EINTR);
  if (waited < 0) {
    active_process_group = 0;
    reap_orphan_children();
    throw std::runtime_error("waitpid() failed: " + std::string(std::strerror(errno)));
  }
  active_process_group = 0;
  reap_orphan_children();

  if (WIFEXITED(status)) {
    out.exit_code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    out.signaled = true;
    out.term_signal = WTERMSIG(status);
    out.exit_code = 128 + out.term_signal;
  }

  return out;
}

}  // namespace symcc_fuzzing
