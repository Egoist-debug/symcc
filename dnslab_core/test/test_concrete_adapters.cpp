#include "dnslab_core/concrete_adapters.hpp"

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>

namespace {

std::filesystem::path makeTempDir(const std::string &Name) {
  const auto Dir = std::filesystem::temp_directory_path() / Name;
  std::filesystem::remove_all(Dir);
  std::filesystem::create_directories(Dir);
  return Dir;
}

void writeExecutable(const std::filesystem::path &Path, const std::string &Body) {
  std::filesystem::create_directories(Path.parent_path());
  std::ofstream Output(Path);
  Output << Body;
  Output.close();
  std::filesystem::permissions(
      Path,
      std::filesystem::perms::owner_exec | std::filesystem::perms::owner_read |
          std::filesystem::perms::owner_write |
          std::filesystem::perms::group_exec | std::filesystem::perms::group_read,
      std::filesystem::perm_options::add);
}

void require(bool Condition, const char *Message) {
  if (Condition) {
    return;
  }
  std::fprintf(stderr, "%s\n", Message);
  std::abort();
}

} // namespace

#undef assert
#define assert(Expr) require((Expr), #Expr)

int main() {
  const auto Root = makeTempDir("dnslab_concrete_adapter_test");
  const auto Bind9Binary = Root / "bind9-afl" / "bin" / "named" / ".libs" / "named";
  const auto UnboundBinary = Root / "unbound-afl" / ".libs" / "unbound-fuzzme";
  const auto DnsmasqSource = Root / "dnsmasq-source";
  const auto DnsmasqBuild = Root / "dnsmasq-build";
  const auto DnsmasqBinary = DnsmasqBuild / "dnsmasq";
  const auto DnsmasqHarness = Root / "dnsmasq-harness.sh";
  const auto DnsmasqPatchTree = Root / "dnsmasq-patch-tree";
  const auto SmartdnsSource = Root / "smartdns-source";
  const auto SmartdnsBuild = Root / "smartdns-build";
  const auto SmartdnsHarness = Root / "smartdns-harness.sh";
  const auto MaradnsSource = Root / "maradns-source";
  const auto MaradnsBuild = Root / "maradns-build";
  const auto MaradnsHarness = Root / "maradns-harness.sh";
  const auto KnotBuildSource = Root / "knot-build-source";
  const auto KnotBuildGeneratedRootKeysSource =
      Root / "knot-build-generated-rootkeys-source";
  const auto KnotBuildRoot = Root / "knot-build-root";
  const auto KnotBuildGeneratedRootKeysRoot =
      Root / "knot-build-generated-rootkeys-root";
  const auto FakeBin = Root / "fake-bin";
  const auto KnotBinary = Root / "knot-build" / "daemon" / "kresd";
  const auto KnotHarness = Root / "knot-harness.sh";
  const auto Sample = Root / "sample.bin";
  const auto ResponseCorpus = Root / "response_corpus";
  const auto NamedTemplate = Root / "named.conf.in";
  const auto RunRoot = Root / "run";

  std::filesystem::create_directories(ResponseCorpus);
  std::ofstream(Sample) << "DST1";
  std::ofstream(NamedTemplate) << "directory \"__RUNTIME_STATE_DIR__\";\n";

  writeExecutable(
      Bind9Binary,
      "#!/bin/sh\n"
      "printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 "
      "response_accepted=1 second_query_hit=0 cache_entry_created=1 timeout=0\\n' >&2\n"
      "printf 'bind9-cache\\n' > \"$NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH\"\n");

  writeExecutable(
      UnboundBinary,
      "#!/bin/sh\n"
      "printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 "
      "response_accepted=1 second_query_hit=1 cache_entry_created=0 timeout=0\\n' >&2\n"
      "printf 'unbound-cache\\n' > \"$UNBOUND_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH\"\n");

  std::filesystem::create_directories(DnsmasqSource);
  std::filesystem::create_directories(DnsmasqPatchTree / "nested");
  {
    std::ofstream Makefile(DnsmasqSource / "Makefile");
    Makefile << "BUILDDIR ?= .\n"
                "all:\n"
                "\tmkdir -p $(BUILDDIR)\n"
                "\tprintf '#!/bin/sh\\nexit 0\\n' > $(BUILDDIR)/dnsmasq\n"
                "\tchmod +x $(BUILDDIR)/dnsmasq\n";
  }
  std::ofstream(DnsmasqPatchTree / "nested" / "patched.txt")
      << "dnsmasq patch tree\n";
  writeExecutable(
      DnsmasqHarness,
      "#!/bin/sh\n"
      "cache_dump=''\n"
      "stderr_path=''\n"
      "while [ $# -gt 0 ]; do\n"
      "  case \"$1\" in\n"
      "    --cache-dump-path) cache_dump=\"$2\"; shift 2 ;;\n"
      "    --dnsmasq-stderr-path) stderr_path=\"$2\"; shift 2 ;;\n"
      "    *) shift 1 ;;\n"
      "  esac\n"
      "done\n"
      "printf 'dnsmasq-cache\\n' > \"$cache_dump\"\n"
      "printf 'dnsmasq-native\\n' > \"$stderr_path\"\n"
      "printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\\n'\n");
  std::filesystem::create_directories(SmartdnsSource / "src");
  {
    std::ofstream Makefile(SmartdnsSource / "src" / "Makefile");
    Makefile << "all:\n"
                "\tprintf '#!/bin/sh\\nexit 0\\n' > smartdns\n"
                "\tchmod +x smartdns\n";
  }
  writeExecutable(
      SmartdnsHarness,
      "#!/bin/sh\n"
      "cache_dump=''\n"
      "log_path=''\n"
      "while [ $# -gt 0 ]; do\n"
      "  case \"$1\" in\n"
      "    --cache-dump-path) cache_dump=\"$2\"; shift 2 ;;\n"
      "    --smartdns-log-path) log_path=\"$2\"; shift 2 ;;\n"
      "    *) shift 1 ;;\n"
      "  esac\n"
      "done\n"
      "head -c 64 /dev/zero | tr '\\000' 'X' > \"$cache_dump\"\n"
      "printf 'smartdns-native\\n' > \"$log_path\"\n"
      "printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\\n'\n");
  std::filesystem::create_directories(MaradnsSource / "deadwood-github" / "src");
  {
    std::ofstream Makefile(MaradnsSource / "deadwood-github" / "src" / "Makefile");
    Makefile << "version.h:\n"
                "\tprintf '/* version */\\n' > version.h\n"
                "all:\n"
                "\tprintf '#!/bin/sh\\nexit 0\\n' > Deadwood\n"
                "\tchmod +x Deadwood\n";
  }
  writeExecutable(
      MaradnsHarness,
      "#!/bin/sh\n"
      "cache_dump=''\n"
      "log_path=''\n"
      "while [ $# -gt 0 ]; do\n"
      "  case \"$1\" in\n"
      "    --cache-dump-path) cache_dump=\"$2\"; shift 2 ;;\n"
      "    --maradns-log-path) log_path=\"$2\"; shift 2 ;;\n"
      "    *) shift 1 ;;\n"
      "  esac\n"
      "done\n"
      "printf 'MARADNS_CACHE_DUMP\\nCACHE_ENTRY\\texample.com\\tA\\t_\\n' > \"$cache_dump\"\n"
      "printf 'maradns-native\\n' > \"$log_path\"\n"
      "printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\\n'\n");
  writeExecutable(KnotBinary, "#!/bin/sh\nexit 0\n");
  writeExecutable(
      KnotHarness,
      "#!/bin/sh\n"
      "cache_dump=''\n"
      "log_path=''\n"
      "while [ $# -gt 0 ]; do\n"
      "  case \"$1\" in\n"
      "    --cache-dump-path) cache_dump=\"$2\"; shift 2 ;;\n"
      "    --kresd-log-path) log_path=\"$2\"; shift 2 ;;\n"
      "    *) shift 1 ;;\n"
      "  esac\n"
      "done\n"
      "printf 'KNOT_RESOLVER_CACHE_DUMP\\nCACHE_ENTRY\\texample.com\\tA\\t_\\n' > \"$cache_dump\"\n"
      "printf 'knot-native\\n' > \"$log_path\"\n"
      "printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\\n'\n");
  std::filesystem::create_directories(
      KnotBuildSource / "daemon" / "lua" / "kres_modules");
  std::filesystem::create_directories(KnotBuildSource / "etc");
  std::ofstream(KnotBuildSource / "meson.build") << "project('kresd', 'c')\n";
  std::ofstream(KnotBuildSource / "daemon" / "lua" / "sandbox.lua")
      << "-- sandbox\n";
  std::ofstream(KnotBuildSource / "daemon" / "lua" / "kres_modules" /
                "ta_update.lua")
      << "-- ta_update\n";
  std::ofstream(KnotBuildSource / "etc" / "root.keys") << "rootkeys\n";
  std::filesystem::create_directories(
      KnotBuildGeneratedRootKeysSource / "daemon" / "lua" / "kres_modules");
  std::ofstream(KnotBuildGeneratedRootKeysSource / "meson.build")
      << "project('kresd', 'c')\n";
  std::ofstream(KnotBuildGeneratedRootKeysSource / "daemon" / "lua" /
                "sandbox.lua")
      << "-- sandbox\n";
  std::ofstream(KnotBuildGeneratedRootKeysSource / "daemon" / "lua" /
                "kres_modules" / "ta_update.lua")
      << "-- ta_update\n";
  writeExecutable(
      FakeBin / "meson",
      "#!/bin/sh\n"
      "if [ \"${1:-}\" = 'setup' ]; then\n"
      "  mkdir -p \"$2\"\n"
      "  printf '# ninja\\n' > \"$2/build.ninja\"\n"
      "  exit 0\n"
      "fi\n"
      "if [ \"${1:-}\" = 'install' ] && [ \"${2:-}\" = '-C' ]; then\n"
      "  mkdir -p \"$3\"\n"
      "  exit 0\n"
      "fi\n"
      "exit 1\n");
  writeExecutable(
      FakeBin / "ninja",
      "#!/bin/sh\n"
      "mkdir -p daemon etc\n"
      "printf '#!/bin/sh\\nexit 0\\n' > daemon/kresd\n"
      "chmod +x daemon/kresd\n"
      "printf 'generated-rootkeys\\n' > etc/root.keys\n"
      "exit 0\n");

  dnslab::Bind9ResolverAdapter Bind9(dnslab::Bind9AdapterConfig{
      Root, Root / "unused.sh", NamedTemplate, ResponseCorpus,
      "127.0.0.1:55300", "127.0.0.1:55301", 50, 5, std::nullopt, Bind9Binary});

  dnslab::UnboundResolverAdapter Unbound(dnslab::UnboundAdapterConfig{
      Root, ResponseCorpus, 5, std::nullopt, UnboundBinary});
  dnslab::DnsmasqResolverAdapter Dnsmasq(dnslab::DnsmasqAdapterConfig{
      Root, 2, DnsmasqHarness, DnsmasqSource, DnsmasqBinary});
  dnslab::SmartdnsResolverAdapter Smartdns(dnslab::SmartdnsAdapterConfig{
      Root, 2, SmartdnsHarness, SmartdnsSource, std::nullopt});
  dnslab::MaradnsResolverAdapter Maradns(dnslab::MaradnsAdapterConfig{
      Root, 2, MaradnsHarness, MaradnsSource, std::nullopt});
  dnslab::KnotResolverAdapter Knot(dnslab::KnotResolverAdapterConfig{
      Root, KnotHarness, std::nullopt, KnotBinary});
  dnslab::KnotResolverAdapter KnotBuildAdapter(dnslab::KnotResolverAdapterConfig{
      Root, KnotHarness, std::nullopt, std::nullopt});

  const auto Bind9Before = RunRoot / "bind9.before.cache.txt";
  const auto Bind9Dump = Bind9.dumpCache(RunRoot, Bind9Before);
  assert(Bind9Dump.ExitCode == 0);
  assert(std::filesystem::exists(Bind9Before));

  const auto UnboundBefore = RunRoot / "unbound.before.cache.txt";
  const auto UnboundDump = Unbound.dumpCache(RunRoot, UnboundBefore);
  assert(UnboundDump.ExitCode == 0);
  assert(std::filesystem::exists(UnboundBefore));

  dnslab::RunSampleRequest Request{Root, Root, RunRoot, Sample, "sample-1", {}};
  const auto Bind9Run = Bind9.runSample(Request);
  assert(Bind9Run.ExitCode == 0);
  assert(std::filesystem::exists(RunRoot / "bind9.after.cache.txt"));

  const auto UnboundRun = Unbound.runSample(Request);
  assert(UnboundRun.ExitCode == 0);
  assert(std::filesystem::exists(RunRoot / "unbound.after.cache.txt"));

  const auto Bind9Oracle = Bind9.parseOracle(RunRoot / "bind9.stderr");
  assert(Bind9Oracle.ParseOk);
  const auto UnboundOracle = Unbound.parseOracle(RunRoot / "unbound.stderr");
  assert(UnboundOracle.ParseOk);

  const auto DnsmasqBuildResult = Dnsmasq.build(DnsmasqSource, DnsmasqBuild);
  assert(DnsmasqBuildResult.ExitCode == 0);
  assert(std::filesystem::exists(DnsmasqBinary));
  const auto DnsmasqPatchResult = Dnsmasq.applyPatch(DnsmasqSource, DnsmasqPatchTree);
  assert(DnsmasqPatchResult.ExitCode == 0);
  assert(std::filesystem::exists(DnsmasqSource / "nested" / "patched.txt"));

  dnslab::RunSampleRequest DnsmasqRequest{
      Root, DnsmasqBuild, RunRoot, Sample, "sample-1", {}};
  const auto DnsmasqRun = Dnsmasq.runSample(DnsmasqRequest);
  assert(DnsmasqRun.ExitCode == 0);
  assert(std::filesystem::exists(RunRoot / "dnsmasq.after.cache.txt"));
  const auto DnsmasqOracle = Dnsmasq.parseOracle(RunRoot / "dnsmasq.stderr");
  assert(DnsmasqOracle.ParseOk);

  const auto DnsmasqBefore = RunRoot / "dnsmasq.before.cache.txt";
  const auto DnsmasqDump = Dnsmasq.dumpCache(RunRoot, DnsmasqBefore);
  assert(DnsmasqDump.ExitCode == 0);
  assert(std::filesystem::exists(DnsmasqBefore));

  const auto SmartdnsBuildResult = Smartdns.build(SmartdnsSource, SmartdnsBuild);
  assert(SmartdnsBuildResult.ExitCode == 0);
  assert(std::filesystem::exists(SmartdnsBuild / "smartdns-build" / "src" / "smartdns"));
  const auto SmartdnsPartialBuild = Root / "smartdns-build-partial";
  std::filesystem::create_directories(SmartdnsPartialBuild / "smartdns-build");
  const auto SmartdnsPartialBuildResult =
      Smartdns.build(SmartdnsSource, SmartdnsPartialBuild);
  assert(SmartdnsPartialBuildResult.ExitCode == 0);
  assert(std::filesystem::exists(
      SmartdnsPartialBuild / "smartdns-build" / "src" / "smartdns"));
  ::setenv("DNSLAB_SMARTDNS_BUILD_ROOT", SmartdnsBuild.c_str(), 1);

  dnslab::RunSampleRequest SmartdnsRequest{
      Root, SmartdnsBuild, RunRoot, Sample, "sample-1", {}};
  const auto SmartdnsRun = Smartdns.runSample(SmartdnsRequest);
  assert(SmartdnsRun.ExitCode == 0);
  assert(std::filesystem::exists(RunRoot / "smartdns.after.cache.txt"));
  assert(std::filesystem::exists(RunRoot / "smartdns.native.log"));
  const auto SmartdnsOracle = Smartdns.parseOracle(RunRoot / "smartdns.stderr");
  assert(SmartdnsOracle.ParseOk);

  const auto SmartdnsBefore = RunRoot / "smartdns.before.cache.txt";
  const auto SmartdnsDump = Smartdns.dumpCache(RunRoot, SmartdnsBefore);
  assert(SmartdnsDump.ExitCode == 0);
  assert(std::filesystem::exists(SmartdnsBefore));
  assert(std::filesystem::exists(RunRoot / "smartdns.native.log"));

  const auto MaradnsBuildResult = Maradns.build(MaradnsSource, MaradnsBuild);
  assert(MaradnsBuildResult.ExitCode == 0);
  assert(std::filesystem::exists(MaradnsBuild / "deadwood-build" / "deadwood-github" / "src" / "Deadwood"));
  const auto MaradnsPartialBuild = Root / "maradns-build-partial";
  std::filesystem::create_directories(MaradnsPartialBuild / "deadwood-build");
  const auto MaradnsPartialBuildResult =
      Maradns.build(MaradnsSource, MaradnsPartialBuild);
  assert(MaradnsPartialBuildResult.ExitCode == 0);
  assert(std::filesystem::exists(
      MaradnsPartialBuild / "deadwood-build" / "deadwood-github" / "src" /
      "Deadwood"));
  ::setenv("DNSLAB_MARADNS_BUILD_ROOT", MaradnsBuild.c_str(), 1);
  dnslab::RunSampleRequest MaradnsRequest{
      Root, MaradnsBuild, RunRoot, Sample, "sample-1", {}};
  const auto MaradnsRun = Maradns.runSample(MaradnsRequest);
  assert(MaradnsRun.ExitCode == 0);
  assert(std::filesystem::exists(RunRoot / "maradns.after.cache.txt"));
  assert(std::filesystem::exists(RunRoot / "maradns.native.log"));
  const auto MaradnsOracle = Maradns.parseOracle(RunRoot / "maradns.stderr");
  assert(MaradnsOracle.ParseOk);
  const auto MaradnsBefore = RunRoot / "maradns.before.cache.txt";
  const auto MaradnsDump = Maradns.dumpCache(RunRoot, MaradnsBefore);
  assert(MaradnsDump.ExitCode == 0);
  assert(std::filesystem::exists(MaradnsBefore));
  assert(std::filesystem::exists(RunRoot / "maradns.native.log"));

  const auto KnotBefore = RunRoot / "knot-resolver.before.cache.txt";
  const auto KnotDump = Knot.dumpCache(RunRoot, KnotBefore);
  assert(KnotDump.ExitCode == 0);
  assert(std::filesystem::exists(KnotBefore));
  dnslab::RunSampleRequest KnotRequest{
      Root, Root, RunRoot, Sample, "sample-1", {}};
  const auto KnotRun = Knot.runSample(KnotRequest);
  assert(KnotRun.ExitCode == 0);
  assert(std::filesystem::exists(RunRoot / "knot-resolver.after.cache.txt"));
  const auto KnotOracle = Knot.parseOracle(RunRoot / "knot-resolver.stderr");
  assert(KnotOracle.ParseOk);

  const std::string OriginalPath =
      std::getenv("PATH") ? std::getenv("PATH") : "";
  ::setenv("PATH",
           (FakeBin.string() + (OriginalPath.empty() ? "" : ":" + OriginalPath))
               .c_str(),
           1);
  const auto KnotBuildResult =
      KnotBuildAdapter.build(KnotBuildSource, KnotBuildRoot);
  assert(KnotBuildResult.ExitCode == 0);
  assert(std::filesystem::exists(
      KnotBuildRoot / "knot-runtime" / "lib" / "knot-resolver" / "sandbox.lua"));
  assert(std::filesystem::exists(
      KnotBuildRoot / "knot-runtime" / "lib" / "knot-resolver" /
      "kres_modules" / "ta_update.lua"));
  assert(std::filesystem::exists(
      KnotBuildRoot / "knot-runtime" / "etc" / "knot-resolver" /
      "root.keys"));
  const auto KnotGeneratedRootKeysBuildResult =
      KnotBuildAdapter.build(KnotBuildGeneratedRootKeysSource,
                             KnotBuildGeneratedRootKeysRoot);
  if (OriginalPath.empty()) {
    ::unsetenv("PATH");
  } else {
    ::setenv("PATH", OriginalPath.c_str(), 1);
  }
  assert(KnotGeneratedRootKeysBuildResult.ExitCode == 0);
  assert(std::filesystem::exists(
      KnotBuildGeneratedRootKeysRoot / "knot-runtime" / "etc" /
      "knot-resolver" / "root.keys"));

  const auto Registry = dnslab::makeDefaultResolverRegistry(Root);
  const auto Names = Registry.names();
  assert(Names.size() == 6U);
  assert(std::find(Names.begin(), Names.end(), "bind9") != Names.end());
  assert(std::find(Names.begin(), Names.end(), "unbound") != Names.end());
  assert(std::find(Names.begin(), Names.end(), "maradns") != Names.end());
  assert(std::find(Names.begin(), Names.end(), "dnsmasq") != Names.end());
  assert(std::find(Names.begin(), Names.end(), "smartdns") != Names.end());
  assert(std::find(Names.begin(), Names.end(), "knot-resolver") != Names.end());

  const auto OriginalCwd = std::filesystem::current_path();
  std::filesystem::current_path(Root);
  ::setenv("DNSMASQ_HARNESS_SCRIPT", "dnsmasq-harness.sh", 1);
  const auto RelativeRegistry = dnslab::makeDefaultResolverRegistry(Root);
  std::filesystem::current_path(OriginalCwd);
  const auto &RelativeDnsmasq = RelativeRegistry.require("dnsmasq");
  dnslab::RunSampleRequest RelativeDnsmasqRequest{
      Root, DnsmasqBuild, RunRoot / "dnsmasq-relative", Sample, "sample-1", {}};
  const auto RelativeDnsmasqRun = RelativeDnsmasq.runSample(RelativeDnsmasqRequest);
  assert(RelativeDnsmasqRun.ExitCode == 0);
  assert(std::filesystem::exists(RunRoot / "dnsmasq-relative" / "dnsmasq.stderr"));
  ::unsetenv("DNSMASQ_HARNESS_SCRIPT");

  // Native C++ harness verification with zero external harness script
  ::unsetenv("KNOT_RESOLVER_HARNESS_SCRIPT");
  ::unsetenv("SMARTDNS_HARNESS_SCRIPT");
  dnslab::KnotResolverAdapter NativeKnot(dnslab::KnotResolverAdapterConfig{
      Root, std::nullopt, std::nullopt, KnotBinary});
  const auto NativeKnotCache = RunRoot / "native-knot" / "before.cache.txt";
  const auto NativeKnotDump =
      NativeKnot.dumpCache(RunRoot / "native-knot", NativeKnotCache);
  assert(NativeKnotDump.ExitCode == 0);
  assert(std::filesystem::exists(NativeKnotCache));
  assert(std::filesystem::file_size(NativeKnotCache) > 0U);
  const auto NativeKnotOracle =
      NativeKnot.parseOracle(RunRoot / "native-knot" / "knot-resolver.stderr");
  assert(NativeKnotOracle.ParseOk);

  dnslab::SmartdnsResolverAdapter NativeSmartdns(dnslab::SmartdnsAdapterConfig{
      Root, 2, std::nullopt, SmartdnsSource,
      SmartdnsBuild / "smartdns-build" / "src" / "smartdns"});
  const auto NativeSmartdnsCache =
      RunRoot / "native-smartdns" / "before.cache.txt";
  const auto NativeSmartdnsDump =
      NativeSmartdns.dumpCache(RunRoot / "native-smartdns", NativeSmartdnsCache);
  assert(NativeSmartdnsDump.ExitCode == 0);
  assert(std::filesystem::file_size(NativeSmartdnsCache) == 48U);
  const auto NativeSmartdnsOracle = NativeSmartdns.parseOracle(
      RunRoot / "native-smartdns" / "smartdns.stderr");
  assert(NativeSmartdnsOracle.ParseOk);

  std::filesystem::permissions(
      UnboundBinary,
      std::filesystem::perms::owner_read |
          std::filesystem::perms::owner_write |
          std::filesystem::perms::group_read,
      std::filesystem::perm_options::replace);
  bool NonExecutableRejected = false;
  try {
    Unbound.dumpCache(RunRoot / "unbound-nonexec",
                      RunRoot / "unbound-nonexec.cache.txt");
  } catch (const dnslab::ResolverExecutableError &Error) {
    NonExecutableRejected = true;
    assert(Error.executablePath() == UnboundBinary);
  }
  assert(NonExecutableRejected);

  const auto MissingBinary = Root / "missing" / "unbound-fuzzme";
  dnslab::UnboundResolverAdapter MissingUnbound(dnslab::UnboundAdapterConfig{
      Root, ResponseCorpus, 5, std::nullopt, MissingBinary});
  bool MissingExecutableRejected = false;
  try {
    MissingUnbound.dumpCache(RunRoot / "unbound-missing",
                             RunRoot / "unbound-missing.cache.txt");
  } catch (const dnslab::ResolverExecutableError &Error) {
    MissingExecutableRejected = true;
    assert(Error.executablePath() == MissingBinary);
  }
  assert(MissingExecutableRejected);

  std::filesystem::remove_all(Root);
  return 0;
}
