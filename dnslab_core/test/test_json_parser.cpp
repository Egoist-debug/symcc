#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/transcript.hpp"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::filesystem::path makeTempDir(const std::string &Name) {
  const auto Dir = std::filesystem::temp_directory_path() / Name;
  std::filesystem::remove_all(Dir);
  std::filesystem::create_directories(Dir);
  return Dir;
}

template <typename Fn> void expectThrows(Fn &&Callback) {
  bool Threw = false;
  try {
    Callback();
  } catch (const std::exception &) {
    Threw = true;
  }
  assert(Threw);
}

std::string readTextFile(const std::filesystem::path &Path) {
  std::ifstream Input(Path, std::ios::binary);
  assert(Input.good());
  return std::string((std::istreambuf_iterator<char>(Input)),
                     std::istreambuf_iterator<char>());
}

} // namespace

int main() {
  // 1. Nested object / array / strict type separation
  {
    const auto Parsed = dnslab::json::parse(
        R"({"null_v": null, "bool_t": true, "bool_f": false, "int_v": 42, "neg_i": -7, "dbl_v": 1.0, "exp_v": 2.5e-3, "str_v": "42", "arr": [1, 1.0, true, "1"], "nested": {"ok": [false, null]}})");
    const auto *Obj = std::get_if<dnslab::json::Value::Object>(&Parsed.storage());
    assert(Obj != nullptr);
    assert(std::holds_alternative<std::nullptr_t>(Obj->at("null_v").storage()));
    assert(std::get<bool>(Obj->at("bool_t").storage()) == true);
    assert(std::get<bool>(Obj->at("bool_f").storage()) == false);
    assert(std::get<std::int64_t>(Obj->at("int_v").storage()) == 42);
    assert(std::get<std::int64_t>(Obj->at("neg_i").storage()) == -7);
    assert(std::holds_alternative<double>(Obj->at("dbl_v").storage()));
    assert(std::get<double>(Obj->at("dbl_v").storage()) == 1.0);
    assert(std::holds_alternative<double>(Obj->at("exp_v").storage()));
    assert(std::get<std::string>(Obj->at("str_v").storage()) == "42");

    // Strict helpers reject wrong types
    assert(dnslab::json::getStrictInt64(&Obj->at("bool_t")) == std::nullopt);
    assert(dnslab::json::getStrictInt64(&Obj->at("dbl_v")) == std::nullopt);
    assert(dnslab::json::getStrictInt64(&Obj->at("str_v")) == std::nullopt);
    assert(dnslab::json::getStrictDouble(&Obj->at("bool_t")) == std::nullopt);
    assert(dnslab::json::getStrictDouble(&Obj->at("str_v")) == std::nullopt);
    assert(dnslab::json::getStrictDouble(&Obj->at("int_v")).value() == 42.0);
    assert(dnslab::json::getStrictBool(&Obj->at("int_v")) == std::nullopt);

    const auto &Arr = std::get<dnslab::json::Value::Array>(Obj->at("arr").storage());
    assert(Arr.size() == 4U);
    assert(std::holds_alternative<std::int64_t>(Arr[0].storage()));
    assert(std::holds_alternative<double>(Arr[1].storage()));
    assert(std::holds_alternative<bool>(Arr[2].storage()));
    assert(std::holds_alternative<std::string>(Arr[3].storage()));
  }

  // 2. Integer INT64_MAX boundary & overflow fallback to double
  {
    const auto MaxInt = dnslab::json::parse("9223372036854775807");
    assert(std::holds_alternative<std::int64_t>(MaxInt.storage()));
    assert(std::get<std::int64_t>(MaxInt.storage()) ==
           std::numeric_limits<std::int64_t>::max());

    const auto OverflowInt = dnslab::json::parse("9223372036854775808");
    assert(std::holds_alternative<double>(OverflowInt.storage()));
    assert(dnslab::json::getStrictInt64(&OverflowInt) == std::nullopt);
  }

  // 3. Escapes & UTF-8 surrogate pairs
  {
    const auto Parsed = dnslab::json::parse(
        R"({"esc":"\"\\\/\b\f\n\r\t","bmp":"\u4e2d\u6587","emoji":"\uD83D\uDE00"})");
    const auto &Obj = std::get<dnslab::json::Value::Object>(Parsed.storage());
    assert(std::get<std::string>(Obj.at("esc").storage()) ==
           "\"\\/\b\f\n\r\t");
    assert(std::get<std::string>(Obj.at("bmp").storage()) == "中文");
    assert(std::get<std::string>(Obj.at("emoji").storage()) == "\xF0\x9F\x98\x80");
  }

  // 4. Malformed JSON & invalid UTF-8 rejections
  {
    expectThrows([] { dnslab::json::parse(""); });
    expectThrows([] { dnslab::json::parse("{broken"); });
    expectThrows([] { dnslab::json::parse("{}{}"); });
    expectThrows([] { dnslab::json::parse("[1, 2,]"); });
    expectThrows([] { dnslab::json::parse("{\"a\": 1,}"); });
    expectThrows([] { dnslab::json::parse("1."); });
    expectThrows([] { dnslab::json::parse("1e"); });
    expectThrows([] { dnslab::json::parse("1e+"); });
    expectThrows([] { dnslab::json::parse("01"); });
    expectThrows([] { dnslab::json::parse("-01"); });
    expectThrows([] { dnslab::json::parse("+1"); });
    expectThrows([] { dnslab::json::parse("\"line\nbreak\""); });
    expectThrows([] { dnslab::json::parse("\"\\uD800\""); });
    expectThrows([] { dnslab::json::parse("\"\\uDC00\""); });
    expectThrows([] { dnslab::json::parse("\"\xff\xfe\""); });
  }

  // 5. Ported test_dns_diff_io.py behaviors (fallback + required + atomic write)
  {
    const auto Root = makeTempDir("dnslab_json_parser_io_test");

    // missing fallback
    const auto MissingRes =
        dnslab::json::loadJsonObjectWithFallback(Root / "missing.json");
    assert(MissingRes.Downgraded);
    assert(MissingRes.Status == "missing");
    assert(MissingRes.Data.empty());

    // corrupt fallback & type_mismatch fallback
    {
      std::ofstream Out(Root / "corrupt.json", std::ios::binary);
      Out << "{broken";
    }
    const auto CorruptRes =
        dnslab::json::loadJsonObjectWithFallback(Root / "corrupt.json");
    assert(CorruptRes.Downgraded);
    assert(CorruptRes.Status == "corrupt_fallback");
    assert(CorruptRes.Data.empty());

    {
      std::ofstream Out(Root / "mismatch.json", std::ios::binary);
      Out << "[]";
    }
    const auto MismatchRes =
        dnslab::json::loadJsonObjectWithFallback(Root / "mismatch.json");
    assert(MismatchRes.Downgraded);
    assert(MismatchRes.Status == "type_mismatch_fallback");
    assert(MismatchRes.Data.empty());

    // atomicWriteJson roundtrip
    const auto OutPath = Root / "nested" / "state.json";
    dnslab::json::Value::Object Payload{{"key", "值"}, {"count", 3}};
    dnslab::json::atomicWriteJson(OutPath, dnslab::json::Value(Payload));
    const std::string Written = readTextFile(OutPath);
    assert(!Written.empty() && Written.back() == '\n');
    const auto Loaded = dnslab::json::loadRequiredJsonObject(OutPath);
    assert(std::get<std::string>(Loaded.at("key").storage()) == "值");
    assert(std::get<std::int64_t>(Loaded.at("count").storage()) == 3);

    // loadRequiredJsonObject error statuses
    auto assertRequiredStatus = [](const std::filesystem::path &Path,
                                   const std::string &ExpectedStatus) {
      bool Threw = false;
      try {
        (void)dnslab::json::loadRequiredJsonObject(Path);
      } catch (const dnslab::json::JsonArtifactError &Err) {
        Threw = true;
        assert(Err.status() == ExpectedStatus);
      }
      assert(Threw);
    };

    assertRequiredStatus(Root / "missing.json", "missing");
    assertRequiredStatus(Root / "corrupt.json", "corrupt_fallback");
    assertRequiredStatus(Root / "mismatch.json", "type_mismatch_fallback");

    {
      std::ofstream Out(Root / "invalid-utf8.json", std::ios::binary);
      const char Raw[] = {'\xff', '\xfe', '{', 'b', 'r', 'o', 'k', 'e', 'n', '}'};
      Out.write(Raw, sizeof(Raw));
    }
    assertRequiredStatus(Root / "invalid-utf8.json", "utf8_decode_error");

    std::filesystem::create_directories(Root / "directory.json");
    assertRequiredStatus(Root / "directory.json", "read_error");

    // Streaming Sha1Hasher / Sha256Hasher consistency checks
    const std::vector<uint8_t> Bytes{'D', 'S', 'T', '1', '\x00', '\x01', '\x02'};
    dnslab::Sha1Hasher H1;
    H1.update(Bytes.data(), 3);
    H1.update(Bytes.data() + 3, Bytes.size() - 3);
    assert(H1.finalHex() == dnslab::sha1Hex(Bytes));

    dnslab::Sha256Hasher H256;
    H256.update(Bytes.data(), 2);
    H256.update(Bytes.data() + 2, Bytes.size() - 2);
    assert(H256.finalHex() == dnslab::sha256Hex(Bytes));
    assert(dnslab::sha256FileHex(OutPath) ==
           dnslab::sha256Hex(
               std::vector<uint8_t>(Written.begin(), Written.end())));

    std::filesystem::remove_all(Root);
  }

  return 0;
}
