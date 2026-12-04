#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#pragma comment(lib, "shell32.lib")
#include "test.hpp"
#include "flan/hex.hpp"
#include "flan/validate.hpp"
#include "flan/shim_cmdline.h"
#include <cwchar>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

	struct NameCase {
		const char* input;
		bool ok;
	};

	void nameTable(const char* function, bool (*validator)(const std::string&), const std::vector<NameCase>& cases) {
		for (const NameCase& c : cases) {
			check(validator(c.input) == c.ok, std::string(function) + "(\"" + c.input + "\")", c.ok ? "expected ok" : "expected deny");
		}
	}

	struct PathCase {
		const char* input;
		bool ok;
		const char* expected;
	};
}

void runValidateTests() {
	beginSuite("isSafeName");
	nameTable("isSafeName", isSafeName, {
		{ "ripgrep", true }, { "rg.exe", true }, { "a_b-c.1", true }, { "15.2.0", true }, { "UPPER", true },
		{ "", false }, { ".hidden", false }, { "-flag", false }, { "dot.", false }, { "..", false }, { ".", false },
		{ "a/b", false }, { "a\\b", false }, { "a b", false }, { "a\"b", false }, { "a&b", false }, { "a:b", false },
		{ "a;b", false }, { "a+b", false }, { "a*b", false },
		{ "CON", false }, { "con", false }, { "Nul.txt", false }, { "COM1", false }, { "lpt9.log", false },
		{ "COM0", true }, { "COM10", true }, { "CONSOLE", true },
	});
	check(isSafeName(std::string(MAX_NAME_LENGTH, 'a')), "isSafeName(64 chars)");
	check(!isSafeName(std::string(MAX_NAME_LENGTH + 1, 'a')), "isSafeName(65 chars) denied");
	check(!isSafeName(std::string("a\0b", 3)), "isSafeName(embedded NUL) denied");

	// Имя ярлыка (этап 5): печатный ASCII, имя файла <имя>.lnk.
	beginSuite("isSafeShortcutName");
	nameTable("isSafeShortcutName", isSafeShortcutName, {
		{ "Throne", true }, { "Ghidra 12", true }, { "Tool (x64)", true }, { "a-b_c.d e", true },
		{ "", false }, { " lead", false }, { "trail ", false }, { "dot.", false }, { "a\\b", false }, { "a/b", false },
		{ "a:b", false }, { "a*b", false }, { "a?b", false }, { "a\"b", false }, { "a<b", false }, { "a|b", false },
		{ "a;b", false }, { "con", false }, { "Ghidra\t", false }, { "\xD0\xA2", false },
	});
	check(isSafeShortcutName(std::string(MAX_SHORTCUT_NAME_LENGTH, 'a')) && !isSafeShortcutName(std::string(MAX_SHORTCUT_NAME_LENGTH + 1, 'a')),
		"shortcut name length limit");

	// persist (этап 5): не вложены, не задевают файлы команд.
	beginSuite("parsePersistList");
	{
		const std::vector<std::string> bins = { "Throne.exe", "bin\\helper.exe" };
		std::vector<std::string> out;
		check(parsePersistList("config\nThrone.ini\nbin\\data\n", bins, out) && out.size() == 3, "valid list", std::to_string(out.size()));
		check(parsePersistList("", bins, out) && out.empty(), "empty field");
		check(!parsePersistList("throne.exe\n", bins, out), "a command's file (case-insensitive)");
		check(!parsePersistList("BIN\n", bins, out), "a folder holding a command");
		check(!parsePersistList("config\nconfig\\x\n", bins, out) && !parsePersistList("config\\x\nconfig\n", bins, out), "nested, either order");
		check(parsePersistList("config\nconfig2\n", bins, out), "a common prefix is not nesting");
		check(!parsePersistList("a\n\nb\n", bins, out), "empty line");
		check(!parsePersistList("C:\\x\n", bins, out), "absolute path");
		std::string seventeen;
		for (int i = 0; i < 17; i++) seventeen += "p" + std::to_string(i) + "\n";
		check(!parsePersistList(seventeen, bins, out), "17 paths");
	}

	// exclude (этап 5): как persist, плюс иконки ярлыков и пересечение с persist в обе стороны.
	beginSuite("parseExcludeList");
	{
		const std::vector<std::string> bins = { "Throne.exe", "bin\\helper.exe" };
		const std::vector<std::string> icons = { "res\\app.ico" };
		const std::vector<std::string> persist = { "config", "data\\cache" };
		std::vector<std::string> out;
		check(parseExcludeList("updater.exe\nbin\\uninstall.exe\nres\\other.ico\ndata\\logs\n", bins, icons, persist, out) && out.size() == 4,
			"valid list", std::to_string(out.size()));
		check(parseExcludeList("", bins, icons, persist, out) && out.empty(), "empty field");
		check(!parseExcludeList("THRONE.EXE\n", bins, icons, persist, out), "a command's file (case-insensitive)");
		check(!parseExcludeList("bin\n", bins, icons, persist, out), "a folder holding a command");
		check(!parseExcludeList("res\n", bins, icons, persist, out) && !parseExcludeList("res\\app.ico\n", bins, icons, persist, out),
			"a shortcut icon or its folder");
		check(!parseExcludeList("config\n", bins, icons, persist, out), "a persist path");
		check(!parseExcludeList("config\\defaults.ini\n", bins, icons, persist, out), "inside a persist path");
		check(!parseExcludeList("data\n", bins, icons, persist, out), "a folder holding a persist path");
		check(parseExcludeList("config2\nbin2\n", bins, icons, persist, out), "a common prefix is not nesting");
		check(!parseExcludeList("docs\nDOCS\\a.txt\n", bins, icons, persist, out), "nested, case-insensitive");
		check(!parseExcludeList("updater.exe", bins, icons, persist, out), "without a newline");
		std::string seventeen;
		for (int i = 0; i < 17; i++) seventeen += "p" + std::to_string(i) + "\n";
		check(!parseExcludeList(seventeen, bins, icons, persist, out), "17 paths");
		check(pathCovers("a\\b", "A\\B\\c") && pathCovers("a", "a") && !pathCovers("a", "ab") && !pathCovers("a\\b", "a"), "pathCovers");
	}

	// Подстановки, команды и env (этап 5).
	beginSuite("templates");
	{
		const std::vector<std::string> none;
		const std::vector<std::string> jdk = { "temurin-jdk" };
		check(isSafeTemplate("-jar \"$dir\\app.jar\"", none) && isSafeTemplate("$persist;%PATH%", none) && isSafeTemplate("cost $$5", none),
			"$dir, $persist, $$ and %VAR%");
		check(isSafeTemplate("$dir(temurin-jdk)\\bin", jdk) && !isSafeTemplate("$dir(temurin-jdk)\\bin", none) &&
			!isSafeTemplate("$dir(other)", jdk), "$dir(name) only for a dependency");
		check(!isSafeTemplate("$home", none) && !isSafeTemplate("5$", none) && !isSafeTemplate("$dir(", jdk), "unknown or broken '$'");
		check(!isSafeTemplate("a\tb", none) && !isSafeTemplate("a\nb", none) && !isSafeTemplate("\xD0\xA2", none), "control and non-ASCII characters");
		check(!isSafeTemplate(std::string(MAX_TEMPLATE_LENGTH + 1, 'a'), none), "too long");

		const std::vector<std::string> bins = { "app.exe", "tools\\helper.exe" };
		std::vector<CommandSpec> specs;
		check(parseCommandSpecs("app\tapp.exe\t-x\nhelp\ttools\\helper.exe\t\n", bins, none, false, specs) && specs.size() == 2 &&
			specs[0].args == "-x" && specs[1].name == "help", "command specs");
		check(parseCommandSpecs("java\t$dir(temurin-jdk)\\bin\\java.exe\t-jar \"$dir\\a.jar\"\napp\tapp.exe\t\nh\ttools\\helper.exe\t\n", bins, jdk, false, specs),
			"a command that runs a dependency's file");
		check(!parseCommandSpecs("app\tapp.exe\t\n", bins, none, false, specs), "every bins file needs a command");
		check(!parseCommandSpecs("app\tapp.exe\t\nApp\ttools\\helper.exe\t\n", bins, none, false, specs), "duplicate command names");
		check(!parseCommandSpecs("flan\tapp.exe\t\nh\ttools\\helper.exe\t\n", bins, none, false, specs), "the name flan");
		check(!parseCommandSpecs("app\tother.exe\t\nh\ttools\\helper.exe\t\n", bins, none, false, specs), "a path outside bins");
		check(!parseCommandSpecs("app\tapp.exe\t$home\nh\ttools\\helper.exe\t\n", bins, none, false, specs), "bad args");
		check(!parseCommandSpecs("s\trun.bat\t\n", { "run.bat" }, none, false, specs) && parseCommandSpecs("s\trun.bat\t\n", { "run.bat" }, none, true, specs),
			"scripts only with CAP_SCRIPT");

		std::vector<std::pair<std::string, std::string>> env;
		check(parseEnvList("JAVA_HOME\t$dir\nPATH\t$dir\\bin;%PATH%\n", none, env) && env.size() == 2 && env[1].second == "$dir\\bin;%PATH%",
			"env list");
		check(!parseEnvList("1X\tv\n", none, env) && !parseEnvList("A-B\tv\n", none, env) && !parseEnvList("A\tv\na\tw\n", none, env),
			"env names: no leading digit, no '-', no repeats (case-insensitive)");
		check(!parseEnvList("A\t$home\n", none, env) && !parseEnvList("A\tv", none, env), "env values and line ends");
	}
	{
		// quoteArgument даёт ровно то, что потом разберёт CommandLineToArgvW.
		bool allRoundTrip = true;
		std::string failed;
		for (const char* arg : { "plain", "with space", "", "a\"b", "trail\\", "trail\\ space\\", "\\\\server\\x", "$dir\\a.jar", "x\\\"y" }) {
			const std::string line = "prog " + quoteArgument(arg);
			int count = 0;
			const std::wstring wide(line.begin(), line.end());
			LPWSTR* argv = CommandLineToArgvW(wide.c_str(), &count);
			const bool same = argv != nullptr && count == 2 && std::wstring(argv[1]) == std::wstring(arg, arg + std::strlen(arg));
			if (argv != nullptr) {
				LocalFree(argv);
			}
			if (!same) {
				allRoundTrip = false;
				failed += std::string(arg) + " | ";
			}
		}
		check(allRoundTrip, "quoteArgument round-trips through CommandLineToArgvW", failed);
	}

	beginSuite("depends");
	{
		std::vector<std::string> out;
		check(parseDependsList("", "x", out) && out.empty(), "empty");
		check(parseDependsList("temurin-jdk\nfd\n", "ghidra", out) && out.size() == 2 && out[1] == "fd", "two names");
		check(!parseDependsList("ghidra\n", "ghidra", out) && !parseDependsList("flan\n", "x", out) && !parseDependsList("a\nA\n", "x", out) &&
			!parseDependsList("a\na\n", "x", out) && !parseDependsList("a", "x", out) && !parseDependsList("\n", "x", out) &&
			!parseDependsList("..\n", "x", out), "self, flan, case, repeats, line ends, bad names");
	}

	// Скрипты (этап 5): разбор хвоста командной строки и экранирование для cmd (shim_cmdline.h).
	beginSuite("script arguments");
	{
		check(shimIsScript(L"a\\run.bat", 9) && shimIsScript(L"RUN.CMD", 7) && !shimIsScript(L"run.exe", 7) && !shimIsScript(L"bat", 3) &&
			!shimIsScript(L"x.batx", 6), "script extensions");
		check(isScriptPath("support\\ghidraRun.bat") && isScriptPath("x.CMD") && !isScriptPath("x.exe") && !isScriptPath(".bat"),
			"isScriptPath");
		check(commandNameFromBin("run.bat") == "" && commandNameFromBin("run.bat", true) == "run" && commandNameFromBin("a\\b.Cmd", true) == "b",
			"script command names only with scripts");
		std::vector<std::string> bins;
		check(!parseBinList("run.bat", bins) && parseBinList("run.bat;tool.exe", bins, true) && !parseBinList("run.bat;run.exe", bins, true),
			"bins with scripts; run.bat and run.exe are one command");

		auto escaped = [](const wchar_t* tail, bool& ok) {
			const int size = (int)std::wcslen(tail);
			std::vector<wchar_t> arg(size + 1);
			std::vector<wchar_t> out(shimEscapedBound(size));
			int written = 0;
			ok = shimAppendArgsForCmd(tail, arg.data(), out.data(), written);
			return std::wstring(out.data(), written);
		};
		struct Case { const wchar_t* tail; const wchar_t* expected; const char* label; };
		const Case cases[] = {
			{ L"", L"", "no arguments" },
			{ L"  plain C:\\x\\y.txt  ", L" plain C:\\x\\y.txt", "plain arguments stay unquoted" },
			{ L" \"a b\"", L" \"a b\"", "a space" },
			{ L" \"\"", L" \"\"", "an empty argument" },
			{ L" x&calc", L" \"x&calc\"", "& is quoted" },
			{ L" ^caret |pipe <in >out (p)", L" \"^caret\" \"|pipe\" \"<in\" \">out\" \"(p)\"", "cmd metacharacters" },
			{ L" %PATH%", L" \"%%cd:~,%PATH%%cd:~,%\"", "% cannot expand" },
			{ L" a\\\"b", L" \"a\"\"b\"", "\\\" is a literal quote; inside cmd quotes it is doubled" },
			{ L" \"f\"\"g\"", L" \"f\"\"g\"", "\"\" inside quotes" },
			{ L" \"trail\\\\\"", L" \"trail\\\\\"", "a trailing backslash is quoted and doubled" },
			{ L" a\\\\b", L" a\\\\b", "backslashes not before a quote stay" },
			{ L" !bang!", L" \"!bang!\"", "!" },
		};
		for (const Case& c : cases) {
			bool ok = false;
			const std::wstring result = escaped(c.tail, ok);
			std::string shown;
			for (const wchar_t ch : result) {
				shown += ch < 0x80 ? (char)ch : '?';
			}
			check(ok && result == c.expected, c.label, shown);
		}
		bool ok = true;
		escaped(L" \"a\nb\"", ok);
		check(!ok, "LF refused");
		escaped(L" a\rb", ok);
		check(!ok, "CR refused");
		std::vector<wchar_t> out(64);
		int written = 0;
		shimEscapeForCmd(L"C:\\x\\run.bat", 12, true, out.data(), written);
		check(std::wstring(out.data(), written) == L"\"C:\\x\\run.bat\"", "the script itself is always quoted");
	}

	// Версия (с 0.5.0): как isSafeName, но с '+'.
	beginSuite("isSafeVersion");
	nameTable("isSafeVersion", isSafeVersion, {
		{ "25.0.1+8", true }, { "1.0+build.5", true }, { "15.2.0", true }, { "1.0-rc1", true },
		{ "+1", true }, { "", false }, { ".1", false }, { "-1", false }, { "1.", false },
		{ "1 0", false }, { "1/0", false }, { "1\\0", false }, { "..", false }, { "1;0", false },
		{ "1%2B8", false }, { "con", false }, { "1&0", false }, { "1\"0", false },
	});

	beginSuite("isSafePackageName");
	nameTable("isSafePackageName", isSafePackageName, {
		{ "ripgrep", true }, { "7zip", true }, { "python3.12", true },
		{ "RipGrep", false }, { "A", false }, { "con", false }, { "..", false },
	});

	beginSuite("normalizeRelativePath");
	const std::vector<PathCase> paths = {
		{ "rg.exe", true, "rg.exe" },
		{ "ripgrep-13.0.0-x86_64-pc-windows-msvc/rg.exe", true, "ripgrep-13.0.0-x86_64-pc-windows-msvc\\rg.exe" },
		{ "bin\\tool.exe", true, "bin\\tool.exe" },
		{ "jdk-25.0.5.1+2/bin/java.exe", true, "jdk-25.0.5.1+2\\bin\\java.exe" },			// '+' — с этапа 5
		{ "../evil.exe", false, "" },
		{ "a/+b/../c.exe", false, "" },
		{ "a b/c.exe", false, "" },
		{ "a/../../evil.exe", false, "" },
		{ "..\\..\\Startup\\evil.exe", false, "" },
		{ "C:\\Windows\\evil.exe", false, "" },
		{ "/abs/evil.exe", false, "" },
		{ "\\\\server\\share\\evil.exe", false, "" },
		{ "dir/", false, "" },
		{ "a//b.exe", false, "" },
		{ "dir/CON", false, "" },
		{ "dir/evil.exe.", false, "" },
		{ "a\" & calc & \"", false, "" },
		{ "1/2/3/4/5/6/7/8/9.exe", false, "" },
		{ "", false, "" },
	};
	for (const PathCase& c : paths) {
		std::string normalized;
		const bool ok = normalizeRelativePath(c.input, normalized);
		check(ok == c.ok && (!ok || normalized == c.expected), std::string("normalizeRelativePath(\"") + c.input + "\")",
			"got " + std::string(ok ? "ok \"" + normalized + "\"" : "deny"));
	}
	std::string tooLong;
	check(!normalizeRelativePath(std::string(MAX_RELATIVE_PATH_LENGTH + 1, 'a'), tooLong), "normalizeRelativePath(too long) denied");

	beginSuite("isCanonicalRelativePath");
	check(isCanonicalRelativePath("a\\b.exe"), "canonical a\\b.exe");
	check(!isCanonicalRelativePath("a/b.exe"), "non-canonical a/b.exe");
	check(!isCanonicalRelativePath(""), "empty is not canonical");

	beginSuite("isSafeDescription");
	check(isSafeDescription(""), "empty ok");
	check(isSafeDescription("Recursively search directories"), "plain text ok");
	check(isSafeDescription("\xD0\x9F\xD0\xBE\xD0\xB8\xD1\x81\xD0\xBA"), "UTF-8 Cyrillic ok");
	check(isSafeDescription(std::string(MAX_DESCRIPTION_LENGTH, 'x')), "100 bytes ok");
	check(!isSafeDescription(std::string(MAX_DESCRIPTION_LENGTH + 1, 'x')), "101 bytes denied");
	check(!isSafeDescription("red \x1b[31m"), "ESC denied");
	check(!isSafeDescription("line\nbreak"), "newline denied");
	check(!isSafeDescription(std::string("a\x7f")), "DEL denied");

	beginSuite("isSafePackageUrl");
	nameTable("isSafePackageUrl", isSafePackageUrl, {
		{ "https://github.com/BurntSushi/ripgrep/releases/download/15.2.0/a.zip", true },
		{ "HTTPS://example.com/a.zip", true },
		{ "https://example.com/a.zip?token=abc&x=1", true },
		{ "http://example.com/a.zip", false },
		{ "https://", false },
		{ "ftp://example.com/a.zip", false },
		{ "https://example.com/a b.zip", false },
		{ "https://github.com/a/b/releases/latest/download/a.zip", false },
		{ "https://github.com/a/b/releases/LATEST/download/a.zip", false },
		{ "https://example.com/\xD0\xBF.zip", false },
	});
	check(!isSafePackageUrl("https://example.com/" + std::string(MAX_URL_LENGTH, 'a')), "isSafePackageUrl(too long) denied");

	beginSuite("commandNameFromBin");
	check(commandNameFromBin("rg.exe") == "rg", "rg.exe -> rg");
	check(commandNameFromBin("bin\\Tool.EXE") == "Tool", "bin\\Tool.EXE -> Tool");
	check(commandNameFromBin("rg.bat").empty(), "rg.bat -> none");
	check(commandNameFromBin(".exe").empty(), ".exe -> none");
	check(commandNameFromBin("a..exe").empty(), "a..exe -> none (trailing dot)");
	check(commandNameFromBin("con.exe").empty(), "con.exe -> none (device)");

	beginSuite("parseBinList");
	std::vector<std::string> bins;
	check(parseBinList("rg.exe", bins) && bins.size() == 1, "single");
	check(parseBinList("bin\\a.exe;bin\\b.exe", bins) && bins.size() == 2 && bins[1] == "bin\\b.exe", "two");
	check(parseBinList("a.exe;b.exe;c.exe;d.exe;e.exe;f.exe;g.exe;h.exe", bins) && bins.size() == 8, "eight");
	check(!parseBinList("a.exe;b.exe;c.exe;d.exe;e.exe;f.exe;g.exe;h.exe;i.exe", bins) && bins.empty(), "nine denied");
	check(!parseBinList("", bins), "empty denied");
	check(!parseBinList("rg.exe;", bins), "trailing ';' denied");
	check(!parseBinList("a\\rg.exe;b\\RG.EXE", bins), "duplicate command (case-insensitive) denied");
	check(!parseBinList("bin/rg.exe", bins), "non-canonical denied");
	check(!parseBinList("rg", bins), "no .exe denied");

	beginSuite("hex");
	const uint8_t bytes[4] = { 0x00, 0x7f, 0xab, 0xff };
	check(toHex(bytes, 4) == "007fabff", "toHex");
	uint8_t out[4] = {};
	check(fromHex("007FABff", out, 4) && out[2] == 0xab && out[3] == 0xff, "fromHex mixed case");
	uint8_t untouched[2] = { 1, 2 };
	check(!fromHex("0g", untouched, 1) && untouched[0] == 1, "fromHex bad digit denied, output untouched");
	check(!fromHex("abc", untouched, 2), "fromHex wrong length denied");
}
