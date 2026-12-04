#include "test.hpp"
#include "core/index_state.hpp"
#include "core/receipt.hpp"
#include "flan/validate.hpp"
#include "core/shim.hpp"
#include "flan/format.hpp"
#include <functional>
#include <string>

// Квитанции (DESIGN.md §7.5) и .bat-прослойки этапа 1: из обоих файлов на диске
// строятся пути для удаления, поэтому всё, что не проходит проверку, — повреждение.

namespace {

	Receipt sampleReceipt() {
		Receipt r;
		r.name = "ripgrep";
		r.version = "15.2.0";
		r.dir = "15.2.0";
		r.arch = ARCH_X64;
		r.sha256 = "71b2fef860abe467217a538ff31de02f5258807c0129f771846f87bd029aafc5";
		r.bins = { "rg.exe" };
		r.installedAt = "2026-11-21T12:00:00Z";
		return r;
	}

	// Текст квитанции с одной изменённой строкой "key=..." (или без неё, если value пусто).
	std::string withLine(const std::string& key, const std::string& value, bool remove = false) {
		const std::string text = formatReceipt(sampleReceipt());
		std::string out;
		size_t start = 0;
		while (start < text.size()) {
			const size_t end = text.find('\n', start);
			const std::string line = text.substr(start, end - start);
			if (line.compare(0, key.size() + 1, key + "=") == 0) {
				if (!remove) out += key + "=" + value + "\n";
			}
			else {
				out += line + "\n";
			}
			start = end + 1;
		}
		return out;
	}

	void expectCorrupt(const std::string& label, const std::string& text) {
		Receipt r;
		std::string error;
		const bool ok = parseReceipt(text, r, error);
		check(!ok, label, ok ? "ACCEPTED" : error);
	}
}

void runReceiptTests() {
	beginSuite("receipt");
	{
		const Receipt original = sampleReceipt();
		Receipt parsed;
		std::string error;
		const bool ok = parseReceipt(formatReceipt(original), parsed, error);
		check(ok && parsed.name == original.name && parsed.version == original.version && parsed.dir == original.dir &&
			parsed.arch == original.arch && parsed.sha256 == original.sha256 && parsed.bins == original.bins &&
			parsed.installedAt == original.installedAt, "round trip", error);
	}
	{
		Receipt r = sampleReceipt();
		r.dir = "15.2.0-71b2fef8";
		r.bins = { "bin\\a.exe", "b.exe" };
		Receipt parsed;
		std::string error;
		check(parseReceipt(formatReceipt(r), parsed, error) && parsed.dir == "15.2.0-71b2fef8" &&
			parsed.bins.size() == 2 && parsed.bins[0] == "bin\\a.exe", "suffixed dir and two bins", error);
	}
	{
		// '+' в версии и в каталоге версии (с 0.5.0, DESIGN.md §5.2): JDK 25.0.1+8.
		Receipt r = sampleReceipt();
		r.version = "25.0.1+8";
		r.dir = "25.0.1+8";
		Receipt parsed;
		std::string error;
		check(parseReceipt(formatReceipt(r), parsed, error) && parsed.version == "25.0.1+8" && parsed.dir == "25.0.1+8",
			"version and dir with '+'", error);
		r.dir = "25.0.1 8";
		check(!parseReceipt(formatReceipt(r), parsed, error), "dir with a space rejected");
	}
	{
		// Ярлыки (с этапа 5): имена через ';'; без ярлыков строки нет вовсе.
		Receipt r = sampleReceipt();
		check(formatReceipt(r).find("shortcuts=") == std::string::npos, "no shortcuts line without shortcuts");
		r.shortcuts = { "Throne", "Throne (debug)" };
		Receipt parsed;
		std::string error;
		check(parseReceipt(formatReceipt(r), parsed, error) && parsed.shortcuts == r.shortcuts, "shortcuts round trip", error);
		expectCorrupt("shortcut name with ':'", formatReceipt(sampleReceipt()) + "shortcuts=a:b\n");
		expectCorrupt("empty shortcut name", formatReceipt(sampleReceipt()) + "shortcuts=a;;b\n");

		Receipt withPersist = sampleReceipt();
		withPersist.persist = { "config", "data\\settings.ini" };
		check(parseReceipt(formatReceipt(withPersist), parsed, error) && parsed.persist == withPersist.persist, "persist round trip", error);
		expectCorrupt("persist traversal", formatReceipt(sampleReceipt()) + "persist=..\\x\n");

		// Команды из bin_specs: имена не выводятся из bins; bins может быть пустым.
		Receipt withCommands = sampleReceipt();
		withCommands.commands = { "rg", "rg-json" };
		check(parseReceipt(formatReceipt(withCommands), parsed, error) && parsed.commands == withCommands.commands &&
			receiptCommandNames(parsed) == withCommands.commands, "commands round trip", error);
		check(receiptCommandNames(sampleReceipt()) == commandNames(sampleReceipt().bins), "command names from bins without commands=");
		withCommands.bins.clear();
		check(parseReceipt(formatReceipt(withCommands), parsed, error) && parsed.bins.empty(), "empty bins with commands", error);
		Receipt noBins = sampleReceipt();
		noBins.bins.clear();
		expectCorrupt("empty bins without commands", formatReceipt(noBins));
		expectCorrupt("command name with a space", formatReceipt(sampleReceipt()) + "commands=a b\n");

		// Зависимости и пометка auto=1 (шаг 6): без них строк нет вовсе.
		Receipt dependent = sampleReceipt();
		check(formatReceipt(dependent).find("depends=") == std::string::npos && formatReceipt(dependent).find("auto=") == std::string::npos,
			"no depends and auto lines by default");
		dependent.depends = { "temurin-jdk", "fd" };
		dependent.autoInstalled = true;
		check(parseReceipt(formatReceipt(dependent), parsed, error) && parsed.depends == dependent.depends && parsed.autoInstalled,
			"depends and auto round trip", error);
		check(parseReceipt(formatReceipt(sampleReceipt()), parsed, error) && !parsed.autoInstalled, "auto is off by default", error);
		expectCorrupt("auto=0", formatReceipt(sampleReceipt()) + "auto=0\n");
		expectCorrupt("uppercase dependency", formatReceipt(sampleReceipt()) + "depends=FD\n");
	}
	{
		std::string crlf;
		for (const char c : formatReceipt(sampleReceipt())) {
			if (c == '\n') crlf += '\r';
			crlf += c;
		}
		Receipt parsed;
		std::string error;
		check(parseReceipt(crlf, parsed, error) && parsed.installedAt == "2026-11-21T12:00:00Z", "CRLF line endings", error);
	}
	{
		Receipt parsed;
		std::string error;
		check(parseReceipt(formatReceipt(sampleReceipt()) + "future_field=whatever\n", parsed, error), "unknown key ignored", error);
		check(parseReceipt(withLine("sha256", "71B2FEF860ABE467217A538FF31DE02F5258807C0129F771846F87BD029AAFC5"), parsed, error) &&
			parsed.sha256 == sampleReceipt().sha256, "uppercase sha256 normalized", error);
		check(parseReceipt(withLine("installed_at", "", true), parsed, error) && parsed.installedAt.empty(),
			"installed_at is optional", error);
	}

	for (const char* key : { "name", "version", "dir", "arch", "sha256", "bins" }) {
		expectCorrupt(std::string("missing ") + key, withLine(key, "", true));
	}
	expectCorrupt("duplicate key", formatReceipt(sampleReceipt()) + "dir=other\n");
	expectCorrupt("line without '='", formatReceipt(sampleReceipt()) + "garbage\n");
	expectCorrupt("empty key", formatReceipt(sampleReceipt()) + "=value\n");
	expectCorrupt("uppercase name", withLine("name", "RipGrep"));
	expectCorrupt("traversal name", withLine("name", "..\\evil"));
	expectCorrupt("dir '..'", withLine("dir", ".."));
	expectCorrupt("dir with separator", withLine("dir", "a\\b"));
	expectCorrupt("dir absolute", withLine("dir", "C:\\Windows"));
	expectCorrupt("dir device name", withLine("dir", "CON"));
	expectCorrupt("version with a space", withLine("version", "1.0 build"));
	expectCorrupt("unknown arch", withLine("arch", "arm"));
	expectCorrupt("short sha256", withLine("sha256", "abc"));
	expectCorrupt("non-hex sha256", withLine("sha256", std::string(64, 'g')));
	expectCorrupt("bins traversal", withLine("bins", "..\\evil.exe"));
	expectCorrupt("bins .sh", withLine("bins", "rg.sh"));		// .bat и .cmd с этапа 5 — скрипты-команды
	expectCorrupt("bins empty", withLine("bins", ""));
	expectCorrupt("installed_at with ESC", withLine("installed_at", "2026\x1b[31m"));
	expectCorrupt("empty text", "");

	// state\index.state: повреждённое состояние — не ошибка, а «без условного запроса».
	beginSuite("index state");
	{
		IndexState state;
		state.source = "https://raw.githubusercontent.com/muirbil/flan-packages/main/index.flan";
		state.etag = "\"87100af0bc297c89f656b23a5151f69980ac2c94707289605dc6ff92baea6d61\"";
		state.generatedAt = 1795269156;
		IndexState parsed;
		check(parseIndexState(formatIndexState(state), parsed) && parsed.source == state.source &&
			parsed.etag == state.etag && parsed.generatedAt == state.generatedAt, "round trip with a strong ETag");

		state.etag = "W/\"abc\"";
		check(parseIndexState(formatIndexState(state), parsed) && parsed.etag == "W/\"abc\"", "weak ETag kept verbatim");

		state.etag.clear();
		check(parseIndexState(formatIndexState(state), parsed) && parsed.etag.empty(), "no ETag");
	}
	{
		IndexState parsed;
		check(parseIndexState("source=C:\\repo\\index.flan\r\netag=\r\ngenerated_at=5\r\nfuture=1\r\n", parsed) &&
			parsed.source == "C:\\repo\\index.flan" && parsed.generatedAt == 5, "CRLF and unknown key");
		check(!parseIndexState("etag=\"x\"\n", parsed), "missing source");
		check(!parseIndexState("source=\n", parsed), "empty source");
		check(!parseIndexState("source=a\nnoequals\n", parsed), "line without '='");
		check(!parseIndexState("source=a\ngenerated_at=-1\n", parsed), "negative generated_at");
		check(!parseIndexState("source=a\netag=\"x\x01y\"\n", parsed), "control character in ETag");
		check(!parseIndexState("source=a\tb\n", parsed), "control character in source");
		check(!parseIndexState("source=a\netag=" + std::string(300, 'x') + "\n", parsed), "overlong ETag");
		check(!parseIndexState("", parsed), "empty file");
	}
	{
		// key_id (этап 4): записывается и читается; файл этапов 1–3 без него — номер 0.
		IndexState state;
		state.source = "C:\\repo\\index.flan";
		state.generatedAt = 1795300000;
		state.keyId = 241;
		IndexState parsed;
		check(parseIndexState(formatIndexState(state), parsed) && parsed.keyId == 241 && parsed.generatedAt == 1795300000,
			"key_id round trip");
		check(parseIndexState("source=a\ngenerated_at=5\n", parsed) && parsed.keyId == 0, "stage 3 file: key_id 0");
		check(!parseIndexState("source=a\nkey_id=256\n", parsed), "key_id 256");
		check(!parseIndexState("source=a\nkey_id=x\n", parsed), "key_id not a number");
	}

	// Шаг 6 §6.1: номер ключа старше времени.
	beginSuite("rollback");
	{
		const AcceptedIndex last{ 1, 1000 };
		check(checkRollback(last, AcceptedIndex{ 1, 1000 }) == RollbackVerdict::Accept, "same key, same time (re-download)");
		check(checkRollback(last, AcceptedIndex{ 1, 1001 }) == RollbackVerdict::Accept, "same key, newer");
		check(checkRollback(last, AcceptedIndex{ 1, 999 }) == RollbackVerdict::Rollback, "same key, older -> rollback");
		check(checkRollback(last, AcceptedIndex{ 2, 5 }) == RollbackVerdict::Accept, "newer key, much older time -> accepted");
		check(checkRollback(AcceptedIndex{ 2, 5 }, AcceptedIndex{ 1, 4000000000ull }) == RollbackVerdict::RetiredKey,
			"older key, far-future time -> retired");
		check(checkRollback(AcceptedIndex{ 0, 1795000000 }, AcceptedIndex{ 1, 1 }) == RollbackVerdict::Accept,
			"first signed index after an unsigned one");
		check(checkRollback(AcceptedIndex{}, AcceptedIndex{ 240, 0 }) == RollbackVerdict::Accept, "nothing accepted yet");

		// «Заморозка» украденным ключом 1 снимается ключом 2, а state и локальный индекс
		// сводятся к более позднему по номеру ключа, а не по времени.
		const AcceptedIndex frozen{ 1, 4000000000ull };
		const AcceptedIndex rotated{ 2, 1795000000 };
		const AcceptedIndex merged = laterAccepted(frozen, rotated);
		check(merged.keyId == 2 && merged.generatedAt == 1795000000, "later of (key 1, future) and (key 2, now) is key 2");
		const AcceptedIndex sameKey = laterAccepted(AcceptedIndex{ 2, 10 }, AcceptedIndex{ 2, 20 });
		check(sameKey.keyId == 2 && sameKey.generatedAt == 20, "same key: the later time wins");
		check(laterAccepted(AcceptedIndex{}, AcceptedIndex{ 1, 7 }).generatedAt == 7, "missing state: the local index decides");
	}

	beginSuite("shim");
	{
		// .shim (DESIGN.md §7.4): target относительно bin\, владелец — package=.
		const std::string text = formatShimFile("..\\apps\\ripgrep\\15.2.0\\rg.exe", "ripgrep");
		check(text == "target=..\\apps\\ripgrep\\15.2.0\\rg.exe\npackage=ripgrep\n", "exact .shim content");

		std::string target;
		std::string package;
		check(parseShimFile(text, target, package) && target == "..\\apps\\ripgrep\\15.2.0\\rg.exe" && package == "ripgrep",
			".shim round trip");
		check(parseShimFile("package=fd\r\ntarget=..\\apps\\fd\\1\\fd.exe\r\nfuture=1\r\n", target, package) && package == "fd",
			".shim: CRLF, any order, unknown keys");
		check(!parseShimFile("target=..\\x.exe\n", target, package) && target.empty(), ".shim without package");
		check(!parseShimFile("package=fd\n", target, package), ".shim without target");
		check(!parseShimFile("target=\npackage=fd\n", target, package), ".shim with an empty target");
		check(!parseShimFile("target=x.exe\npackage=..\\evil\n", target, package), ".shim with an unsafe owner");
		check(!parseShimFile("target=x.exe\npackage=RipGrep\n", target, package), ".shim with an uppercase owner");
		check(!parseShimFile("", target, package), "empty .shim");

		// Тип команды (этап 5): kind=gui; без строки или с незнакомым видом — консольная.
		bool gui = false;
		check(parseShimFile(formatShimFile("..\\apps\\t\\1\\t.exe", "t", true), target, package, gui) && gui, ".shim kind=gui");
		check(parseShimFile(formatShimFile("..\\apps\\t\\1\\t.exe", "t"), target, package, gui) && !gui &&
			formatShimFile("..\\apps\\t\\1\\t.exe", "t").find("kind=") == std::string::npos, ".shim without kind: console, no line written");
		check(parseShimFile("target=x.exe\npackage=t\nkind=script\n", target, package, gui) && !gui, ".shim with a future kind reads as console");
		check(parseShimFile("target=x.exe\npackage=t\nkind=GUI\n", target, package, gui) && !gui, ".shim kind is case-sensitive");

		// args= и env= (этап 5): пути относительно bin\ через $bin.
		ShimSpec spec;
		spec.target = "..\\apps\\app\\1.0\\app.exe";
		spec.package = "app";
		spec.args = shimTemplate("-jar \"$dir\\app.jar\" --cost $$5", "app", "1.0");
		spec.env.emplace_back("APP_HOME", shimTemplate("$dir", "app", "1.0"));
		spec.env.emplace_back("APP_DATA", shimTemplate("$persist\\data;%PATH%", "app", "1.0"));
		check(formatShimFile(spec) == "target=..\\apps\\app\\1.0\\app.exe\npackage=app\n"
			"args=-jar \"$bin\\..\\apps\\app\\1.0\\app.jar\" --cost $$5\n"
			"env=APP_HOME=$bin\\..\\apps\\app\\1.0\nenv=APP_DATA=$bin\\..\\persist\\app\\data;%PATH%\n", ".shim with args and env",
			formatShimFile(spec));
		check(parseShimFile(formatShimFile(spec), target, package, gui) && target == spec.target && package == "app" && !gui,
			".shim with args and env still parses");
		ShimSpec scriptSpec;
		scriptSpec.target = "..\\apps\\ghidra\\12.2\\ghidraRun.bat";
		scriptSpec.package = "ghidra";
		scriptSpec.gui = true;
		scriptSpec.script = true;
		bool script = false;
		check(formatShimFile(scriptSpec) == "target=..\\apps\\ghidra\\12.2\\ghidraRun.bat\npackage=ghidra\nkind=script\n" &&
			parseShimFile(formatShimFile(scriptSpec), target, package, gui, script) && script && !gui,
			"kind=script (the GUI mode of a script is its reference, not a line)");
		check(shimTemplate("$dir(temurin-jdk)\\bin;$dir(FD);$dir", "ghidra", "11.4", { { "temurin-jdk", "25.0.1+8" }, { "fd", "10.2.0" } }) ==
			"$bin\\..\\apps\\temurin-jdk\\25.0.1+8\\bin;$bin\\..\\apps\\fd\\10.2.0;$bin\\..\\apps\\ghidra\\11.4", "$dir(dep) in .shim");
	}
	{
		// .bat этапов 1–2 — только чтение (переход).
		std::string owner;
		check(parseBatOwner("@echo off\r\nrem package=ripgrep\r\n\"C:\\x\\rg.exe\" %* & call exit /b %%errorlevel%%\r\n", owner) ==
			ShimOwner::Package && owner == "ripgrep", "owner of a stage 1-2 .bat");
		check(parseBatOwner("@echo off\nrem package=fd\n\"x.exe\" %*\n", owner) == ShimOwner::Package && owner == "fd",
			"LF line endings");
		check(parseBatOwner("@ECHO OFF\r\nrem package=fd\r\n", owner) == ShimOwner::Package, "@ECHO OFF in upper case");
		check(parseBatOwner("@echo off\r\n\"C:\\x\\rg.exe\" %*\r\n", owner) == ShimOwner::Foreign,
			"old flan shim without owner line is foreign");
		check(parseBatOwner("", owner) == ShimOwner::Foreign, "empty file is foreign");
		check(parseBatOwner("@echo off\r\nrem package=..\\evil\r\n", owner) == ShimOwner::Foreign && owner.empty(),
			"unsafe owner name is foreign");
		check(parseBatOwner("@echo off\r\nrem package=RipGrep\r\n", owner) == ShimOwner::Foreign, "uppercase owner is foreign");
		check(parseBatOwner("echo hi\r\nrem package=fd\r\n", owner) == ShimOwner::Foreign, "user script is foreign");
	}
}