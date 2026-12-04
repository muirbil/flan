#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include "core/receipt.hpp"
#include "flan/fs.hpp"
#include "flan/hex.hpp"
#include "flan/index.hpp"
#include "flan/validate.hpp"
#include <ctime>
#include <map>

namespace {
	// Квитанция в несколько сотен байт; всё, что больше, — заведомо не она.
	constexpr uint64_t MAX_RECEIPT_SIZE = 64 * 1024;

	constexpr size_t MAX_TIMESTAMP_LENGTH = 32;

	std::string joinList(const std::vector<std::string>& items) {
		std::string list;
		for (const std::string& item : items) {
			list += (list.empty() ? "" : ";") + item;
		}
		return list;
	}

	// Список через ';' (с этапа 5: shortcuts, persist): каждый элемент проходит check, их не больше limit.
	bool splitList(const std::string& list, size_t limit, bool (*check)(const std::string&), std::vector<std::string>& out) {
		out.clear();
		for (size_t from = 0; from <= list.size();) {
			size_t to = list.find(';', from);
			if (to == std::string::npos) {
				to = list.size();
			}
			const std::string item = list.substr(from, to - from);
			if (!check(item) || out.size() == limit) {
				out.clear();
				return false;
			}
			out.push_back(item);
			from = to + 1;
		}
		return true;
	}
}

std::string formatReceipt(const Receipt& receipt) {
	const std::string bins = joinList(receipt.bins);
	const char* arch = archName(receipt.arch);

	const std::string shortcuts = joinList(receipt.shortcuts);

	return "name=" + receipt.name + "\n" +
		"version=" + receipt.version + "\n" +
		"dir=" + receipt.dir + "\n" +
		"arch=" + (arch ? arch : "") + "\n" +
		"sha256=" + receipt.sha256 + "\n" +
		"bins=" + bins + "\n" +
		(shortcuts.empty() ? "" : "shortcuts=" + shortcuts + "\n") +
		(receipt.persist.empty() ? "" : "persist=" + joinList(receipt.persist) + "\n") +
		(receipt.commands.empty() ? "" : "commands=" + joinList(receipt.commands) + "\n") +
		(receipt.depends.empty() ? "" : "depends=" + joinList(receipt.depends) + "\n") +
		(receipt.autoInstalled ? "auto=1\n" : "") +
		"installed_at=" + receipt.installedAt + "\n";
}

bool parseReceipt(const std::string& text, Receipt& out, std::string& error) {
	out = Receipt();

	std::map<std::string, std::string> fields;
	size_t start = 0;
	while (start < text.size()) {
		size_t end = text.find('\n', start);
		if (end == std::string::npos) {
			end = text.size();
		}

		std::string line = text.substr(start, end - start);
		if (!line.empty() && line.back() == '\r') {
			line.pop_back();
		}
		start = end + 1;

		if (line.empty()) {
			continue;
		}

		const size_t equals = line.find('=');
		if (equals == std::string::npos || equals == 0) {
			error = "malformed line";
			return false;
		}

		// Неизвестные ключи пропускаются: их может дописать будущая версия flan.
		// Повтор известного ключа — повреждение: неясно, какому значению верить.
		if (!fields.emplace(line.substr(0, equals), line.substr(equals + 1)).second) {
			error = "duplicate key '" + line.substr(0, equals) + "'";
			return false;
		}
	}

	for (const char* key : { "name", "version", "dir", "arch", "sha256", "bins" }) {
		if (fields.count(key) == 0) {
			error = std::string("missing '") + key + "'";
			return false;
		}
	}

	out.name = fields["name"];
	out.version = fields["version"];
	out.dir = fields["dir"];
	out.installedAt = fields["installed_at"];

	if (!isSafePackageName(out.name)) {
		error = "unsafe name";
		return false;
	}
	if (!isSafeVersion(out.version)) {
		error = "unsafe version";
		return false;
	}
	if (!isSafeVersion(out.dir)) {
		error = "unsafe dir";
		return false;
	}
	if (!archFromName(fields["arch"], out.arch)) {
		error = "unknown arch";
		return false;
	}

	uint8_t sha256[32];
	if (!fromHex(fields["sha256"], sha256, sizeof(sha256))) {
		error = "malformed sha256";
		return false;
	}
	out.sha256 = toHex(sha256, sizeof(sha256));

	// Команды из bin_specs (с этапа 5): bins тогда может быть пустым — все команды запускают файлы зависимостей.
	const auto commands = fields.find("commands");
	if (commands != fields.end() && !splitList(commands->second, MAX_BINS, isSafeName, out.commands)) {
		error = "unsafe commands";
		return false;
	}
	// Скрипты .bat/.cmd в bins (с этапа 5) квитанция допускает всегда: их записал сам клиент.
	if (!(fields["bins"].empty() && !out.commands.empty()) && !parseBinList(fields["bins"], out.bins, true)) {
		error = "unsafe bins";
		return false;
	}

	if (out.installedAt.size() > MAX_TIMESTAMP_LENGTH || !isSafeDescription(out.installedAt)) {
		error = "malformed installed_at";
		return false;
	}

	// Ярлыки и persist (с этапа 5): через ';'. По ярлыкам uninstall удаляет только свои.
	const auto shortcuts = fields.find("shortcuts");
	if (shortcuts != fields.end() && !splitList(shortcuts->second, MAX_SHORTCUTS, isSafeShortcutName, out.shortcuts)) {
		error = "unsafe shortcuts";
		return false;
	}
	const auto persist = fields.find("persist");
	if (persist != fields.end() && !splitList(persist->second, MAX_PERSIST, isCanonicalRelativePath, out.persist)) {
		error = "unsafe persist";
		return false;
	}

	// Зависимости и пометка auto=1 (с этапа 5, §7.13).
	const auto depends = fields.find("depends");
	if (depends != fields.end() && !splitList(depends->second, MAX_DEPENDS, isSafePackageName, out.depends)) {
		error = "unsafe depends";
		return false;
	}
	const auto autoInstalled = fields.find("auto");
	if (autoInstalled != fields.end() && autoInstalled->second != "1") {
		error = "malformed auto";
		return false;
	}
	out.autoInstalled = autoInstalled != fields.end();

	return true;
}

std::string receiptPath(const FlanPaths& paths, const std::string& name) {
	return paths.apps + "\\" + name + "\\receipt";
}

ReceiptState readReceipt(const FlanPaths& paths, const std::string& name, Receipt& out, std::string& error) {
	const std::string path = receiptPath(paths, name);
	if (!pathExists(path)) {
		return ReceiptState::Missing;
	}

	std::vector<uint8_t> bytes;
	bool tooLarge = false;
	if (!readWholeFile(path, MAX_RECEIPT_SIZE, bytes, tooLarge)) {
		error = tooLarge ? "receipt is too large" : "cannot read the receipt";
		return ReceiptState::Corrupt;
	}

	if (!parseReceipt(std::string(bytes.begin(), bytes.end()), out, error)) {
		return ReceiptState::Corrupt;
	}

	// Квитанция в apps\ripgrep\ с name=fd внутри — подмена или ошибка: путям из неё не верим.
	if (out.name != name) {
		error = "receipt belongs to '" + out.name + "'";
		return ReceiptState::Corrupt;
	}

	return ReceiptState::Valid;
}

bool writeReceipt(const FlanPaths& paths, const Receipt& receipt) {
	return saveFileAtomically(receiptPath(paths, receipt.name), formatReceipt(receipt));
}

std::vector<Receipt> listReceipts(const FlanPaths& paths, std::vector<std::string>& problems) {
	std::vector<Receipt> receipts;

	std::vector<DirEntry> entries;
	if (!listDirectory(extendedPath(paths.apps), entries)) {
		return receipts;
	}

	for (const DirEntry& entry : entries) {
		// Каталоги не по правилам имён пакетов (не-ASCII, чужое) — не пакеты flan.
		// Имя проверяется ещё в UTF-16 и в UTF-8 не переводится (DESIGN.md §7.1).
		std::string name;
		if (!(entry.attributes & FILE_ATTRIBUTE_DIRECTORY) || !asciiName(entry.name, name) || !isSafePackageName(name)) {
			continue;
		}

		Receipt receipt;
		std::string error;
		switch (readReceipt(paths, name, receipt, error)) {
		case ReceiptState::Valid:
			receipts.push_back(receipt);
			break;
		case ReceiptState::Corrupt:
			problems.push_back(name + ": the receipt is corrupted (" + error + ")");
			break;
		case ReceiptState::Missing:
			break;										// остаток удаления, ждёт pending-delete
		}
	}

	return receipts;
}

std::string currentUtcTimestamp() {
	const std::time_t now = std::time(nullptr);
	std::tm utc = {};
	if (gmtime_s(&utc, &now) != 0) {
		return std::string();
	}

	char text[MAX_TIMESTAMP_LENGTH];
	std::strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &utc);
	return text;
}

std::vector<std::string> receiptCommandNames(const Receipt& receipt) {
	return receipt.commands.empty() ? commandNames(receipt.bins) : receipt.commands;
}
