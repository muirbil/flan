#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include "core/install.hpp"
#include "core/persist.hpp"
#include "core/receipt.hpp"
#include "core/shim.hpp"
#include "core/shortcuts.hpp"
#include "core/sync.hpp"
#include "flan/fs.hpp"
#include "flan/hex.hpp"
#include "flan/http.hpp"
#include "flan/index.hpp"
#include "flan/sha256.hpp"
#include "flan/validate.hpp"
#include "flan/zip.hpp"
#include "flan/console.hpp"
#include <vector>

namespace {

	constexpr uint64_t MAX_PENDING_DELETE_SIZE = 1024 * 1024;

	std::string pendingDeletePath(const FlanPaths& paths) {
		return paths.state + "\\pending-delete";
	}

	std::vector<std::string> readPendingDeletes(const FlanPaths& paths) {
		std::vector<std::string> entries;

		std::vector<uint8_t> bytes;
		bool tooLarge = false;
		if (!readWholeFile(pendingDeletePath(paths), MAX_PENDING_DELETE_SIZE, bytes, tooLarge)) {
			return entries;
		}

		const std::string text(bytes.begin(), bytes.end());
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
			if (!line.empty()) {
				entries.push_back(line);
			}
			start = end + 1;
		}
		return entries;
	}

	void writePendingDeletes(const FlanPaths& paths, const std::vector<std::string>& entries) {
		if (entries.empty()) {
			deleteFile(pendingDeletePath(paths));
			return;
		}

		std::string text;
		for (const std::string& entry : entries) {
			text += entry + "\n";
		}
		saveFileAtomically(pendingDeletePath(paths), text);
	}

	// "<name>" или "<name>\<dir>". Из файла на диске строится путь для удаления,
	// поэтому оба сегмента проверяются; непрошедшая строка — мусор и отбрасывается.
	bool parsePendingEntry(const std::string& entry, std::string& name, std::string& dir) {
		const size_t slash = entry.find('\\');
		name = entry.substr(0, slash);
		dir = slash == std::string::npos ? std::string() : entry.substr(slash + 1);
		return isSafePackageName(name) && (slash == std::string::npos || isSafeVersion(dir));
	}

	bool exists(const std::string& path) {
		return pathExists(path);
	}

	// Архитектуры ОС в порядке предпочтения (DESIGN.md §7.6, шаг 1). GetNativeSystemInfo
	// из x86/x64-процесса на ARM64 сообщает эмулируемую архитектуру — это ожидаемо и безвредно.
	bool preferredArchitectures(std::vector<uint8_t>& archs, std::string& error) {
		SYSTEM_INFO info = {};
		GetNativeSystemInfo(&info);

		switch (info.wProcessorArchitecture) {
		case PROCESSOR_ARCHITECTURE_AMD64:
			archs = { ARCH_X64, ARCH_X86 };
			return true;
		case PROCESSOR_ARCHITECTURE_INTEL:
			archs = { ARCH_X86 };
			return true;
		case PROCESSOR_ARCHITECTURE_ARM64:
			error = "ARM64 Windows is not supported yet";
			return false;
		default:
			error = "this processor architecture is not supported";
			return false;
		}
	}

	// Каталог версии (DESIGN.md §7.6, шаг 6). liveDir — каталог действующей квитанции или пусто.
	bool chooseVersionDir(const std::string& appDir, const std::string& version, const std::string& sha256,
		const std::string& liveDir, std::string& dir, std::string& error) {

		dir = version;
		const std::string primary = appDir + "\\" + dir;
		if (!exists(primary)) {
			return true;
		}

		// На каталог не указывает квитанция — это остаток прерванной установки.
		if (dir != liveDir && removeTreeIfUnused(primary)) {
			return true;
		}

		dir = version + "-" + sha256.substr(0, 8);
		if (!isSafeVersion(dir)) {
			error = "cannot choose a directory name for version " + version;
			return false;
		}

		const std::string secondary = appDir + "\\" + dir;
		if (!exists(secondary) || (dir != liveDir && removeTreeIfUnused(secondary))) {
			return true;
		}

		error = primary + " and " + secondary + " are both in use. Close the program and try again";
		return false;
	}

	// Остатки установок, прерванных падением или убийством процесса. Под блокировкой
	// другого flan нет, поэтому любой apps\<name>\.staging-* — мёртвый. Обход — по "*"
	// с отбором в коде, на UTF-16 (DESIGN.md §7.1).
	void removeStaleLeftovers(const FlanPaths& paths, const std::string& name) {
		const std::wstring appDir = extendedPath(paths.apps + "\\" + name);

		std::vector<DirEntry> entries;
		if (!listDirectory(appDir, entries)) {
			return;
		}

		for (const DirEntry& entry : entries) {
			if (entry.name.compare(0, 9, L".staging-") == 0) {
				removeTreeW(appDir + L"\\" + entry.name);
			}
		}
	}
}

bool removeTreeIfUnused(const std::string& path) {
	if (!exists(path)) {
		return true;
	}
	const std::wstring wide = extendedPath(path);
	if (treeInUse(wide)) {
		return false;
	}
	return removeTreeW(wide);
}

void addPendingDelete(const FlanPaths& paths, const std::string& entry) {
	std::vector<std::string> entries = readPendingDeletes(paths);
	for (const std::string& existing : entries) {
		if (existing == entry) {
			return;
		}
	}
	entries.push_back(entry);
	writePendingDeletes(paths, entries);
}

void processPendingDeletes(const FlanPaths& paths) {
	const std::vector<std::string> entries = readPendingDeletes(paths);
	if (entries.empty()) {
		return;
	}

	std::vector<std::string> remaining;
	for (const std::string& entry : entries) {
		std::string name;
		std::string dir;
		if (!parsePendingEntry(entry, name, dir)) {
			continue;
		}

		// Каталог снова в деле — пакет переустановили (в тот же каталог или целиком).
		Receipt receipt;
		std::string error;
		const ReceiptState state = readReceipt(paths, name, receipt, error);
		const bool reused = dir.empty()
			? state != ReceiptState::Missing
			: state == ReceiptState::Valid && receipt.dir == dir;
		if (reused) {
			continue;
		}

		const std::string path = paths.apps + "\\" + name + (dir.empty() ? "" : "\\" + dir);
		if (!removeTreeIfUnused(path)) {
			remaining.push_back(entry);
		}
	}

	if (remaining != entries) {
		writePendingDeletes(paths, remaining);
	}
}

namespace {

	// Запас свободного места сверх того, что осталось скачать (DESIGN.md §7.2, «Лимиты»).
	constexpr uint64_t FREE_SPACE_MARGIN = 16ull * 1024 * 1024;

	std::string formatSize(uint64_t bytes) {
		if (bytes < 1024 * 1024) {
			return std::to_string((bytes + 1023) / 1024) + " KB";
		}
		const uint64_t tenths = (bytes * 10 + 512 * 1024) / (1024 * 1024);
		return std::to_string(tenths / 10) + "." + std::to_string(tenths % 10) + " MB";
	}

	// Первые size байт уже скачанной части — в хэш, один раз перед продолжением (§7.2).
	bool hashExistingPart(const std::string& path, uint64_t size, crypto::Sha256& hasher) {
		return crypto::hashFilePrefix(path, size, hasher);
	}

}

ExitCode findBuildForThisSystem(const IndexView& index, const std::string& name, IndexRecord& entry, std::string& error) {
	std::vector<uint8_t> archs;
	if (!preferredArchitectures(archs, error)) {
		return ExitCode::Error;
	}

	// Первая поддерживаемая сборка в порядке предпочтения. Сборку, которую этот клиент пропускает
	// (DESIGN.md §6.2), заменяет следующая архитектура; если других нет — нужна более новая версия.
	std::string skipped;
	for (const uint8_t arch : archs) {
		const FindResult found = index.find(name, arch, entry, error);
		if (found == FindResult::Found) {
			return ExitCode::Ok;
		}
		if (found == FindResult::Corrupt) {
			error = "the local index is corrupted (" + error + "). Run 'flan sync' to fetch it again";
			return ExitCode::Integrity;
		}
		if (found == FindResult::Skipped && skipped.empty()) {
			skipped = error;
		}
	}
	if (!skipped.empty()) {
		error = "package '" + name + "' needs a newer version of flan (" + skipped + "). Run 'flan upgrade flan'";
		return ExitCode::NeedsNewer;
	}
	error = "package '" + name + "' is not in the index for this architecture";
	return ExitCode::NotFound;
}

ExitCode fetchArchive(const FlanPaths& paths, const IndexRecord& entry, const std::string& sha256,
	const std::string& label, std::string& archive) {
	archive = paths.cache + "\\" + sha256;
	const std::string part = archive + ".part";

	uint64_t size = 0;
	if (fileSize(archive, size)) {
		if (size == entry.archiveSize && crypto::calculateSHA256(archive) == sha256) {
			con::out << "Using the cached archive of " << label << "." << con::endl;
			return ExitCode::Ok;
		}
		deleteFile(archive);
	}

	for (int pass = 0; pass < 2; pass++) {
		uint64_t have = 0;
		if (fileSize(part, have) && have > entry.archiveSize) {
			deleteFile(part);
			have = 0;
		}

		crypto::Sha256 hasher;
		if (have > 0 && !hashExistingPart(part, have, hasher)) {
			deleteFile(part);
			hasher.reset();
			have = 0;
		}

		uint64_t freeBytes = 0;
		const uint64_t needed = entry.archiveSize - have + FREE_SPACE_MARGIN;
		if (freeDiskSpace(paths.cache, freeBytes) && freeBytes < needed) {
			con::err << "Error: not enough disk space for " << label << ": " << formatSize(needed)
				<< " needed, " << formatSize(freeBytes) << " free." << con::endl;
			return ExitCode::Error;
		}

		const bool resuming = have > 0;
		bool resumedAnywhere = resuming;					// с прошлого .part или после обрыва в этом запуске
		if (have == entry.archiveSize) {
			// Процесс убили после загрузки, до переименования: запрос не нужен, только хэш.
			con::out << "The download of " << label << " is already complete; verifying." << con::endl;
		}
		else {
			if (resuming) {
				con::out << "Resuming " << label << ": " << formatSize(entry.archiveSize - have) << " of "
					<< formatSize(entry.archiveSize) << " left, from " << entry.url << con::endl;
			}
			else {
				con::out << "Downloading " << label << ": " << formatSize(entry.archiveSize) << " from " << entry.url << con::endl;
			}

			HttpRequest request;
			request.url = entry.url;
			request.destination = part;
			request.resumeFrom = have;
			request.expectedSize = entry.archiveSize;
			request.maxSize = entry.archiveSize;
			request.hasher = &hasher;

			const HttpResult result = httpGet(request);
			switch (result.outcome) {
			case HttpOutcome::Ok:
				resumedAnywhere = resumedAnywhere || result.resumed;
				if (resuming || result.resumed) {
					con::out << "  received " << formatSize(result.bodyBytes) << " of " << formatSize(entry.archiveSize)
						<< (result.resumed ? " (resumed)" : " (the server restarted the download)") << con::endl;
				}
				break;
			case HttpOutcome::SizeMismatch:
				deleteFile(part);
				con::err << "Error: " << label << ": " << result.error << "." << con::endl;
				return ExitCode::Integrity;
			case HttpOutcome::LocalError:
				con::err << "Error: " << result.error << "." << con::endl;
				return ExitCode::Error;
			default:
				// .part остаётся: следующий install продолжит с него.
				con::err << "Error: failed to download " << label << ": " << result.error << "." << con::endl;
				return ExitCode::Network;
			}
		}

		const std::string actual = hasher.finishHex();
		if (actual == sha256) {
			if (!moveFile(part, archive, true)) {
				con::err << "Error: cannot move the archive into " << archive << " (code " << GetLastError() << ")." << con::endl;
				return ExitCode::Error;
			}
			return ExitCode::Ok;
		}

		deleteFile(part);
		if (resumedAnywhere && pass == 0) {
			con::err << "Warning: SHA-256 mismatch after resuming; downloading " << label << " again from scratch." << con::endl;
			continue;
		}

		con::err << "Error: SHA-256 mismatch for " << label << ". The file may be corrupted or tampered with." << con::endl;
		con::err << "  expected: " << sha256 << con::endl;
		con::err << "  actual:   " << actual << con::endl;
		return ExitCode::Integrity;
	}

	return ExitCode::Integrity;
}

ExitCode uninstallPackage(const FlanPaths& paths, const std::string& requestedName, bool purge) {
	const std::string name = toLowerAscii(requestedName);
	if (!isSafePackageName(name)) {
		con::err << "Error: '" << requestedName << "' is not a valid package name." << con::endl;
		return ExitCode::Usage;
	}

	// Сам flan — не пакет в apps\ (DESIGN.md §7.7, §7.9).
	if (name == "flan") {
		con::err << "Error: flan is not installed in apps\\ and cannot be uninstalled like a package. To take it out of your PATH, "
			"run 'flan setup --remove'; then delete " << paths.home << " if you no longer need it." << con::endl;
		return ExitCode::Usage;
	}

	Receipt receipt;
	std::string error;
	const ReceiptState state = readReceipt(paths, name, receipt, error);

	const std::string appDir = paths.apps + "\\" + name;
	const std::vector<std::string> commands = shimsOwnedBy(paths, name);

	const std::string data = persistDir(paths, name);
	if (state == ReceiptState::Missing && !exists(appDir) && commands.empty()) {
		// Пакета нет, а его данные остались от прежнего uninstall: --purge удаляет и их (§7.12).
		if (purge && exists(data)) {
			if (!removeTreeIfUnused(data)) {
				con::err << "Error: cannot remove " << data << "." << con::endl;
				return ExitCode::Error;
			}
			con::out << "Removed the kept data of " << name << " (" << data << ")." << con::endl;
			return ExitCode::Ok;
		}
		con::err << "Error: package '" << name << "' is not installed." << con::endl;
		return ExitCode::NotFound;
	}

	// Зависимость установленных пакетов не удаляется (§7.13): их команды перестали бы работать.
	std::vector<std::string> problems;
	std::string dependents;
	for (const Receipt& other : listReceipts(paths, problems)) {
		if (other.name != name && containsIgnoreCase(other.depends, name)) {
			dependents += (dependents.empty() ? "" : ", ") + other.name;
		}
	}
	if (!dependents.empty()) {
		con::err << "Error: " << name << " is needed by " << dependents << "; uninstall them first." << con::endl;
		return ExitCode::Error;
	}

	if (state == ReceiptState::Corrupt) {
		con::err << "Warning: the receipt of " << name << " is corrupted (" << error << "); removing the package anyway." << con::endl;
	}

	// 1. Прослойки — по строке владельца, а не по квитанции: так uninstall работает
	//    и с повреждённой квитанцией, а чужие прослойки не трогает никогда.
	for (const std::string& command : commands) {
		std::string shimError;
		if (!removeShim(paths, command, name, shimError)) {
			con::err << "Warning: " << shimError << "." << con::endl;
		}
	}

	// Ярлыки в меню «Пуск» (§7.11): из квитанции и все, что ведут в apps\<name>\.
	removeShortcuts(paths, name, state == ReceiptState::Valid ? receipt.shortcuts : std::vector<std::string>());

	// 2. Квитанция: с этого момента пакет считается удалённым.
	const std::string receiptFile = receiptPath(paths, name);
	if (exists(receiptFile) && !deleteFile(receiptFile)) {
		con::err << "Error: cannot remove " << receiptFile << " (code " << GetLastError() << ")." << con::endl;
		return ExitCode::Error;
	}

	// 3. Каталог целиком: все версии и остатки. Занят — остаётся нетронутым до следующего запуска.
	if (!removeTreeIfUnused(appDir)) {
		addPendingDelete(paths, name);
		con::out << "Note: " << appDir << " is in use; it will be removed on the next flan run." << con::endl;
	}

	con::out << "Uninstalled " << name;
	if (state == ReceiptState::Valid) {
		con::out << " " << receipt.version;
	}
	con::out << "." << con::endl;

	// 4. Данные persist (§7.12): остаются, если не просили --purge; повторная установка их подхватит.
	if (exists(data)) {
		if (!purge) {
			con::out << "Kept its data in " << data << "; 'flan uninstall --purge " << name << "' removes it." << con::endl;
		}
		else if (!removeTreeIfUnused(data)) {
			con::err << "Error: cannot remove " << data << " (a file is in use?)." << con::endl;
			return ExitCode::Error;
		}
	}
	return ExitCode::Ok;
}

namespace {

	// Зависимость dep переехала из каталога версии oldDir в newDir (§7.6, после шага 8; §7.13): в .shim пакетов,
	// которые от неё зависят, путь ..\apps\<dep>\<oldDir> заменяется новым — целиком, до '\', ';', '"', пробела или конца строки.
	void retargetDependents(const FlanPaths& paths, const std::string& dep, const std::string& oldDir, const std::string& newDir) {
		const std::string from = "..\\apps\\" + dep + "\\" + oldDir;
		const std::string to = "..\\apps\\" + dep + "\\" + newDir;
		std::vector<std::string> problems;
		for (const Receipt& receipt : listReceipts(paths, problems)) {
			if (!containsIgnoreCase(receipt.depends, dep)) {
				continue;
			}
			for (const std::string& command : shimsOwnedBy(paths, receipt.name)) {
				const std::string file = shimFilePath(paths, command);
				std::vector<uint8_t> bytes;
				bool tooLarge = false;
				if (!readWholeFile(file, MAX_SHIM_SIZE, bytes, tooLarge)) {
					continue;										// .bat этапов 1–2: зависимостей у них не бывает
				}
				std::string text(bytes.begin(), bytes.end());
				bool changed = false;
				for (size_t at = text.find(from); at != std::string::npos; at = text.find(from, at + 1)) {
					const size_t end = at + from.size();
					if (end == text.size() || std::string("\\;\" \r\n").find(text[end]) != std::string::npos) {
						text.replace(at, from.size(), to);
						changed = true;
					}
				}
				if (changed && !saveFileAtomically(file, text)) {
					con::err << "Warning: cannot update " << file << "; run 'flan install " << receipt.name << "' again." << con::endl;
				}
			}
		}
	}
}

// chain — пакеты, которые ставятся сейчас и ждут своих зависимостей (§7.13): по ней видны цикл и глубина.
static ExitCode installChained(const FlanPaths& paths, const std::string& requestedName, InstallReason reason, std::vector<std::string>& chain);

ExitCode installPackage(const FlanPaths& paths, const std::string& requestedName, InstallReason reason) {
	std::vector<std::string> chain;
	return installChained(paths, requestedName, reason, chain);
}

static ExitCode installChained(const FlanPaths& paths, const std::string& requestedName, InstallReason reason, std::vector<std::string>& chain) {
	// Имена пакетов в индексе — строчные (DESIGN.md §5.2): "RipGrep" — тот же ripgrep.
	const std::string name = toLowerAscii(requestedName);
	if (!isSafePackageName(name)) {
		con::err << "Error: '" << requestedName << "' is not a valid package name." << con::endl;
		return ExitCode::Usage;
	}

	// Сам flan обновляется на месте, в bin\, а не ставится в apps\ (DESIGN.md §7.9).
	if (name == "flan") {
		con::err << "Error: flan updates itself: run 'flan upgrade flan'." << con::endl;
		return ExitCode::Usage;
	}

	IndexView index;
	std::string error;
	const ExitCode loaded = loadLocalIndex(paths, index, error);
	if (loaded != ExitCode::Ok) {
		con::err << "Error: " << error << "." << con::endl;
		return loaded;
	}

	// Шаг 1: запись для архитектуры ОС.
	IndexRecord entry;
	const ExitCode found = findBuildForThisSystem(index, name, entry, error);
	if (found != ExitCode::Ok) {
		con::err << "Error: " << error << "." << con::endl;
		return found;
	}

	const std::string sha256 = toHex(entry.sha256, sizeof(entry.sha256));
	const std::string label = name + " " + entry.version + " (" + archName(entry.arch) + ")";

	// Шаг 2: квитанция. Тот же sha256 — та же сборка, делать нечего.
	Receipt old;
	const ReceiptState receiptState = readReceipt(paths, name, old, error);
	if (receiptState == ReceiptState::Valid && old.sha256 == sha256) {
		// Явный install пакета, поставленного как зависимость, снимает пометку auto=1 (§7.13).
		if (reason == InstallReason::User && old.autoInstalled) {
			old.autoInstalled = false;
			if (!writeReceipt(paths, old)) {
				con::err << "Error: cannot write " << receiptPath(paths, name) << "." << con::endl;
				return ExitCode::Error;
			}
		}
		con::out << label << " is already installed." << con::endl;
		return ExitCode::Ok;
	}
	if (receiptState == ReceiptState::Corrupt) {
		con::err << "Warning: the receipt of " << name << " is corrupted (" << error << "); installing anew." << con::endl;
	}

	const bool upgrading = receiptState == ReceiptState::Valid;
	const std::string liveDir = upgrading ? old.dir : std::string();

	// Команды пакета: из bin_specs, а без них — по файлам bins (DESIGN.md §6.2).
	const std::vector<CommandSpec> commands = recordCommands(entry);

	// Конфликт прослоек проверяется до загрузки: чужую команду не перезаписываем никогда.
	for (const CommandSpec& spec : commands) {
		const std::string& command = spec.name;
		std::string owner;
		const ShimOwner shim = readShimOwner(paths, command, owner);

		if (shim == ShimOwner::Foreign) {
			if (toLowerAscii(command) == "flan") {
				con::err << "Error: " << name << " has a command named 'flan', the name of flan itself." << con::endl;
			}
			else {
				con::err << "Error: command '" << command << "' is taken in " << paths.bin << " by a file not created by flan ("
					<< command << ".exe, .shim or .bat). Remove it to install " << name << "." << con::endl;
			}
			return ExitCode::Error;
		}
		if (shim == ShimOwner::Package && owner != name) {
			con::err << "Error: command '" << command << "' already belongs to package '" << owner << "'." << con::endl;
			return ExitCode::Error;
		}
	}

	// Шаг 1 (с этапа 5): неустановленные зависимости — раньше пакета, каждая своей транзакцией и с auto=1
	// (§7.6, §7.13). Установленные не трогаются. Рекурсия и даёт топологический порядок.
	const std::vector<std::string> depends = recordDepends(entry);
	DependencyDirs depDirs;
	for (const std::string& dep : depends) {
		Receipt depReceipt;
		if (readReceipt(paths, dep, depReceipt, error) != ReceiptState::Valid) {
			if (containsIgnoreCase(chain, dep)) {
				std::string cycle;
				for (const std::string& link : chain) {
					cycle += link + " -> ";
				}
				con::err << "Error: dependency cycle: " << cycle << name << " -> " << dep << "." << con::endl;
				return ExitCode::Error;
			}
			if (chain.size() + 1 >= MAX_DEPENDS_DEPTH) {
				con::err << "Error: the dependencies of " << name << " go deeper than " << MAX_DEPENDS_DEPTH << " levels." << con::endl;
				return ExitCode::Error;
			}
			con::out << name << " needs " << dep << "; installing it first." << con::endl;
			chain.push_back(name);
			const ExitCode code = installChained(paths, dep, InstallReason::Dependency, chain);
			chain.pop_back();
			if (code != ExitCode::Ok || readReceipt(paths, dep, depReceipt, error) != ReceiptState::Valid) {
				con::err << "Error: " << name << " was not installed: its dependency " << dep << " could not be installed." << con::endl;
				return code != ExitCode::Ok ? code : ExitCode::Error;
			}
		}
		depDirs.emplace_back(dep, depReceipt.dir);
	}

	// Путь файла команды относительно apps\: файл пакета или $dir(<зависимость>)\… — в её каталоге версии.
	auto commandFile = [&](const std::string& path, const std::string& versionDir) {
		std::string dep;
		std::string rest;
		if (!splitDependencyPath(path, dep, rest)) {
			return name + "\\" + versionDir + "\\" + path;
		}
		dep = toLowerAscii(dep);
		for (const auto& known : depDirs) {
			if (known.first == dep) {
				return dep + "\\" + known.second + "\\" + rest;
			}
		}
		return std::string();
	};

	removeStaleLeftovers(paths, name);

	// Шаг 3: архив в cache\<sha256> — из кэша или загрузкой с докачкой и хэшем на лету.
	std::string archive;
	const ExitCode fetched = fetchArchive(paths, entry, sha256, label, archive);
	if (fetched != ExitCode::Ok) {
		return fetched;
	}

	// Шаг 4: распаковка в staging. Сбой до шага 8 удаляет только staging: прежняя версия
	// и её прослойки продолжают работать, а проверенный архив остаётся в кэше для повтора.
	const std::string pid = std::to_string(GetCurrentProcessId());
	const std::string appDir = paths.apps + "\\" + name;
	const std::string staging = appDir + "\\.staging-" + pid;

	if (!createDirectory(appDir) || !createDirectory(staging)) {
		con::err << "Error: cannot create " << staging << "." << con::endl;
		removeTree(staging);
		return ExitCode::Error;
	}

	auto abort = [&](ExitCode code) {
		removeTree(staging);
		return code;
	};

	if (entry.kind == KIND_EXE) {
		// Одиночный .exe (DESIGN.md §5.2) не распаковывается: проверенный файл копируется
		// в staging под единственным именем из bins, дальше — те же шаги, что и для zip.
		if (!copyFile(archive, staging + "\\" + entry.bins[0], false)) {
			con::err << "Error: failed to place " << name << " (code " << GetLastError() << ")." << con::endl;
			return abort(ExitCode::Error);
		}
	}
	else {
		// Свой zip (DESIGN.md §7.3): все имена проверяются до записи первого байта, extract_dir
		// применяется при распаковке, поэтому корень приложения — сам staging.
		ZipArchive zip;
		if (!zip.open(archive, error)) {
			con::err << "Error: the archive of " << label << " is rejected: " << error << "." << con::endl;
			return abort(ExitCode::Integrity);
		}

		// Распакованный размер известен до распаковки (§7.2, «Лимиты»).
		uint64_t freeBytes = 0;
		const uint64_t needed = zip.unpackedSize() + FREE_SPACE_MARGIN;
		if (freeDiskSpace(appDir, freeBytes) && freeBytes < needed) {
			con::err << "Error: not enough disk space to unpack " << label << ": " << formatSize(needed)
				<< " needed, " << formatSize(freeBytes) << " free." << con::endl;
			return abort(ExitCode::Error);
		}

		if (!entry.extractDir.empty() && !zipHasDirectory(zip.entries(), entry.extractDir)) {
			con::err << "Error: the archive has no folder '" << entry.extractDir << "'." << con::endl;
			return abort(ExitCode::Integrity);
		}

		if (!extractZip(zip, entry.extractDir, recordExclude(entry), staging, error)) {
			con::err << "Error: failed to extract " << label << ": " << error << "." << con::endl;
			return abort(ExitCode::Error);
		}
	}

	const std::string root = staging;

	// Шаг 5.
	for (const std::string& bin : entry.bins) {
		if (!isRegularFile(root + "\\" + bin)) {
			con::err << "Error: the archive has no file '" << bin << "'." << con::endl;
			return abort(ExitCode::Integrity);
		}
	}

	// Шаг 5 (с этапа 5): цели команд в каталогах зависимостей.
	for (const CommandSpec& command : commands) {
		const std::string file = commandFile(command.path, std::string());
		if (command.path[0] == '$' && (file.empty() || !isRegularFile(paths.apps + "\\" + file))) {
			con::err << "Error: the dependency of " << name << " has no file for the command '" << command.name << "' ("
				<< command.path << ")." << con::endl;
			return abort(ExitCode::Integrity);
		}
	}

	// Шаг 5 (с этапа 5): persist — в staging, до переименования, чтобы сбой убирал только staging (§7.12).
	std::vector<std::string> persist;
	parsePersistList(entry.persist, entry.bins, persist);					// уже проверено при чтении индекса
	if (!attachPersist(paths, name, persist, staging, upgrading ? appDir + "\\" + old.dir : std::string(), error)) {
		con::err << "Error: " << error << "." << con::endl;
		return abort(ExitCode::Error);
	}

	// Шаг 6.
	std::string dir;
	if (!chooseVersionDir(appDir, entry.version, sha256, liveDir, dir, error)) {
		con::err << "Error: " << error << "." << con::endl;
		return abort(ExitCode::Error);
	}

	const std::string versionDir = appDir + "\\" + dir;
	if (!moveFile(root, versionDir, false)) {
		con::err << "Error: cannot move the package into " << versionDir << " (code " << GetLastError() << ")." << con::endl;
		return abort(ExitCode::Error);
	}

	// Шаг 7: прослойки, затем — команды прежней версии, которых в новой больше нет.
	// Скрипт, на который ведёт ярлык, — на GUI-эталоне: из «Пуска» cmd запускается без окна (§7.4, §7.11).
	std::vector<ShortcutSpec> shortcuts;
	std::vector<std::string> names;
	for (const CommandSpec& command : commands) {
		names.push_back(command.name);
	}
	parseShortcutList(entry.shortcuts, names, shortcuts);					// уже проверено при чтении индекса
	bool anyScript = false;
	std::vector<std::pair<std::string, std::string>> env;
	parseEnvList(entry.env, depends, env);									// уже проверено при чтении индекса
	std::vector<std::string> commandList;
	for (size_t i = 0; i < commands.size(); i++) {
		ShimSpec spec;
		// Пути — относительно bin\ (§7.4): перенос FLAN_HOME ничего не ломает.
		spec.target = "..\\apps\\" + commandFile(commands[i].path, dir);
		spec.package = name;
		// GUI-программа (бит i в gui_bins, §6.2) — прослойка на GUI-эталоне: не ждёт и не держит консоль.
		spec.gui = ((entry.guiBins >> i) & 1) != 0;
		spec.script = isScriptPath(commands[i].path);
		for (const ShortcutSpec& shortcut : shortcuts) {
			spec.gui = spec.gui || (spec.script && shortcut.command == toLowerAscii(commands[i].name));
		}
		anyScript = anyScript || spec.script;
		spec.args = shimTemplate(commands[i].args, name, dir, depDirs);
		for (const auto& variable : env) {
			spec.env.emplace_back(variable.first, shimTemplate(variable.second, name, dir, depDirs));
		}
		if (!writeShim(paths, commands[i].name, spec, error)) {
			con::err << "Error: " << error << "." << con::endl;
			return ExitCode::Error;
		}
		commandList.push_back(commands[i].name);
	}

	if (upgrading) {
		for (const std::string& command : receiptCommandNames(old)) {
			const bool kept = containsIgnoreCase(commandList, command);

			std::string owner;
			std::string shimError;
			if (!kept && readShimOwner(paths, command, owner) == ShimOwner::Package && owner == name &&
				!removeShim(paths, command, name, shimError)) {
				con::err << "Warning: " << shimError << "." << con::endl;
			}
		}
	}

	// Шаг 7 (с этапа 5): ярлыки в меню «Пуск» (§7.11). Не вышло — предупреждение, установка продолжается.
	std::vector<std::string> createdShortcuts;
	applyShortcuts(paths, entry, versionDir, upgrading ? old.shortcuts : std::vector<std::string>(), createdShortcuts);

	// Шаг 8: квитанция — точка фиксации.
	Receipt receipt;
	receipt.name = name;
	receipt.version = entry.version;
	receipt.dir = dir;
	receipt.arch = entry.arch;
	receipt.sha256 = sha256;
	receipt.bins = entry.bins;
	receipt.installedAt = currentUtcTimestamp();
	receipt.shortcuts = createdShortcuts;
	receipt.persist = persist;
	// Команды, которые не вывести из bins (имена из bin_specs) или не восстановить по ним (env, скрипты), — списком.
	if (!entry.binSpecs.empty() || !entry.env.empty() || anyScript) {
		receipt.commands = commandList;
	}
	receipt.depends = depends;
	// auto=1 (§7.13): новая установка как зависимость; upgrade пометку сохраняет, явный install снимает.
	receipt.autoInstalled = reason == InstallReason::Dependency || (reason == InstallReason::Upgrade && upgrading && old.autoInstalled);

	if (!writeReceipt(paths, receipt)) {
		con::err << "Error: cannot write " << receiptPath(paths, name) << "." << con::endl;
		return ExitCode::Error;
	}

	// Политика кэша (DESIGN.md §7.6): после фиксации архив не нужен — распакованное в apps\.
	deleteFile(archive);

	// После шага 8 (с этапа 5): .shim зависящих пакетов — на новый каталог версии, пока старый ещё на месте.
	if (upgrading && old.dir != dir) {
		retargetDependents(paths, name, old.dir, dir);
	}

	// Шаг 9: прежняя версия. Занята запущенной программой — удалится при следующем запуске flan.
	if (upgrading && old.dir != dir) {
		const std::string oldDir = appDir + "\\" + old.dir;
		if (!removeTreeIfUnused(oldDir)) {
			addPendingDelete(paths, name + "\\" + old.dir);
			con::out << "Note: " << oldDir << " is in use; it will be removed on the next flan run." << con::endl;
		}
	}

	std::string shown;
	for (const std::string& command : commandList) {
		shown += (shown.empty() ? "" : ", ") + command;
	}

	con::out << (upgrading ? "Updated " : "Installed ") << label << " to " << versionDir << "." << con::endl;
	con::out << "Commands: " << shown << " (in " << paths.bin << ")" << con::endl;
	return ExitCode::Ok;
}
