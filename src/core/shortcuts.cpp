#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include "core/shortcuts.hpp"
#include "core/sync.hpp"
#include "flan/hex.hpp"
#include "flan/index.hpp"
#include "flan/console.hpp"
#include "flan/fs.hpp"
#include "flan/strings.hpp"

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uuid.lib")

namespace {

	// Папка ярлыков flan в меню «Пуск» текущего пользователя.
	bool shortcutFolder(std::wstring& folder) {
#ifdef _DEBUG
		// Debug: FLAN_DEBUG_START_MENU=<каталог> — проверки не трогают настоящее меню «Пуск».
		wchar_t debugFolder[MAX_PATH];
		const DWORD length = GetEnvironmentVariableW(L"FLAN_DEBUG_START_MENU", debugFolder, MAX_PATH);
		if (length > 0 && length < MAX_PATH) {
			folder = debugFolder;
			return true;
		}
#endif
		PWSTR programs = nullptr;
		if (FAILED(SHGetKnownFolderPath(FOLDERID_Programs, KF_FLAG_DEFAULT, NULL, &programs))) {
			return false;
		}
		folder = std::wstring(programs) + L"\\flan";
		CoTaskMemFree(programs);
		return true;
	}

	// COM на время одной операции; уже инициализированный в потоке COM — не наш, не трогаем.
	struct ComScope {
		bool owned = false;
		ComScope() { owned = SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)); }
		~ComScope() { if (owned) CoUninitialize(); }
	};

	bool writeShortcut(const std::wstring& lnk, const std::wstring& target, const std::wstring& workDir,
		const std::wstring& icon, const std::wstring& description) {
		IShellLinkW* link = nullptr;
		if (FAILED(CoCreateInstance(CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)))) {
			return false;
		}
		bool ok = SUCCEEDED(link->SetPath(target.c_str())) && SUCCEEDED(link->SetWorkingDirectory(workDir.c_str())) &&
			SUCCEEDED(link->SetDescription(description.c_str())) && (icon.empty() || SUCCEEDED(link->SetIconLocation(icon.c_str(), 0)));
		if (ok) {
			IPersistFile* file = nullptr;
			ok = SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&file)));
			if (ok) {
				ok = SUCCEEDED(file->Save(lnk.c_str(), TRUE));
				file->Release();
			}
		}
		link->Release();
		return ok;
	}

	// Цель ярлыка; false — это не ярлык или его не прочитать.
	bool readShortcutTarget(const std::wstring& lnk, std::wstring& target) {
		IShellLinkW* link = nullptr;
		if (FAILED(CoCreateInstance(CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)))) {
			return false;
		}
		bool ok = false;
		IPersistFile* file = nullptr;
		if (SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&file)))) {
			if (SUCCEEDED(file->Load(lnk.c_str(), STGM_READ))) {
				std::wstring path(32768, L'\0');
				ok = SUCCEEDED(link->GetPath(&path[0], (int)path.size(), NULL, SLGP_RAWPATH));
				if (ok) {
					target = path.c_str();
				}
			}
			file->Release();
		}
		link->Release();
		return ok;
	}

	// Ярлык указывает внутрь каталога folder (FLAN_HOME или apps\<пакет>) — значит, его создал flan.
	bool pointsInto(const std::wstring& lnk, const std::string& folder) {
		std::wstring target;
		if (!readShortcutTarget(lnk, target)) {
			return false;
		}
		std::wstring prefix = s2ws(folder);
		if (!prefix.empty() && prefix.back() != L'\\') {
			prefix += L'\\';
		}
		return target.size() > prefix.size() &&
			CompareStringOrdinal(target.c_str(), (int)prefix.size(), prefix.c_str(), (int)prefix.size(), TRUE) == CSTR_EQUAL;
	}

	bool contains(const std::vector<std::string>& names, const std::string& name) {
		for (const std::string& existing : names) {
			if (equalsIgnoreAsciiCase(existing, name)) {
				return true;
			}
		}
		return false;
	}

	// Ярлыки в папке flan\, ведущие в apps\<пакет>\, кроме keep: остались от прежней версии,
	// прерванной установки или повреждённой квитанции.
	void removeStale(const FlanPaths& paths, const std::wstring& folder, const std::string& package, const std::vector<std::string>& keep) {
		std::vector<DirEntry> entries;
		if (!listDirectory(folder, entries)) {
			return;
		}
		for (const DirEntry& entry : entries) {
			std::string name;
			if ((entry.attributes & FILE_ATTRIBUTE_DIRECTORY) || !asciiName(entry.name, name) || name.size() <= 4 ||
				toLowerAscii(name.substr(name.size() - 4)) != ".lnk") {
				continue;
			}
			name.resize(name.size() - 4);
			const std::wstring lnk = folder + L"\\" + entry.name;
			if (!contains(keep, name) && pointsInto(lnk, paths.apps + "\\" + package)) {
				DeleteFileW(lnk.c_str());
			}
		}
	}

	void removeOne(const FlanPaths& paths, const std::wstring& folder, const std::string& name) {
		const std::wstring lnk = folder + L"\\" + s2ws(name) + L".lnk";
		if (GetFileAttributesW(lnk.c_str()) == INVALID_FILE_ATTRIBUTES) {
			return;
		}
		if (!pointsInto(lnk, paths.home)) {
			con::err << "Warning: the shortcut '" << name << "' does not point into " << paths.home << "; left as is." << con::endl;
			return;
		}
		if (!DeleteFileW(lnk.c_str())) {
			con::err << "Warning: cannot remove the shortcut '" << name << "' (code " << GetLastError() << ")." << con::endl;
		}
	}
}

void applyShortcuts(const FlanPaths& paths, const IndexRecord& entry, const std::string& appDir,
	const std::vector<std::string>& previous, std::vector<std::string>& created) {
	created.clear();
	const std::string& package = entry.name;
	const std::vector<CommandSpec> commands = recordCommands(entry);
	std::vector<std::string> names;
	for (const CommandSpec& command : commands) {
		names.push_back(command.name);
	}
	std::vector<ShortcutSpec> specs;
	parseShortcutList(entry.shortcuts, names, specs);						// уже проверено при чтении индекса

	std::wstring folder;
	if (!shortcutFolder(folder)) {
		if (!specs.empty()) {
			con::err << "Warning: cannot find the Start menu folder; no shortcuts created." << con::endl;
		}
		return;
	}
	// Ни ярлыков в записи, ни папки — делать нечего (обычный консольный пакет не трогает меню «Пуск»).
	if (specs.empty() && GetFileAttributesW(folder.c_str()) == INVALID_FILE_ATTRIBUTES) {
		return;
	}
	ComScope com;

	if (!specs.empty()) {
		CreateDirectoryW(folder.c_str(), NULL);
	}
	for (const ShortcutSpec& spec : specs) {
		// Куда указывает ярлык, решает клиент (§7.11): команда — .exe в пакете — на сам файл в каталоге версии
		// (при upgrade ярлык переписывается); скрипт, файл зависимости, постоянные аргументы или env пакета —
		// на прослойку команды в bin\: только она запускает команду так, как из консоли.
		const CommandSpec* command = nullptr;
		for (const CommandSpec& candidate : commands) {
			if (toLowerAscii(candidate.name) == spec.command) {
				command = &candidate;
			}
		}
		const std::wstring lnk = folder + L"\\" + s2ws(spec.name) + L".lnk";
		// Свой ярлык — из прежней квитанции или ведущий в apps\<пакет>\ (остался от прерванной установки).
		if (GetFileAttributesW(lnk.c_str()) != INVALID_FILE_ATTRIBUTES && !contains(previous, spec.name) &&
			!pointsInto(lnk, paths.apps + "\\" + package)) {
			con::err << "Warning: a shortcut '" << spec.name << "' already exists and was not created for " << package
				<< "; left as is." << con::endl;
			continue;
		}
		const bool packageExe = command != nullptr && command->path[0] != '$' &&
			toLowerAscii(command->path.substr(command->path.size() - 4)) == ".exe";
		const bool direct = packageExe && command->args.empty() && entry.env.empty();
		const std::wstring target = command == nullptr ? std::wstring()
			: s2ws(direct ? appDir + "\\" + command->path : paths.bin + "\\" + command->name + ".exe");
		const std::wstring workDir = direct ? target.substr(0, target.find_last_of(L'\\')) : s2ws(appDir);
		// Через прослойку иконка по умолчанию — всё равно из файла программы.
		const std::wstring icon = !spec.icon.empty() ? s2ws(appDir + "\\" + spec.icon)
			: packageExe && !direct ? s2ws(appDir + "\\" + command->path) : std::wstring();
		if (command == nullptr || !writeShortcut(lnk, target, workDir, icon, s2ws(entry.description))) {
			con::err << "Warning: cannot create the shortcut '" << spec.name << "'." << con::endl;
			continue;
		}
		created.push_back(spec.name);
	}

	// Ярлыки прежней версии, которых в новой нет: из старой квитанции и все, что ведут в apps\<пакет>\.
	for (const std::string& name : previous) {
		if (!contains(created, name)) {
			bool wanted = false;
			for (const ShortcutSpec& spec : specs) {
				wanted = wanted || equalsIgnoreAsciiCase(spec.name, name);
			}
			if (!wanted) {
				removeOne(paths, folder, name);
			}
		}
	}
	removeStale(paths, folder, package, created);
	RemoveDirectoryW(folder.c_str());					// только если опустела
}

void removeShortcuts(const FlanPaths& paths, const std::string& package, const std::vector<std::string>& names) {
	std::wstring folder;
	if (!shortcutFolder(folder) || GetFileAttributesW(folder.c_str()) == INVALID_FILE_ATTRIBUTES) {
		return;
	}
	ComScope com;
	for (const std::string& name : names) {
		removeOne(paths, folder, name);
	}
	removeStale(paths, folder, package, std::vector<std::string>());
	RemoveDirectoryW(folder.c_str());					// только если опустела
}

// Ярлыки пакетов (§7.11) — заново, по их записям индекса: после переноса FLAN_HOME они указывали бы
// в старое место. В квитанции только имена, поэтому нужна запись индекса той же сборки (тот же sha256);
// её нет — ярлыки пакета остаются как есть.
void refreshShortcuts(const FlanPaths& paths) {
	IndexView index;
	std::string error;
	std::vector<std::string> problems;
	bool loaded = false;
	for (Receipt& receipt : listReceipts(paths, problems)) {
		if (receipt.shortcuts.empty()) {
			continue;
		}
		if (!loaded && loadLocalIndex(paths, index, error) != ExitCode::Ok) {
			return;
		}
		loaded = true;
		IndexRecord entry;
		if (index.find(receipt.name, receipt.arch, entry, error) != FindResult::Found ||
			toHex(entry.sha256, sizeof(entry.sha256)) != receipt.sha256) {
			continue;
		}
		std::vector<std::string> created;
		applyShortcuts(paths, entry, paths.apps + "\\" + receipt.name + "\\" + receipt.dir, receipt.shortcuts, created);
		if (created != receipt.shortcuts) {
			receipt.shortcuts = created;
			writeReceipt(paths, receipt);
		}
	}
}
