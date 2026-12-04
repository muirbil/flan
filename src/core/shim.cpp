#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include "core/shim.hpp"
#include "flan/fs.hpp"
#include "flan/inflate.hpp"
#include "flan/pe.hpp"
#include "flan/resource.h"
#include "flan/validate.hpp"
#include <cstring>

namespace {
	const char* BAT_OWNER_PREFIX = "rem package=";
	const char* TARGET_KEY = "target=";
	const char* PACKAGE_KEY = "package=";
	const char* KIND_KEY = "kind=";

	std::vector<std::string> splitLines(const std::string& text, size_t limit) {
		std::vector<std::string> lines;
		size_t start = 0;
		while (start < text.size() && lines.size() < limit) {
			size_t end = text.find('\n', start);
			if (end == std::string::npos) {
				end = text.size();
			}
			std::string line = text.substr(start, end - start);
			if (!line.empty() && line.back() == '\r') {
				line.pop_back();
			}
			lines.push_back(line);
			start = end + 1;
		}
		return lines;
	}

	bool startsWith(const std::string& text, const char* prefix) {
		return text.compare(0, std::char_traits<char>::length(prefix), prefix) == 0;
	}

	bool readSmallFile(const std::string& path, std::string& text) {
		std::vector<uint8_t> bytes;
		bool tooLarge = false;
		if (!readWholeFile(path, MAX_SHIM_SIZE, bytes, tooLarge)) {
			return false;
		}
		text.assign(bytes.begin(), bytes.end());
		return true;
	}

	// Владелец по .shim: Package — файл цел и имя пакета по правилам, иначе Foreign.
	ShimOwner ownerFromShimFile(const std::string& path, std::string& owner) {
		std::string text;
		std::string target;
		if (!readSmallFile(path, text) || !parseShimFile(text, target, owner)) {
			owner.clear();
			return ShimOwner::Foreign;
		}
		return ShimOwner::Package;
	}

	ShimOwner ownerFromBat(const std::string& path, std::string& owner) {
		std::string text;
		if (!readSmallFile(path, text)) {
			owner.clear();
			return ShimOwner::Foreign;
		}
		return parseBatOwner(text, owner);
	}
}

std::string formatShimFile(const ShimSpec& spec) {
	std::string text = std::string(TARGET_KEY) + spec.target + "\n" + PACKAGE_KEY + spec.package + "\n" +
		(spec.script ? std::string(KIND_KEY) + "script\n" : spec.gui ? std::string(KIND_KEY) + "gui\n" : "") +
		(spec.args.empty() ? "" : "args=" + spec.args + "\n");
	for (const auto& variable : spec.env) {
		text += "env=" + variable.first + "=" + variable.second + "\n";
	}
	return text;
}

std::string formatShimFile(const std::string& target, const std::string& package, bool gui) {
	ShimSpec spec;
	spec.target = target;
	spec.package = package;
	spec.gui = gui;
	return formatShimFile(spec);
}

std::string shimTemplate(const std::string& text, const std::string& name, const std::string& dir, const DependencyDirs& deps) {
	std::string out;
	for (size_t i = 0; i < text.size(); i++) {
		if (text.compare(i, 2, "$$") == 0) {
			out += "$$";
			i += 1;
		}
		else if (text.compare(i, 5, "$dir(") == 0) {
			// Каталог версии зависимости — из её квитанции (§7.13); при её upgrade .shim переписывается.
			const size_t close = text.find(')', i);
			const std::string dep = toLowerAscii(text.substr(i + 5, close - i - 5));
			std::string depDir;
			for (const auto& known : deps) {
				depDir = known.first == dep ? known.second : depDir;
			}
			out += "$bin\\..\\apps\\" + dep + "\\" + depDir;
			i = close;
		}
		else if (text.compare(i, 8, "$persist") == 0) {
			out += "$bin\\..\\persist\\" + name;
			i += 7;
		}
		else if (text.compare(i, 4, "$dir") == 0 && text.compare(i, 5, "$dir(") != 0) {
			out += "$bin\\..\\apps\\" + name + "\\" + dir;
			i += 3;
		}
		else {
			out += text[i];
		}
	}
	return out;
}

bool parseShimFile(const std::string& text, std::string& target, std::string& package) {
	bool gui = false;
	return parseShimFile(text, target, package, gui);
}

bool parseShimFile(const std::string& text, std::string& target, std::string& package, bool& gui) {
	bool script = false;
	return parseShimFile(text, target, package, gui, script);
}

bool parseShimFile(const std::string& text, std::string& target, std::string& package, bool& gui, bool& script) {
	target.clear();
	package.clear();
	gui = false;
	script = false;

	bool haveTarget = false;
	bool havePackage = false;
	for (const std::string& line : splitLines(text, 64)) {
		if (startsWith(line, TARGET_KEY) && !haveTarget) {
			target = line.substr(std::char_traits<char>::length(TARGET_KEY));
			haveTarget = true;
		}
		else if (startsWith(line, PACKAGE_KEY) && !havePackage) {
			package = line.substr(std::char_traits<char>::length(PACKAGE_KEY));
			havePackage = true;
		}
		else if (startsWith(line, KIND_KEY)) {
			// Незнакомый вид (из будущей версии) — как консольная команда: прослойка сама решит по своему заголовку.
			const std::string kind = line.substr(std::char_traits<char>::length(KIND_KEY));
			gui = kind == "gui";
			script = kind == "script";
		}
	}

	if (!haveTarget || target.empty() || !havePackage || !isSafePackageName(package)) {
		target.clear();
		package.clear();
		return false;
	}
	return true;
}

ShimOwner parseBatOwner(const std::string& text, std::string& owner) {
	owner.clear();

	const std::vector<std::string> lines = splitLines(text, 2);
	if (lines.size() < 2 || toLowerAscii(lines[0]) != "@echo off" || !startsWith(lines[1], BAT_OWNER_PREFIX)) {
		return ShimOwner::Foreign;
	}

	const std::string name = lines[1].substr(std::char_traits<char>::length(BAT_OWNER_PREFIX));
	if (!isSafePackageName(name)) {
		return ShimOwner::Foreign;
	}

	owner = name;
	return ShimOwner::Package;
}

std::string shimExePath(const FlanPaths& paths, const std::string& command) {
	return paths.bin + "\\" + command + ".exe";
}

std::string shimFilePath(const FlanPaths& paths, const std::string& command) {
	return paths.bin + "\\" + command + ".shim";
}

std::string batShimPath(const FlanPaths& paths, const std::string& command) {
	return paths.bin + "\\" + command + ".bat";
}

std::string shimReferencePath(const FlanPaths& paths) {
	return paths.bin + "\\.shim.exe";
}

std::string shimGuiReferencePath(const FlanPaths& paths) {
	return paths.bin + "\\.shim-gui.exe";
}

std::string shimReferencePath(const FlanPaths& paths, bool gui) {
	return gui ? shimGuiReferencePath(paths) : shimReferencePath(paths);
}

ShimOwner readShimOwner(const FlanPaths& paths, const std::string& command, std::string& owner) {
	owner.clear();

	// bin\flan.exe — сам клиент (§7.1, 7.4): команда пакета с этим именем — всегда конфликт.
	if (toLowerAscii(command) == "flan") {
		return ShimOwner::Foreign;
	}

	const bool exe = pathExists(shimExePath(paths, command));
	const bool shim = pathExists(shimFilePath(paths, command));
	const bool bat = pathExists(batShimPath(paths, command));

	std::string exeOwner;
	if (shim) {
		if (ownerFromShimFile(shimFilePath(paths, command), exeOwner) != ShimOwner::Package) {
			return ShimOwner::Foreign;
		}
	}
	else if (exe) {
		return ShimOwner::Foreign;							// .exe без .shim создан не flan
	}

	std::string batOwner;
	if (bat && ownerFromBat(batShimPath(paths, command), batOwner) != ShimOwner::Package) {
		return ShimOwner::Foreign;
	}

	if (!exeOwner.empty() && !batOwner.empty() && exeOwner != batOwner) {
		return ShimOwner::Foreign;							// две прослойки разных пакетов — не наша ситуация
	}

	owner = !exeOwner.empty() ? exeOwner : batOwner;
	return owner.empty() ? ShimOwner::None : ShimOwner::Package;
}

bool embeddedShim(const void*& data, size_t& size) {
	// Ресурс — сжатый shim.exe (tools\pack-shim.ps1): "FSHZ", исходный размер (uint32), raw deflate.
	// Распаковывается тем же tinfl, что и индекс, один раз за запуск.
	static std::vector<uint8_t> unpacked;
	static bool tried = false;
	static bool ok = false;
	if (!tried) {
		tried = true;
		const HRSRC resource = FindResourceW(NULL, MAKEINTRESOURCEW(IDR_SHIM), MAKEINTRESOURCEW(10));	// RT_RCDATA
		const HGLOBAL loaded = resource != NULL ? LoadResource(NULL, resource) : NULL;
		const DWORD bytes = resource != NULL ? SizeofResource(NULL, resource) : 0;
		const uint8_t* packed = loaded != NULL ? static_cast<const uint8_t*>(LockResource(loaded)) : nullptr;
		uint32_t rawSize = 0;
		if (packed != nullptr && bytes > 8 && std::memcmp(packed, "FSHZ", 4) == 0) {
			std::memcpy(&rawSize, packed + 4, sizeof(rawSize));
			std::string error;
			ok = rawSize <= 1024 * 1024 && inflateRawExact(packed + 8, bytes - 8, rawSize, unpacked, error);
		}
	}
	data = ok ? unpacked.data() : nullptr;
	size = ok ? unpacked.size() : 0;
	return ok;
}

bool shimReferenceBytes(bool gui, std::string& bytes) {
	const void* data = nullptr;
	size_t size = 0;
	if (!embeddedShim(data, size)) {
		return false;
	}
	bytes.assign(static_cast<const char*>(data), size);
	return !gui || setPeSubsystem(reinterpret_cast<uint8_t*>(&bytes[0]), bytes.size(), PE_SUBSYSTEM_GUI);
}

bool ensureShimReference(const FlanPaths& paths, bool gui, std::string& error) {
	const std::string reference = shimReferencePath(paths, gui);
	if (isRegularFile(reference)) {
		return true;
	}

	std::string bytes;
	if (!shimReferenceBytes(gui, bytes)) {
		error = "this flan.exe carries no shim (built without its resource)";
		return false;
	}
	if (!saveFileAtomically(reference, bytes)) {
		error = "cannot write " + reference;
		return false;
	}
	return true;
}

namespace {

	// Ссылка на эталон: жёсткая, а на не-NTFS и после 1023 ссылок — копия.
	bool linkToReference(const std::string& exe, const std::string& reference) {
		return CreateHardLinkW(extendedPath(exe).c_str(), extendedPath(reference).c_str(), NULL) ||
			copyFile(reference, exe, false);
	}
}

bool fileIsGui(const std::string& path) {
	const HANDLE file = CreateFileW(extendedPath(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
		OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (file == INVALID_HANDLE_VALUE) {
		return false;
	}
	// Заголовок — в начале файла: хватает первых 64 КБ.
	std::vector<uint8_t> head(64 * 1024);
	DWORD got = 0;
	const BOOL read = ReadFile(file, head.data(), (DWORD)head.size(), &got, NULL);
	CloseHandle(file);
	uint16_t subsystem = 0;
	return read && peSubsystem(head.data(), got, subsystem) && subsystem == PE_SUBSYSTEM_GUI;
}

bool shimIsGui(const FlanPaths& paths, const std::string& command) {
	std::string text;
	std::string target;
	std::string package;
	bool gui = false;
	bool script = false;
	if (!readSmallFile(shimFilePath(paths, command), text) || !parseShimFile(text, target, package, gui, script)) {
		return false;
	}
	return script ? fileIsGui(shimExePath(paths, command)) : gui;
}

bool writeShim(const FlanPaths& paths, const std::string& command, const ShimSpec& spec, std::string& error) {
	const bool gui = spec.gui;
	if (!ensureShimReference(paths, gui, error)) {
		return false;
	}

	// Тип команды до записи: сменился (обновление сделало программу GUI или наоборот) — ссылку перевешиваем.
	const std::string shimFile = shimFilePath(paths, command);
	const bool hadShim = pathExists(shimFile);
	const bool oldGui = hadShim ? shimIsGui(paths, command) : gui;

	const std::string text = formatShimFile(spec);
	if (text.size() > MAX_SHIM_SIZE) {
		error = "the arguments and environment of the command '" + command + "' are too long";
		return false;
	}
	if (!saveFileAtomically(shimFile, text)) {
		error = "cannot write " + shimFile;
		return false;
	}

	// Ссылка уже есть того же типа — это наша прослойка (владельца проверил вызывающий), она лишь прочитает
	// новый .shim. Другого типа — новая ссылка рядом, старое имя удаляется или уезжает в tmp\ (занято
	// работающей программой), новая встаёт на место.
	const std::string exe = shimExePath(paths, command);
	const std::string reference = shimReferencePath(paths, gui);
	if (!pathExists(exe)) {
		if (!linkToReference(exe, reference)) {
			error = "cannot create " + exe + " (code " + std::to_string(GetLastError()) + ")";
			return false;
		}
	}
	else if (hadShim && oldGui != gui) {
		const std::string fresh = exe + ".new";
		deleteFile(fresh);
		if (!linkToReference(fresh, reference) || (!deleteFile(exe) && !moveAside(paths, exe)) || !moveFile(fresh, exe, false)) {
			error = "cannot switch " + exe + " to the " + (gui ? "GUI" : "console") + " shim (code " + std::to_string(GetLastError()) + ")";
			deleteFile(fresh);
			return false;
		}
	}

	// Переход с этапов 1–2: своя .bat больше не нужна (rg.exe и так находится раньше rg.bat).
	std::string owner;
	const std::string bat = batShimPath(paths, command);
	if (pathExists(bat) && ownerFromBat(bat, owner) == ShimOwner::Package && owner == spec.package) {
		deleteFile(bat);
	}
	return true;
}

bool moveAside(const FlanPaths& paths, const std::string& path) {
	static unsigned counter = 0;
	const std::string aside = paths.tmp + "\\shim-" + std::to_string(GetCurrentProcessId()) + "-" +
		std::to_string(GetTickCount64()) + "-" + std::to_string(counter++) + ".exe";
	return moveFile(path, aside, false);
}

bool removeShim(const FlanPaths& paths, const std::string& command, const std::string& package, std::string& error) {
	std::string owner;
	const ShimOwner state = readShimOwner(paths, command, owner);
	if (state == ShimOwner::None) {
		return true;
	}
	if (state != ShimOwner::Package || owner != package) {
		error = "command '" + command + "' does not belong to " + package + "; left as is";
		return false;
	}

	// Имя .exe, через которое сейчас работает программа, не удалить, но переименовать можно:
	// такая прослойка уезжает в tmp\ и удаляется при следующей меняющей команде (§7.4).
	const std::string exe = shimExePath(paths, command);
	if (pathExists(exe) && !deleteFile(exe) && !moveAside(paths, exe)) {
		error = "cannot remove " + exe + " (code " + std::to_string(GetLastError()) + ")";
		return false;
	}

	const std::string shimFile = shimFilePath(paths, command);
	if (pathExists(shimFile) && !deleteFile(shimFile)) {
		error = "cannot remove " + shimFile + " (code " + std::to_string(GetLastError()) + ")";
		return false;
	}

	const std::string bat = batShimPath(paths, command);
	if (pathExists(bat) && !deleteFile(bat)) {
		error = "cannot remove " + bat + " (code " + std::to_string(GetLastError()) + ")";
		return false;
	}
	return true;
}

std::vector<std::string> shimsOwnedBy(const FlanPaths& paths, const std::string& package) {
	std::vector<std::string> commands;

	std::vector<DirEntry> entries;
	if (!listDirectory(extendedPath(paths.bin), entries)) {
		return commands;
	}

	for (const DirEntry& entry : entries) {
		if (entry.attributes & FILE_ATTRIBUTE_DIRECTORY) {
			continue;
		}

		// Обход — по "*", окончания проверяются в коде: маска *.bat совпала бы и с коротким
		// именем 8.3 ("foo.batch" -> FOO~1.BAT). Не-ASCII имена прослойками flan не бывают.
		std::string name;
		if (!asciiName(entry.name, name)) {
			continue;
		}
		const std::string lower = toLowerAscii(name);
		const bool shim = lower.size() > 5 && lower.compare(lower.size() - 5, 5, ".shim") == 0;
		const bool bat = lower.size() > 4 && lower.compare(lower.size() - 4, 4, ".bat") == 0;
		if (!shim && !bat) {
			continue;
		}

		const std::string command = name.substr(0, name.size() - (shim ? 5 : 4));
		if (!isSafeName(command)) {
			continue;
		}

		std::string owner;
		const ShimOwner state = shim ? ownerFromShimFile(paths.bin + "\\" + name, owner)
			: ownerFromBat(paths.bin + "\\" + name, owner);
		if (state != ShimOwner::Package || owner != package) {
			continue;
		}

		bool seen = false;
		for (const std::string& existing : commands) {
			seen = seen || toLowerAscii(existing) == toLowerAscii(command);
		}
		if (!seen) {
			commands.push_back(command);
		}
	}

	return commands;
}

void cleanTemporary(const FlanPaths& paths) {
	const std::wstring tmp = extendedPath(paths.tmp);
	std::vector<DirEntry> entries;
	if (!listDirectory(tmp, entries)) {
		return;
	}
	// Под блокировкой другого flan нет: всё в tmp\ — наши остатки. Занятое останется до следующего раза.
	for (const DirEntry& entry : entries) {
		removeTreeW(tmp + L"\\" + entry.name);
	}
}
