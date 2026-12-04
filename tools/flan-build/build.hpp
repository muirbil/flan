#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>
#include "flan/format.hpp"
#include "flan/validate.hpp"
#include "nlohmann/json.hpp"

namespace fs = std::filesystem;
using ordered_json = nlohmann::ordered_json;

// Сборка под одну архитектуру из манифеста — будущая запись индекса.
struct ArchTarget {
	std::string archKey;								// ключ в манифесте: "x64", "x86", "arm64"
	uint8_t arch = 0;									// ARCH_*
	uint8_t kind = KIND_ZIP;							// KIND_ZIP или KIND_EXE (DESIGN.md §5.2)
	std::string url;									// после подстановки {version}
	std::string extractDir;								// канонический путь; пусто — корень архива
	std::string sha256;									// hex в нижнем регистре; пусто — ещё не посчитан
};

struct Manifest {
	fs::path path;
	std::string name;
	std::string version;
	std::string description;
	std::vector<std::string> bins;						// канонические пути
	std::string binList;								// те же пути через ';', как в индексе
	std::string shortcutList;							// поле shortcuts индекса (DESIGN.md §6.2); пусто — ярлыков нет
	std::vector<std::string> shortcutIcons;				// иконки ярлыков: обязаны быть в архиве
	std::string persistList;							// поле persist индекса; пусто — нет
	std::vector<std::string> exclude;					// что не распаковывается: обязано быть в архиве
	std::string excludeList;							// поле exclude индекса; пусто — нет
	std::vector<CommandSpec> commands;					// команды; из bin-объектов — тогда пишется bin_specs
	std::string binSpecList;							// поле bin_specs; пусто — команды по bins
	std::string envList;								// поле env; пусто — нет
	std::vector<std::string> depends;					// зависимости (DESIGN.md §7.13)
	std::string dependsList;							// поле depends; пусто — нет
	std::vector<ArchTarget> targets;
	ordered_json document;								// исходный документ: hash вписывает в него хэши

	// Как был записан исходный файл. При перезаписи сохраняется, иначе при core.autocrlf
	// каждый hash превращал бы CRLF рабочей копии в LF.
	bool crlf = false;
	bool bom = false;
};

// Читает и проверяет манифест (DESIGN.md §5.2). Все найденные ошибки — в errors,
// чтобы check показал их разом. requireHash: true для check и index, false для hash.
bool loadManifest(const fs::path& file, bool requireHash, Manifest& out, std::vector<std::string>& errors);

// Записывает документ манифеста обратно атомарно (временный файл -> MoveFileExW).
bool saveManifest(const Manifest& manifest, std::string& error);

// Кэш скачанных архивов: <репозиторий пакетов>\.cache\<sha256>. Адресуется содержимым,
// поэтому повторная сборка индекса сеть не трогает.
struct CachedArchive {
	std::string path;
	std::string sha256;
	uint64_t size = 0;
};

bool downloadToCache(const std::string& url, const fs::path& cacheDir, CachedArchive& out, std::string& error);
bool findInCache(const fs::path& cacheDir, const std::string& sha256, CachedArchive& out);

// Проверяет скачанный файл (DESIGN.md §8): у zip — что extract_dir в архиве есть, каждый bin и
// каждый файл из files — файл внутри него, а каждый путь exclude — файл или папка в нём; у exe —
// заголовок PE и его архитектуру. guiBins — бит i у команды i, если её файл — GUI-программа
// (подсистема PE = 2; DESIGN.md §6.2, gui_bins).
bool verifyPackageContents(const std::string& path, const ArchTarget& target, const std::vector<std::string>& bins,
	const std::vector<std::string>& files, const std::vector<std::string>& exclude, uint8_t& guiBins, std::string& error);

// Заголовок PE одиночного .exe: MZ, PE\0\0, исполняемый образ, не DLL, Machine == arch.
// data — начало файла; size — сколько байт прочитано.
bool checkPeHeader(const uint8_t* data, size_t size, uint8_t arch, std::string& error);

// Запись индекса, готовая к сериализации.
struct BuildEntry {
	std::string name;
	std::string version;
	std::string url;
	std::string extractDir;
	std::string binList;
	std::string description;
	uint32_t archiveSize = 0;
	uint8_t arch = 0;
	uint8_t kind = 0;
	uint8_t sha256[32] = {};
	uint8_t guiBins = 0;								// бит i — команда i — GUI-программа; ставит CAP_GUI
	std::string shortcuts;								// поле shortcuts; непустое — CAP_SHORTCUT
	std::string persist;								// поле persist; непустое — CAP_PERSIST
	std::string binSpecs;								// поле bin_specs; непустое — CAP_BIN_SPEC
	std::string env;									// поле env; непустое — CAP_ENV
	std::string depends;								// поле depends; непустое — CAP_DEPENDS
	std::string exclude;								// поле exclude; непустое — CAP_EXCLUDE
	bool scripts = false;								// есть команда .bat/.cmd — CAP_SCRIPT
};

struct SigningKey;

// Собирает index.flan: сортировка, пул строк, тело, сжатие raw deflate, конверт, подпись ключом key.
bool buildIndexFile(std::vector<BuildEntry> entries, uint64_t generatedAt, const SigningKey& key,
	std::vector<uint8_t>& file, std::string& error);

// Raw deflate (без заголовка zlib) — так тело индекса хранится при compression = 1.
bool deflateRaw(const std::vector<uint8_t>& data, std::vector<uint8_t>& out);

// Атомарная запись произвольного файла: временный файл рядом -> MoveFileExW.
bool writeFileAtomically(const fs::path& path, const void* data, size_t size, std::string& error);
