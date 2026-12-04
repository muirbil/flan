#pragma once

#include <string>
#include <vector>
#include "core/paths.hpp"

// Прослойки (DESIGN.md §7.4): bin\<cmd>.exe — жёсткая ссылка на эталон bin\.shim.exe (на не-NTFS
// и после 1023 ссылок — копия), bin\<cmd>.shim — куда вести и чья команда:
//   target=..\apps\ripgrep\15.2.0\rg.exe
//   package=ripgrep
// .bat этапов 1–2 больше не создаются; их код — только чтение и переход: .bat своего пакета
// считается его прослойкой и удаляется при установке и удалении.

enum class ShimOwner {
	None,												// прослойки нет
	Package,											// прослойка flan, владелец — в owner
	Foreign,											// файл есть, но создан не flan (или повреждён)
};

// Предел .shim: столько читает сама прослойка (MAX_SHIM_FILE в shim\shim.cpp); args и env бывают длинными.
constexpr uint64_t MAX_SHIM_SIZE = 64 * 1024;

// Содержимое .shim (DESIGN.md §7.4). С этапа 5: gui — прослойка — ссылка на GUI-эталон (строка kind=gui);
// script — цель .bat/.cmd (строка kind=script; GUI-режим скрипта задаёт только эталон, §7.4);
// args — фиксированные аргументы (уже экранированные), env — переменные процесса. В args и env пути
// записаны относительно bin\ через $bin (shimTemplate), $$ — знак '$'.
struct ShimSpec {
	std::string target;
	std::string package;
	bool gui = false;
	bool script = false;
	std::string args;
	std::vector<std::pair<std::string, std::string>> env;
};

std::string formatShimFile(const ShimSpec& spec);
std::string formatShimFile(const std::string& target, const std::string& package, bool gui = false);

// Каталоги версий установленных зависимостей пакета: имя -> dir из их квитанций (§7.13).
using DependencyDirs = std::vector<std::pair<std::string, std::string>>;

// Подстановки (DESIGN.md §5.2) -> вид для .shim: $dir -> $bin\..\apps\<name>\<dir>, $persist ->
// $bin\..\persist\<name>, $dir(<dep>) -> $bin\..\apps\<dep>\<каталог из deps>; $$ остаётся $$ (его
// разворачивает прослойка). text уже проверен isSafeTemplate.
std::string shimTemplate(const std::string& text, const std::string& name, const std::string& dir, const DependencyDirs& deps = DependencyDirs());
bool parseShimFile(const std::string& text, std::string& target, std::string& package);
bool parseShimFile(const std::string& text, std::string& target, std::string& package, bool& gui);
// script — строка kind=script; gui у неё false: режим скрипта виден только по эталону (shimIsGui).
bool parseShimFile(const std::string& text, std::string& target, std::string& package, bool& gui, bool& script);

// Подсистема PE файла — GUI (2)? По первым 64 КБ файла; не прочитался — false.
bool fileIsGui(const std::string& path);

// Прослойка команды — на GUI-эталоне: по .shim (kind=gui), а у скрипта — по заголовку PE самой прослойки.
bool shimIsGui(const FlanPaths& paths, const std::string& command);

// Владелец .bat-прослойки этапов 1–2: вторая строка "rem package=<name>".
ShimOwner parseBatOwner(const std::string& text, std::string& owner);

std::string shimExePath(const FlanPaths& paths, const std::string& command);
std::string shimFilePath(const FlanPaths& paths, const std::string& command);
std::string batShimPath(const FlanPaths& paths, const std::string& command);
std::string shimReferencePath(const FlanPaths& paths);
std::string shimGuiReferencePath(const FlanPaths& paths);			// bin\.shim-gui.exe (с этапа 5)
std::string shimReferencePath(const FlanPaths& paths, bool gui);

// Кому принадлежит команда: .exe с .shim, .shim без .exe (прерванная запись — тоже наша) и .bat
// этапов 1–2. bin\<cmd>.exe без .shim, имя самого flan и расхождение владельцев — Foreign.
ShimOwner readShimOwner(const FlanPaths& paths, const std::string& command, std::string& owner);

// target — путь программы относительно bin\. Сначала атомарно пишется .shim, потом ссылка:
// оборвалось между ними — .shim без .exe остаётся нашим, а не чужим. Своя .bat удаляется.
// gui — ссылка на GUI-эталон; сменился тип команды при обновлении — ссылка перевешивается.
bool writeShim(const FlanPaths& paths, const std::string& command, const ShimSpec& spec, std::string& error);

// Удаляет прослойку пакета package: .exe (занятый работающей программой — переносит в tmp\), затем .shim
// и свою .bat. .shim удаляется после .exe: пока .exe на месте, команда остаётся нашей. Команду другого
// владельца не трогает вовсе (false с объяснением).
bool removeShim(const FlanPaths& paths, const std::string& command, const std::string& package, std::string& error);

// Занятый работающей программой .exe (удалить нельзя, переименовать можно) — в tmp\ под уникальным
// именем; его удалит cleanTemporary при следующей меняющей команде.
bool moveAside(const FlanPaths& paths, const std::string& path);

// Имена команд всех прослоек пакета (и .exe, и .bat).
std::vector<std::string> shimsOwnedBy(const FlanPaths& paths, const std::string& package);

// Эталон прослойки — ресурс работающего flan.exe. false — ресурса нет (например, в тестах).
bool embeddedShim(const void*& data, size_t& size);

// Байты эталона: консольного — ресурс как есть; GUI — тот же файл с подсистемой 2 в заголовке PE.
bool shimReferenceBytes(bool gui, std::string& bytes);

// Эталон из ресурса, если его ещё нет. Обновляет эталоны flan setup и, если они устарели, начало
// каждой изменяющей команды (§7.4, §7.9).
bool ensureShimReference(const FlanPaths& paths, bool gui, std::string& error);

// tmp\ — перенесённые туда занятые прослойки. Вызывается в начале меняющей команды под блокировкой.
void cleanTemporary(const FlanPaths& paths);
