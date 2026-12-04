#pragma once

#include <cctype>
#include <cstddef>
#include <string>
#include <vector>

// Имена и пути приходят из индекса, манифестов, квитанций и argv. Всё это недоверенные
// данные, а попадают они в пути файлов, в имена прослоек и в аргументы запускаемых
// процессов. Поэтому единая строгая проверка на входе — общая для клиента и генератора.

constexpr size_t MAX_NAME_LENGTH = 64;
constexpr size_t MAX_URL_LENGTH = 2048;

// Вместе с путём профиля должно укладываться в MAX_PATH, иначе ANSI-функции ФС откажут.
constexpr size_t MAX_RELATIVE_PATH_LENGTH = 160;
constexpr size_t MAX_PATH_SEGMENTS = 8;

// CON, PRN, AUX, NUL, COM1..9, LPT1..9 остаются устройствами с любым расширением:
// открытие "CON.txt" обращается к консоли, а не к файлу.
inline bool isReservedDeviceName(const std::string& name) {
	std::string stem = name.substr(0, name.find('.'));
	for (char& c : stem) {
		c = (char)std::toupper((unsigned char)c);
	}

	if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL") {
		return true;
	}

	if (stem.size() == 4 && stem[3] >= '1' && stem[3] <= '9' &&
		(stem.compare(0, 3, "COM") == 0 || stem.compare(0, 3, "LPT") == 0)) {
		return true;
	}

	return false;
}

// Белый список: только [A-Za-z0-9._-] (с allowPlus — и '+'). Разделители путей, "..", кавычки и
// управляющие символы отсекаются самим набором, а не отдельными проверками.
inline bool isSafeNameChars(const std::string& name, bool allowPlus) {
	if (name.empty() || name.length() > MAX_NAME_LENGTH) {
		return false;
	}

	// Ведущие '.' и '-' дают скрытые файлы и строки, похожие на ключи командной строки.
	if (name.front() == '.' || name.front() == '-') {
		return false;
	}

	// Windows молча отбрасывает точку в конце имени, из-за чего "evil.exe." и "evil.exe"
	// указывают на один файл при разных строках проверки.
	if (name.back() == '.') {
		return false;
	}

	for (const char c : name) {
		const bool allowed =
			(c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || (allowPlus && c == '+');

		if (!allowed) {
			return false;
		}
	}

	return !isReservedDeviceName(name);
}

inline bool isSafeName(const std::string& name) {
	return isSafeNameChars(name, false);
}

// Версия пакета и имя каталога версии (DESIGN.md §5.2, с 0.5.0): как isSafeName, но с '+' —
// "25.0.1+8" у JDK. '+' безопасен и в путях Windows, и в командной строке cmd.
inline bool isSafeVersion(const std::string& version) {
	return isSafeNameChars(version, true);
}

// Исполняемый файл часто лежит во вложенной папке архива (ripgrep-13.0.0-.../rg.exe).
// Каждый сегмент проходит ту же проверку, что и версия (с этапа 5 — с '+': "jdk-25.0.5.1+2"),
// поэтому "..", буквы дисков и абсолютные пути невозможны по построению. На выходе
// разделители приведены к '\'.
inline bool normalizeRelativePath(const std::string& path, std::string& normalized) {
	normalized.clear();

	if (path.empty() || path.length() > MAX_RELATIVE_PATH_LENGTH) {
		return false;
	}

	size_t segments = 0;
	size_t start = 0;

	while (start <= path.length()) {
		size_t end = path.find_first_of("/\\", start);
		if (end == std::string::npos) {
			end = path.length();
		}

		const std::string segment = path.substr(start, end - start);
		if (!isSafeVersion(segment) || ++segments > MAX_PATH_SEGMENTS) {
			normalized.clear();
			return false;
		}

		if (!normalized.empty()) {
			normalized += '\\';
		}
		normalized += segment;

		start = end + 1;
	}

	return true;
}

inline bool isHttpsUrl(const std::string& url) {
	if (url.length() > MAX_URL_LENGTH) {
		return false;
	}

	const std::string prefix = "https://";
	if (url.length() <= prefix.length()) {
		return false;
	}

	for (size_t i = 0; i < prefix.length(); i++) {
		if (std::tolower((unsigned char)url[i]) != prefix[i]) {
			return false;
		}
	}

	return true;
}

// Hex-строки из метаданных могут прийти в любом регистре.
inline bool equalsIgnoreAsciiCase(const std::string& a, const std::string& b) {
	if (a.length() != b.length()) {
		return false;
	}

	for (size_t i = 0; i < a.length(); i++) {
		if (std::tolower((unsigned char)a[i]) != std::tolower((unsigned char)b[i])) {
			return false;
		}
	}

	return true;
}

// ---------------------------------------------------------------------------
// Поля индекса формата 2 и манифестов (DESIGN.md §5.2). Генератор и клиент
// проверяют их одним и тем же кодом.

constexpr size_t MAX_DESCRIPTION_LENGTH = 100;
constexpr size_t MAX_BINS = 8;

inline std::string toLowerAscii(std::string s) {
	for (char& c : s) {
		c = (char)std::tolower((unsigned char)c);
	}
	return s;
}

// Имена каталогов в Windows нечувствительны к регистру: "RipGrep" и "ripgrep"
// разошлись бы в индексе, но столкнулись бы на диске. Поэтому только строчные.
inline bool isSafePackageName(const std::string& name) {
	if (!isSafeName(name)) {
		return false;
	}

	for (const char c : name) {
		if (c >= 'A' && c <= 'Z') {
			return false;
		}
	}

	return true;
}

// Описание только печатается: достаточно ограничить длину и отсечь управляющие символы.
inline bool isSafeDescription(const std::string& description) {
	if (description.length() > MAX_DESCRIPTION_LENGTH) {
		return false;
	}

	for (const unsigned char c : description) {
		if (c < 0x20 || c == 0x7F) {
			return false;
		}
	}

	return true;
}

// Сверх isHttpsUrl: только печатные ASCII без пробелов (строка уходит в WinHttpCrackUrl
// и в вывод) и без «плавающих» ссылок /latest/ — их содержимое меняется,
// и хэш однажды перестал бы совпадать.
inline bool isSafePackageUrl(const std::string& url) {
	if (!isHttpsUrl(url)) {
		return false;
	}

	for (const unsigned char c : url) {
		if (c <= 0x20 || c >= 0x7F) {
			return false;
		}
	}

	return toLowerAscii(url).find("/latest/") == std::string::npos;
}

// В индексе и квитанциях пути хранятся только в каноническом виде, который выдаёт
// normalizeRelativePath. Любой другой вид ("a/b", "a\\\\b") там означает повреждение.
inline bool isCanonicalRelativePath(const std::string& path) {
	std::string normalized;
	return normalizeRelativePath(path, normalized) && normalized == path;
}

// Скрипт-команда (с этапа 5, CAP_SCRIPT): файл .bat или .cmd в любом регистре.
inline bool isScriptPath(const std::string& path) {
	const std::string extension = path.size() > 4 ? toLowerAscii(path.substr(path.size() - 4)) : std::string();
	return extension == ".bat" || extension == ".cmd";
}

// Имя команды — последний сегмент без ".exe" (в любом регистре), а со scripts — и без ".bat", ".cmd".
// Пустая строка — из этого пути команду не получить.
inline std::string commandNameFromBin(const std::string& bin, bool scripts = false) {
	const size_t slash = bin.find_last_of("\\/");
	std::string last = bin.substr(slash == std::string::npos ? 0 : slash + 1);

	if (last.length() <= 4 || !(equalsIgnoreAsciiCase(last.substr(last.length() - 4), ".exe") || (scripts && isScriptPath(last)))) {
		return std::string();
	}

	last.resize(last.length() - 4);
	return isSafeName(last) ? last : std::string();
}

// Список bins: 1–8 канонических путей через ';', каждый оканчивается на .exe (со scripts — или .bat, .cmd),
// имена команд не повторяются без учёта регистра — как и файлы прослоек в bin\.
// ';' в путях недопустим самим белым списком, поэтому разделитель однозначен.
inline bool parseBinList(const std::string& list, std::vector<std::string>& bins, bool scripts = false) {
	bins.clear();

	size_t start = 0;
	while (start <= list.length()) {
		size_t end = list.find(';', start);
		if (end == std::string::npos) {
			end = list.length();
		}

		const std::string bin = list.substr(start, end - start);
		const std::string command = toLowerAscii(commandNameFromBin(bin, scripts));

		if (!isCanonicalRelativePath(bin) || command.empty() || bins.size() == MAX_BINS) {
			bins.clear();
			return false;
		}

		for (const std::string& previous : bins) {
			if (toLowerAscii(commandNameFromBin(previous, scripts)) == command) {
				bins.clear();
				return false;
			}
		}

		bins.push_back(bin);
		start = end + 1;
	}

	return true;
}

// ----- Ярлыки в меню «Пуск» (DESIGN.md §5.2, §6.2, §7.11; с этапа 5) -----

constexpr size_t MAX_SHORTCUTS = 8;
constexpr size_t MAX_SHORTCUT_NAME_LENGTH = 64;

// Имя ярлыка становится именем файла <имя>.lnk: печатный ASCII без \ / : * ? " < > | и ';'
// (';' — разделитель в квитанции), без пробела в начале и в конце, без точки в конце, не имя устройства.
inline bool isSafeShortcutName(const std::string& name) {
	if (name.empty() || name.length() > MAX_SHORTCUT_NAME_LENGTH || name.front() == ' ' || name.back() == ' ' ||
		name.back() == '.') {
		return false;
	}
	for (const char c : name) {
		if (c < 0x20 || c > 0x7E || std::string("\\/:*?\"<>|;").find(c) != std::string::npos) {
			return false;
		}
	}
	return !isReservedDeviceName(name);
}

// Имена команд пакета по его bins.
inline std::vector<std::string> commandNames(const std::vector<std::string>& bins) {
	std::vector<std::string> names;
	for (const std::string& bin : bins) {
		names.push_back(commandNameFromBin(bin, true));
	}
	return names;
}

struct ShortcutSpec {
	std::string name;									// имя ярлыка
	std::string command;								// команда пакета, в нижнем регистре
	std::string icon;									// путь относительно корня приложения; пусто — иконка программы
};

// Иконка ярлыка: канонический относительный путь к .ico или .exe.
inline bool isShortcutIcon(const std::string& path) {
	if (!isCanonicalRelativePath(path) || path.size() < 5) {
		return false;
	}
	const std::string extension = toLowerAscii(path.substr(path.size() - 4));
	return extension == ".ico" || extension == ".exe";
}

// Поле shortcuts записи индекса: "имя\tкоманда\tиконка\n" на ярлык, иконка может быть пустой.
// commands — имена команд пакета (в любом регистре); команда ярлыка обязана быть среди них.
// Имена ярлыков не повторяются без учёта регистра — как файлы в одной папке.
inline bool parseShortcutList(const std::string& field, const std::vector<std::string>& commands, std::vector<ShortcutSpec>& out) {
	out.clear();
	if (!field.empty() && field.back() != '\n') {
		return false;
	}
	for (size_t start = 0; start < field.size();) {
		// Строка "имя\tкоманда\tиконка": ровно два '\t' до '\n'.
		const size_t end = field.find('\n', start);
		const size_t tab1 = field.find('\t', start);
		const size_t tab2 = tab1 < end ? field.find('\t', tab1 + 1) : std::string::npos;
		if (tab2 >= end || field.find('\t', tab2 + 1) < end || out.size() == MAX_SHORTCUTS) {
			out.clear();
			return false;
		}
		out.emplace_back();
		ShortcutSpec& spec = out.back();
		spec.name.assign(field, start, tab1 - start);
		spec.command = toLowerAscii(field.substr(tab1 + 1, tab2 - tab1 - 1));
		spec.icon.assign(field, tab2 + 1, end - tab2 - 1);
		start = end + 1;

		bool ok = isSafeShortcutName(spec.name) && (spec.icon.empty() || isShortcutIcon(spec.icon));
		bool known = false;
		for (const std::string& command : commands) {
			known = known || equalsIgnoreAsciiCase(command, spec.command);
		}
		for (size_t i = 0; i + 1 < out.size(); i++) {
			ok = ok && !equalsIgnoreAsciiCase(out[i].name, spec.name);
		}
		if (!ok || !known) {
			out.clear();
			return false;
		}
	}
	return true;
}

inline std::string formatShortcutList(const std::vector<ShortcutSpec>& specs) {
	std::string field;
	for (const ShortcutSpec& spec : specs) {
		field += spec.name + "\t" + spec.command + "\t" + spec.icon + "\n";
	}
	return field;
}

// ----- persist и exclude (DESIGN.md §5.2, §6.2, §7.3, §7.12; с этапа 5) -----

constexpr size_t MAX_PERSIST = 16;
constexpr size_t MAX_EXCLUDE = 16;

// Путь path совпадает с folder или лежит внутри него (канонические пути, регистр не важен, как в NTFS).
inline bool pathCovers(const std::string& folder, const std::string& path) {
	return path.size() >= folder.size() && (path.size() == folder.size() || path[folder.size()] == '\\') &&
		equalsIgnoreAsciiCase(path.substr(0, folder.size()), folder);
}

// Список "путь\n" из канонических путей, не больше limit, без повторов и вложений друг в друга;
// ни один путь не накрывает защищённый файл из protectedFiles.
inline bool parsePathList(const std::string& field, size_t limit, const std::vector<std::string>& protectedFiles,
	std::vector<std::string>& out) {
	out.clear();
	if (!field.empty() && field.back() != '\n') {
		return false;
	}
	for (size_t start = 0; start < field.size();) {
		const size_t end = field.find('\n', start);
		const std::string path = field.substr(start, end - start);
		start = end + 1;
		bool ok = isCanonicalRelativePath(path) && out.size() < limit;
		for (const std::string& previous : out) {
			ok = ok && !pathCovers(previous, path) && !pathCovers(path, previous);
		}
		for (const std::string& file : protectedFiles) {
			ok = ok && !pathCovers(path, file);
		}
		if (!ok) {
			out.clear();
			return false;
		}
		out.push_back(path);
	}
	return true;
}

// Поле persist записи индекса: "путь\n" на строку, пути относительно корня приложения. Пути не повторяются
// и не вложены друг в друга (junction внутри junction), и ни один не совпадает с файлом команды и не содержит
// его: программа обновлялась бы вместе с настройками.
inline bool parsePersistList(const std::string& field, const std::vector<std::string>& bins, std::vector<std::string>& out) {
	return parsePathList(field, MAX_PERSIST, bins, out);
}

// Поле exclude (CAP_EXCLUDE): файлы и папки архива, которые не распаковываются (обновлялки, деинсталляторы).
// Как persist: без повторов и вложений; не накрывает файл команды и иконку ярлыка — их обязаны найти
// после распаковки — и не пересекается с persist ни в какую сторону: начальное содержимое persist
// берётся из архива, и половина его, вырезанная exclude, — почти наверняка ошибка манифеста.
inline bool parseExcludeList(const std::string& field, const std::vector<std::string>& bins, const std::vector<std::string>& icons,
	const std::vector<std::string>& persist, std::vector<std::string>& out) {
	std::vector<std::string> protectedFiles = bins;
	protectedFiles.insert(protectedFiles.end(), icons.begin(), icons.end());
	if (!parsePathList(field, MAX_EXCLUDE, protectedFiles, out)) {
		return false;
	}
	for (const std::string& path : out) {
		for (const std::string& kept : persist) {
			if (pathCovers(path, kept) || pathCovers(kept, path)) {
				out.clear();
				return false;
			}
		}
	}
	return true;
}

inline std::string formatLineList(const std::vector<std::string>& items) {
	std::string field;
	for (const std::string& item : items) {
		field += item + "\n";
	}
	return field;
}

// ----- Команды и env (DESIGN.md §5.2, §6.2, §7.4, §7.13; с этапа 5) -----

constexpr size_t MAX_TEMPLATE_LENGTH = 1024;
constexpr size_t MAX_ENV = 16;
constexpr size_t MAX_DEPENDS = 8;
constexpr size_t MAX_DEPENDS_DEPTH = 8;									// длина цепочки «пакет -> зависимость -> …»

inline bool containsIgnoreCase(const std::vector<std::string>& items, const std::string& item) {
	for (const std::string& existing : items) {
		if (equalsIgnoreAsciiCase(existing, item)) {
			return true;
		}
	}
	return false;
}

// Поле depends: "имя\n" на строку — имена пакетов, не сам пакет и не flan, без повторов, до MAX_DEPENDS.
inline bool parseDependsList(const std::string& field, const std::string& self, std::vector<std::string>& out) {
	out.clear();
	if (!field.empty() && field.back() != '\n') {
		return false;
	}
	for (size_t start = 0; start < field.size();) {
		const size_t end = field.find('\n', start);
		const std::string name = field.substr(start, end - start);
		start = end + 1;
		if (!isSafePackageName(name) || name == self || name == "flan" || containsIgnoreCase(out, name) || out.size() == MAX_DEPENDS) {
			out.clear();
			return false;
		}
		out.push_back(name);
	}
	return true;
}

// Значение с подстановками: печатный ASCII (без '\t' и '\n'), '$' — только $dir, $persist, $dir(<имя>)
// с именем из depends и $$ (сам знак). %VAR% не трогается: его раскрывает прослойка при запуске.
inline bool isSafeTemplate(const std::string& text, const std::vector<std::string>& depends) {
	if (text.size() > MAX_TEMPLATE_LENGTH) {
		return false;
	}
	for (size_t i = 0; i < text.size(); i++) {
		if (text[i] < 0x20 || text[i] > 0x7E) {
			return false;
		}
		if (text[i] != '$') {
			continue;
		}
		if (text.compare(i, 2, "$$") == 0) {
			i += 1;
		}
		else if (text.compare(i, 8, "$persist") == 0) {
			i += 7;
		}
		else if (text.compare(i, 5, "$dir(") == 0) {
			const size_t close = text.find(')', i);
			if (close == std::string::npos || !containsIgnoreCase(depends, text.substr(i + 5, close - i - 5))) {
				return false;
			}
			i = close;
		}
		else if (text.compare(i, 4, "$dir") == 0) {
			i += 3;
		}
		else {
			return false;
		}
	}
	return true;
}

// Команда пакета (bin_specs): имя, путь (файл пакета из bins или $dir(<зависимость>)\…) и фиксированные
// аргументы — уже экранированная командная строка с подстановками.
struct CommandSpec {
	std::string name;
	std::string path;
	std::string args;
};

// Цель команды в каталоге зависимости: "$dir(<имя>)\<канонический путь>". dep — имя зависимости.
inline bool splitDependencyPath(const std::string& path, std::string& dep, std::string& rest) {
	const size_t close = path.find(')');
	if (path.compare(0, 5, "$dir(") != 0 || close == std::string::npos || close + 1 >= path.size() || path[close + 1] != '\\') {
		return false;
	}
	dep = path.substr(5, close - 5);
	rest = path.substr(close + 2);
	return isCanonicalRelativePath(rest);
}

// Поле bin_specs: "команда\tпуть\tаргументы\n". Имена команд по правилам isSafeName, не "flan", без повторов;
// путь — элемент bins (каждый элемент bins нужен хоть одной команде) или файл зависимости из depends;
// у файла — расширение команды (.exe; с CAP_SCRIPT — и .bat, .cmd: scripts).
inline bool parseCommandSpecs(const std::string& field, const std::vector<std::string>& bins, const std::vector<std::string>& depends,
	bool scripts, std::vector<CommandSpec>& out) {
	out.clear();
	if (field.empty() || field.back() != '\n') {
		return false;
	}
	std::vector<bool> used(bins.size(), false);
	for (size_t start = 0; start < field.size();) {
		const size_t end = field.find('\n', start);
		const size_t tab1 = field.find('\t', start);
		const size_t tab2 = tab1 < end ? field.find('\t', tab1 + 1) : std::string::npos;
		if (tab2 >= end || field.find('\t', tab2 + 1) < end || out.size() == MAX_BINS) {
			out.clear();
			return false;
		}
		out.emplace_back();
		CommandSpec& spec = out.back();
		spec.name.assign(field, start, tab1 - start);
		spec.path.assign(field, tab1 + 1, tab2 - tab1 - 1);
		spec.args.assign(field, tab2 + 1, end - tab2 - 1);
		start = end + 1;

		const std::string file = spec.path.substr(spec.path.find_last_of('\\') + 1);
		const std::string extension = file.size() > 4 ? toLowerAscii(file.substr(file.size() - 4)) : std::string();
		bool ok = isSafeName(spec.name) && toLowerAscii(spec.name) != "flan" && isSafeTemplate(spec.args, depends) &&
			(extension == ".exe" || (scripts && (extension == ".bat" || extension == ".cmd")));
		for (size_t i = 0; i + 1 < out.size(); i++) {
			ok = ok && !equalsIgnoreAsciiCase(out[i].name, spec.name);
		}
		std::string dep;
		std::string rest;
		bool known = splitDependencyPath(spec.path, dep, rest) && containsIgnoreCase(depends, dep);
		for (size_t i = 0; i < bins.size(); i++) {
			if (bins[i] == spec.path) {
				known = true;
				used[i] = true;
			}
		}
		if (!ok || !known) {
			out.clear();
			return false;
		}
	}
	for (const bool isUsed : used) {
		if (!isUsed) {
			out.clear();
			return false;
		}
	}
	return true;
}

// Команды пакета: из bin_specs, а без них — по одной на элемент bins (имя — имя файла без .exe).
inline std::vector<CommandSpec> commandsFromBins(const std::vector<std::string>& bins) {
	std::vector<CommandSpec> commands;
	for (const std::string& bin : bins) {
		commands.push_back(CommandSpec{ commandNameFromBin(bin, true), bin, std::string() });
	}
	return commands;
}

inline bool isSafeEnvName(const std::string& name) {
	if (name.empty() || name.size() > MAX_NAME_LENGTH || (name[0] >= '0' && name[0] <= '9')) {
		return false;
	}
	for (const char c : name) {
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) {
			return false;
		}
	}
	return true;
}

// Поле env: "ИМЯ\tзначение\n". Имена — [A-Za-z_][A-Za-z0-9_]*, без повторов (в Windows регистр не важен).
inline bool parseEnvList(const std::string& field, const std::vector<std::string>& depends,
	std::vector<std::pair<std::string, std::string>>& out) {
	out.clear();
	if (!field.empty() && field.back() != '\n') {
		return false;
	}
	for (size_t start = 0; start < field.size();) {
		const size_t end = field.find('\n', start);
		const size_t tab = field.find('\t', start);
		if (tab >= end || field.find('\t', tab + 1) < end || out.size() == MAX_ENV) {
			out.clear();
			return false;
		}
		std::string name = field.substr(start, tab - start);
		std::string value = field.substr(tab + 1, end - tab - 1);
		start = end + 1;
		bool ok = isSafeEnvName(name) && isSafeTemplate(value, depends);
		for (const auto& previous : out) {
			ok = ok && !equalsIgnoreAsciiCase(previous.first, name);
		}
		if (!ok) {
			out.clear();
			return false;
		}
		out.emplace_back(std::move(name), std::move(value));
	}
	return true;
}

// Аргумент для командной строки по правилам CommandLineToArgvW (flan-build: args команд). В кавычках —
// если есть пробел, табуляция, кавычка или '$' (подстановка может принести пробелы); '\' перед кавычкой удваиваются.
inline std::string quoteArgument(const std::string& arg) {
	if (!arg.empty() && arg.find_first_of(" \t\"$") == std::string::npos) {
		return arg;
	}
	std::string out = "\"";
	size_t backslashes = 0;
	for (const char c : arg) {
		if (c == '\\') {
			backslashes++;
			continue;
		}
		out.append(c == '"' ? backslashes * 2 + 1 : backslashes, '\\');
		backslashes = 0;
		out += c;
	}
	out.append(backslashes * 2, '\\');
	return out + "\"";
}