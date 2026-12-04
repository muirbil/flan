#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include "build.hpp"
#include "flan/hex.hpp"
#include "flan/index.hpp"
#include "flan/validate.hpp"
#include <fstream>
#include <iterator>
#include <set>

namespace {

	const std::set<std::string> TOP_LEVEL_KEYS = { "name", "version", "description", "homepage", "license", "bin", "shortcuts", "persist", "exclude", "env", "depends", "arch" };
	const std::set<std::string> BIN_KEYS = { "path", "name", "args" };
	const std::set<std::string> SHORTCUT_KEYS = { "name", "command", "icon" };
	const std::set<std::string> ARCH_KEYS = { "url", "extract_dir", "sha256", "kind" };

	// {version} — единственная подстановка (DESIGN.md §5.2).
	std::string expandVersion(const std::string& text, const std::string& version) {
		static const std::string token = "{version}";

		std::string result;
		size_t position = 0;
		for (;;) {
			const size_t found = text.find(token, position);
			if (found == std::string::npos) {
				result.append(text, position, std::string::npos);
				return result;
			}
			result.append(text, position, found - position);
			result += version;
			position = found + token.size();
		}
	}

	// Строковое поле: отсутствует — ok и present = false; не строка — ошибка.
	bool readOptionalString(const ordered_json& object, const char* key, std::string& out, bool& present,
		const std::string& where, std::vector<std::string>& errors) {
		present = false;
		const auto it = object.find(key);
		if (it == object.end()) {
			return true;
		}
		if (!it->is_string()) {
			errors.push_back(where + "'" + key + "' must be a string");
			return false;
		}
		out = it->get<std::string>();
		present = true;
		return true;
	}

	// Обязательное строковое поле: одна ошибка на одну проблему.
	bool readRequiredString(const ordered_json& object, const char* key, std::string& out,
		const std::string& where, std::vector<std::string>& errors) {
		bool present = false;
		if (!readOptionalString(object, key, out, present, where, errors)) {
			return false;
		}
		if (!present) {
			errors.push_back(where + "'" + key + "' is required");
			return false;
		}
		return true;
	}
}

bool loadManifest(const fs::path& file, bool requireHash, Manifest& out, std::vector<std::string>& errors) {
	out = Manifest();
	out.path = file;

	const std::string fileName = file.filename().string();
	const std::string where = fileName + ": ";
	const size_t errorsBefore = errors.size();

	std::ifstream in(file, std::ios::binary);
	if (!in) {
		errors.push_back(where + "cannot open file");
		return false;
	}

	const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
	out.crlf = text.find("\r\n") != std::string::npos;
	out.bom = text.compare(0, 3, "\xEF\xBB\xBF") == 0;

	try {
		out.document = ordered_json::parse(text);
	}
	catch (const nlohmann::json::exception& e) {
		errors.push_back(where + "invalid JSON: " + e.what());
		return false;
	}

	const ordered_json& doc = out.document;
	if (!doc.is_object()) {
		errors.push_back(where + "manifest must be a JSON object");
		return false;
	}

	// Неизвестные поля — почти всегда опечатка ("extractdir"), которая иначе молча потерялась бы.
	for (auto it = doc.begin(); it != doc.end(); ++it) {
		if (TOP_LEVEL_KEYS.count(it.key()) == 0) {
			errors.push_back(where + "unknown field '" + it.key() + "'");
		}
	}

	bool present = false;

	if (readRequiredString(doc, "name", out.name, where, errors)) {
		if (!isSafePackageName(out.name)) {
			errors.push_back(where + "'name' must be lowercase [a-z0-9._-], without a leading '.' or '-'");
		}
		else if (out.name + ".json" != fileName) {
			errors.push_back(where + "'name' must match the file name (expected '" + out.name + ".json')");
		}
	}

	if (readRequiredString(doc, "version", out.version, where, errors) && !isSafeVersion(out.version)) {
		errors.push_back(where + "'version' must be [A-Za-z0-9._+-] (it becomes a directory name)");
	}

	if (readOptionalString(doc, "description", out.description, present, where, errors) && present &&
		!isSafeDescription(out.description)) {
		errors.push_back(where + "'description' must be at most " + std::to_string(MAX_DESCRIPTION_LENGTH) +
			" bytes without control characters");
	}

	// Только для людей: в индекс не попадают, проверяется лишь тип.
	std::string ignored;
	readOptionalString(doc, "homepage", ignored, present, where, errors);
	readOptionalString(doc, "license", ignored, present, where, errors);

	// depends (этап 5, DESIGN.md §7.13): только имена. Есть ли такие пакеты и нет ли цикла — проверяет loadManifests.
	const auto dependsIt = doc.find("depends");
	if (dependsIt != doc.end()) {
		bool valid = dependsIt->is_array() && !dependsIt->empty();
		for (size_t i = 0; valid && i < dependsIt->size(); i++) {
			valid = (*dependsIt)[i].is_string();
			if (valid) {
				out.dependsList += (*dependsIt)[i].get<std::string>() + "\n";
			}
		}
		if (!valid || !parseDependsList(out.dependsList, out.name, out.depends)) {
			errors.push_back(where + "'depends' must be an array of 1 to " + std::to_string(MAX_DEPENDS) +
				" package names, without repeats, the package itself and flan");
			out.dependsList.clear();
			out.depends.clear();
		}
	}
	const std::vector<std::string>& depends = out.depends;

	// bin: строка — путь к .exe в пакете; объект (этап 5, DESIGN.md §5.2) — {path, name?, args?}.
	// Путь "$dir(<зависимость>)\…" — файл в каталоге версии зависимости (тогда пишется bin_specs).
	// Команды без повторов имён; bin-объект делает список команд полем bin_specs.
	const auto binIt = doc.find("bin");
	if (binIt == doc.end()) {
		errors.push_back(where + "'bin' is required");
	}
	else if (!binIt->is_array() || binIt->empty() || binIt->size() > MAX_BINS) {
		errors.push_back(where + "'bin' must be an array of 1 to " + std::to_string(MAX_BINS) + " paths or objects");
	}
	else {
		const size_t binErrorsBefore = errors.size();
		bool objects = false;
		for (size_t i = 0; i < binIt->size(); i++) {
			const std::string label = where + "bin[" + std::to_string(i) + "]: ";
			const ordered_json& item = (*binIt)[i];
			CommandSpec command;
			std::string path;
			if (item.is_string()) {
				path = item.get<std::string>();
			}
			else if (item.is_object()) {
				objects = true;
				for (auto field = item.begin(); field != item.end(); ++field) {
					if (BIN_KEYS.count(field.key()) == 0) {
						errors.push_back(label + "unknown field '" + field.key() + "'");
					}
				}
				if (!readRequiredString(item, "path", path, label, errors)) {
					continue;
				}
				readOptionalString(item, "name", command.name, present, label, errors);
				const auto args = item.find("args");
				if (args != item.end()) {
					bool valid = args->is_array();
					for (size_t a = 0; valid && a < args->size(); a++) {
						valid = (*args)[a].is_string() && isSafeTemplate((*args)[a].get<std::string>(), depends);
						if (valid) {
							command.args += (command.args.empty() ? "" : " ") + quoteArgument((*args)[a].get<std::string>());
						}
					}
					if (!valid || !isSafeTemplate(command.args, depends)) {
						errors.push_back(label + "'args' must be an array of printable strings; '$' only as $dir, $persist, $$");
					}
				}
			}
			else {
				errors.push_back(label + "must be a path or an object");
				continue;
			}

			std::string dep;
			std::string rest;
			const bool inDependency = path.compare(0, 5, "$dir(") == 0;
			if (inDependency) {
				// Файл зависимости: в bins не попадает — его нет в архиве этого пакета.
				std::string normalized;
				if (!splitDependencyPath(path, dep, rest) || !containsIgnoreCase(depends, dep) ||
					!normalizeRelativePath(rest, normalized) || commandNameFromBin(normalized, true).empty()) {
					errors.push_back(label + "'$dir(<name>)\\<path to an .exe, .bat or .cmd>' needs <name> in 'depends'");
					continue;
				}
				command.path = "$dir(" + toLowerAscii(dep) + ")\\" + normalized;
				rest = normalized;
				objects = true;
			}
			else if (!normalizeRelativePath(path, command.path) || commandNameFromBin(command.path, true).empty()) {
				errors.push_back(label + "not a safe relative path to an .exe, .bat or .cmd");
				continue;
			}
			if (command.name.empty()) {
				command.name = commandNameFromBin(inDependency ? rest : command.path, true);
			}
			// Команда flan — только у самого пакета flan (его правила — в loadManifests, DESIGN.md §5.3).
			if (!isSafeName(command.name) || (toLowerAscii(command.name) == "flan" && out.name != "flan")) {
				errors.push_back(label + "'name' must be [A-Za-z0-9._-] and not 'flan'");
				continue;
			}
			for (const CommandSpec& previous : out.commands) {
				if (equalsIgnoreAsciiCase(previous.name, command.name)) {
					errors.push_back(label + "duplicate command name '" + command.name + "'");
				}
			}
			if (!inDependency && !containsIgnoreCase(out.bins, command.path)) {
				out.bins.push_back(command.path);
				out.binList += (out.binList.empty() ? "" : ";") + command.path;
			}
			out.commands.push_back(command);
		}

		// Окончательное слово — у тех же функций, которыми клиент проверяет запись.
		std::vector<std::string> parsed;
		if (errors.size() == binErrorsBefore && !(out.binList.empty() && objects) && !parseBinList(out.binList, parsed, true)) {
			errors.push_back(where + "'bin' list is rejected by the client validator");
		}
		if (objects && errors.size() == binErrorsBefore) {
			for (const CommandSpec& command : out.commands) {
				out.binSpecList += command.name + "\t" + command.path + "\t" + command.args + "\n";
			}
			std::vector<CommandSpec> specs;
			if (!parseCommandSpecs(out.binSpecList, out.bins, depends, true, specs)) {
				errors.push_back(where + "'bin' objects are rejected by the client validator");
			}
		}
	}

	// env (этап 5, DESIGN.md §5.2, §7.13): переменные только для процессов этого пакета.
	const auto envIt = doc.find("env");
	if (envIt != doc.end()) {
		bool valid = envIt->is_object() && !envIt->empty() && envIt->size() <= MAX_ENV;
		for (auto variable = envIt->begin(); valid && variable != envIt->end(); ++variable) {
			valid = variable->is_string();
			if (valid) {
				out.envList += variable.key() + "\t" + variable->get<std::string>() + "\n";
			}
		}
		std::vector<std::pair<std::string, std::string>> parsed;
		if (!valid || !parseEnvList(out.envList, depends, parsed)) {
			errors.push_back(where + "'env' must be an object of 1 to " + std::to_string(MAX_ENV) +
				" NAME: \"value\" pairs ([A-Za-z_][A-Za-z0-9_]*, printable values, '$' only as $dir, $persist, $$)");
			out.envList.clear();
		}
	}
	// shortcuts (этап 5, DESIGN.md §5.2, §7.11): ярлыки на команды этого пакета.
	const auto shortcutsIt = doc.find("shortcuts");
	if (shortcutsIt != doc.end()) {
		if (!shortcutsIt->is_array() || shortcutsIt->empty() || shortcutsIt->size() > MAX_SHORTCUTS) {
			errors.push_back(where + "'shortcuts' must be an array of 1 to " + std::to_string(MAX_SHORTCUTS) + " objects");
		}
		else {
			const size_t shortcutErrorsBefore = errors.size();
			std::vector<ShortcutSpec> specs;
			for (size_t i = 0; i < shortcutsIt->size(); i++) {
				const std::string label = where + "shortcuts[" + std::to_string(i) + "]: ";
				const ordered_json& item = (*shortcutsIt)[i];
				if (!item.is_object()) {
					errors.push_back(label + "must be an object");
					continue;
				}
				for (auto field = item.begin(); field != item.end(); ++field) {
					if (SHORTCUT_KEYS.count(field.key()) == 0) {
						errors.push_back(label + "unknown field '" + field.key() + "'");
					}
				}
				ShortcutSpec spec;
				if (readRequiredString(item, "name", spec.name, label, errors) && !isSafeShortcutName(spec.name)) {
					errors.push_back(label + "'name' must be printable ASCII up to " + std::to_string(MAX_SHORTCUT_NAME_LENGTH) +
						" bytes without \\ / : * ? \" < > | ;");
				}
				if (readRequiredString(item, "command", spec.command, label, errors)) {
					spec.command = toLowerAscii(spec.command);
					bool known = false;
					for (const CommandSpec& command : out.commands) {
						known = known || toLowerAscii(command.name) == spec.command;
					}
					if (!known) {
						errors.push_back(label + "'command' must be one of this package's commands");
					}
				}
				std::string icon;
				if (readOptionalString(item, "icon", icon, present, label, errors) && present) {
					if (!normalizeRelativePath(icon, spec.icon) || !isShortcutIcon(spec.icon)) {
						errors.push_back(label + "'icon' must be a safe relative path to an .ico or .exe file");
					}
					else {
						out.shortcutIcons.push_back(spec.icon);
					}
				}
				specs.push_back(spec);
			}

			// Окончательное слово — у той же функции, которой поле проверяет клиент.
			std::vector<std::string> commands;
			for (const CommandSpec& command : out.commands) {
				commands.push_back(command.name);
			}
			std::vector<ShortcutSpec> parsed;
			out.shortcutList = formatShortcutList(specs);
			if (errors.size() == shortcutErrorsBefore && !parseShortcutList(out.shortcutList, commands, parsed)) {
				errors.push_back(where + "'shortcuts' are rejected by the client validator (duplicate names?)");
			}
		}
	}

	// persist (этап 5, DESIGN.md §5.2, §7.12): пути, которые переживают обновление.
	const auto persistIt = doc.find("persist");
	if (persistIt != doc.end()) {
		std::vector<std::string> items;
		bool valid = persistIt->is_array() && !persistIt->empty() && persistIt->size() <= MAX_PERSIST;
		for (size_t i = 0; valid && i < persistIt->size(); i++) {
			std::string canonical;
			valid = (*persistIt)[i].is_string() && normalizeRelativePath((*persistIt)[i].get<std::string>(), canonical);
			items.push_back(canonical);
		}
		std::vector<std::string> parsed;
		out.persistList = formatLineList(items);
		if (!valid || !parsePersistList(out.persistList, out.bins, parsed)) {
			errors.push_back(where + "'persist' must be 1 to " + std::to_string(MAX_PERSIST) + " safe relative paths, " +
				"not repeated, not nested, and not a command's file or a folder holding one");
			out.persistList.clear();
		}
	}

	// exclude (этап 5, DESIGN.md §5.2, §7.3): что из архива не распаковывается. Есть ли эти пути
	// в архиве — проверяет verifyPackageContents: опечатка иначе молча ничего бы не вырезала.
	const auto excludeIt = doc.find("exclude");
	if (excludeIt != doc.end()) {
		std::vector<std::string> items;
		bool valid = excludeIt->is_array() && !excludeIt->empty() && excludeIt->size() <= MAX_EXCLUDE;
		for (size_t i = 0; valid && i < excludeIt->size(); i++) {
			std::string canonical;
			valid = (*excludeIt)[i].is_string() && normalizeRelativePath((*excludeIt)[i].get<std::string>(), canonical);
			items.push_back(canonical);
		}
		std::vector<std::string> persist;
		parsePersistList(out.persistList, out.bins, persist);
		out.excludeList = formatLineList(items);
		if (!valid || !parseExcludeList(out.excludeList, out.bins, out.shortcutIcons, persist, out.exclude)) {
			errors.push_back(where + "'exclude' must be 1 to " + std::to_string(MAX_EXCLUDE) + " safe relative paths, " +
				"not repeated, not nested, not covering a command's file or a shortcut icon, and not overlapping 'persist'");
			out.excludeList.clear();
			out.exclude.clear();
		}
	}

	// arch: хотя бы одна сборка, у каждой url, sha256 и необязательные extract_dir, kind.
	const auto archIt = doc.find("arch");
	if (archIt == doc.end()) {
		errors.push_back(where + "'arch' is required");
	}
	else if (!archIt->is_object() || archIt->empty()) {
		errors.push_back(where + "'arch' must be a non-empty object");
	}
	else {
		for (auto it = archIt->begin(); it != archIt->end(); ++it) {
			const std::string label = where + "arch." + it.key() + ": ";

			ArchTarget target;
			target.archKey = it.key();
			if (!archFromName(it.key(), target.arch)) {
				errors.push_back(label + "unknown architecture (expected x64, x86 or arm64)");
				continue;
			}

			const ordered_json& build = it.value();
			if (!build.is_object()) {
				errors.push_back(label + "must be an object");
				continue;
			}

			for (auto field = build.begin(); field != build.end(); ++field) {
				if (ARCH_KEYS.count(field.key()) == 0) {
					errors.push_back(label + "unknown field '" + field.key() + "'");
				}
			}

			std::string url;
			if (readRequiredString(build, "url", url, label, errors)) {
				target.url = expandVersion(url, out.version);
				if (target.url.find_first_of("{}") != std::string::npos) {
					errors.push_back(label + "'url' has an unknown placeholder (only {version} is supported)");
				}
				else if (!isSafePackageUrl(target.url)) {
					errors.push_back(label + "'url' must be https://, printable ASCII, and not a floating /latest/ link");
				}
			}

			std::string kind;
			if (readOptionalString(build, "kind", kind, present, label, errors) && present) {
				if (kind == "exe") {
					target.kind = KIND_EXE;
				}
				else if (kind != "zip") {
					errors.push_back(label + "'kind' must be \"zip\" or \"exe\"");
				}
			}

			std::string extractDir;
			if (readOptionalString(build, "extract_dir", extractDir, present, label, errors) && present) {
				const std::string expanded = expandVersion(extractDir, out.version);
				if (target.kind == KIND_EXE) {
					errors.push_back(label + "'extract_dir' is not allowed for kind \"exe\"");
				}
				else if (expanded.find_first_of("{}") != std::string::npos) {
					errors.push_back(label + "'extract_dir' has an unknown placeholder (only {version} is supported)");
				}
				else if (!expanded.empty() && !normalizeRelativePath(expanded, target.extractDir)) {
					errors.push_back(label + "'extract_dir' is not a safe relative path");
				}
			}

			// kind = exe (DESIGN.md §5.2): скачанный файл ложится под единственным именем из bin.
			if (target.kind == KIND_EXE &&
				(out.bins.size() != 1 || out.bins[0].find('\\') != std::string::npos)) {
				errors.push_back(label + "kind \"exe\" needs exactly one 'bin' that is a plain file name");
			}
			if (target.kind == KIND_EXE && !out.exclude.empty()) {
				errors.push_back(label + "kind \"exe\" has nothing to exclude");
			}
			// У одиночного .exe других файлов нет: иконка ярлыка — только он сам.
			for (const std::string& icon : out.shortcutIcons) {
				if (target.kind == KIND_EXE && (out.bins.empty() || !equalsIgnoreAsciiCase(icon, out.bins[0]))) {
					errors.push_back(label + "kind \"exe\" has no files besides its bin; a shortcut icon can only be the bin itself");
				}
			}

			// Пока hash не отработал, на месте хэша может быть что угодно, например заглушка.
			std::string hash;
			uint8_t bytes[32];
			if (readOptionalString(build, "sha256", hash, present, label, errors) && present && fromHex(hash, bytes, sizeof(bytes))) {
				target.sha256 = toLowerAscii(hash);
			}
			else if (requireHash) {
				errors.push_back(label + "'sha256' must be 64 hex characters (run: flan-build hash " + fileName + ")");
			}

			out.targets.push_back(target);
		}
	}

	return errors.size() == errorsBefore;
}

bool saveManifest(const Manifest& manifest, std::string& error) {
	// ordered_json сохраняет порядок полей, каким его написал автор. Отступ — 2 пробела,
	// как в примере DESIGN.md §5.2; UTF-8 в описании остаётся как есть.
	const std::string json = manifest.document.dump(2) + "\n";

	// Переводы строк и BOM — как в исходном файле. Внутри JSON-строк сырых '\n' не бывает
	// (они экранируются), поэтому заменяются только переводы строк самой разметки.
	std::string text = manifest.bom ? "\xEF\xBB\xBF" : "";
	for (const char c : json) {
		if (c == '\n' && manifest.crlf) {
			text += '\r';
		}
		text += c;
	}

	return writeFileAtomically(manifest.path, text.data(), text.size(), error);
}
