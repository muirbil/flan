#pragma once

#include <string>
#include <vector>
#include "core/paths.hpp"
#include "core/receipt.hpp"
#include "flan/validate.hpp"

// Ярлыки в меню «Пуск» (DESIGN.md §7.11, с этапа 5): %APPDATA%\Microsoft\Windows\Start Menu\Programs\flan\<имя>.lnk.
// Debug-сборка читает FLAN_DEBUG_START_MENU=<каталог> и создаёт ярлыки там, а не в настоящем меню «Пуск».

// Ярлыки пакета по записи индекса: specs — уже проверенный список, appDir — каталог версии, bins — пути
// команд пакета (относительно appDir), description — подсказка ярлыка. previous — имена ярлыков из старой
// квитанции этого пакета; перезаписать или удалить можно только их и ярлыки, ведущие в apps\<package>\. В created — имена созданных
// (для новой квитанции). Ошибки — предупреждения: пакет работает и без ярлыков.
void applyShortcuts(const FlanPaths& paths, const std::string& package, const std::vector<ShortcutSpec>& specs,
	const std::string& appDir, const std::vector<std::string>& bins, const std::string& description,
	const std::vector<std::string>& previous, std::vector<std::string>& created);

// Удаляет ярлыки пакета: из квитанции (names) — только указывающие внутрь FLAN_HOME, и любые в папке flan\,
// что ведут в apps\<package>\ (так и повреждённая квитанция не оставляет ярлыков). Пустая папка — тоже.
void removeShortcuts(const FlanPaths& paths, const std::string& package, const std::vector<std::string>& names);

// flan setup: ярлыки установленных пакетов заново — по записям индекса той же сборки (sha256 из квитанции).
// После переноса FLAN_HOME они указывали бы в старое место. Записи той же сборки нет — ярлыки пакета не трогаются.
void refreshShortcuts(const FlanPaths& paths);
