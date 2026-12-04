#pragma once

#include <string>
#include <vector>
#include "core/paths.hpp"

// persist — данные, переживающие обновления (DESIGN.md §7.12, с этапа 5). Живут в persist\<name>\<путь>,
// а в каталоге версии на их месте junction (каталог) или жёсткая ссылка (файл). Том без них (FAT32,
// сетевой путь) — данные остаются в каталоге версии и при обновлении переносятся из прежнего в новый.

std::string persistDir(const FlanPaths& paths, const std::string& name);

// Подключает данные к staging новой версии, до его переименования в каталог версии (§7.6). oldDir —
// каталог прежней версии (пусто — первая установка). false — установку надо прервать, причина в error.
bool attachPersist(const FlanPaths& paths, const std::string& name, const std::vector<std::string>& items,
	const std::string& staging, const std::string& oldDir, std::string& error);
