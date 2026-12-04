#pragma once

#include <string>
#include "core/exit_code.hpp"
#include "core/paths.hpp"
#include "flan/index.hpp"

// Шаг 1 транзакции (DESIGN.md §7.6): сборка для архитектуры ОС (на x64 — x64, иначе x86).
// Ok; NotFound; NeedsNewer — есть только сборки, которые этот клиент пропускает (§6.2);
// Integrity — индекс повреждён; Error — архитектура не поддерживается. error — для вывода.
ExitCode findBuildForThisSystem(const IndexView& index, const std::string& name, IndexRecord& entry, std::string& error);

// Шаг 3 (DESIGN.md §7.6, §7.2): файл пакета в cache\<sha256>. Готовый и целый — без сети; иначе загрузка
// в cache\<sha256>.part с Range от уже скачанного, с хэшем на лету, не больше archive_size. Если после
// докачки хэш не сошёлся — один раз заново целиком. Сообщения печатает сам.
ExitCode fetchArchive(const FlanPaths& paths, const IndexRecord& entry, const std::string& sha256,
	const std::string& label, std::string& archive);

// Кто просит пакет (§7.13): пользователь (install снимает пометку auto=1), upgrade (пометка сохраняется)
// или другой пакет — как зависимость (новая установка — с auto=1).
enum class InstallReason {
	User,
	Upgrade,
	Dependency,
};

// Транзакция установки / обновления (DESIGN.md §7.6); неустановленные зависимости — раньше пакета,
// каждая своей транзакцией. Вызывается под блокировкой.
ExitCode installPackage(const FlanPaths& paths, const std::string& requestedName, InstallReason reason = InstallReason::User);

// Удаление: прослойки пакета, квитанция, затем каталог apps\<name>\ целиком.
// Вызывается под блокировкой.
// purge — удалить и данные persist\<name>\ (DESIGN.md §7.12), иначе они остаются для повторной установки.
ExitCode uninstallPackage(const FlanPaths& paths, const std::string& requestedName, bool purge);

// state\pending-delete: каталоги, которые не удалось удалить, потому что программа
// из них была запущена. Строка — "<name>\<dir>" или "<name>" (весь пакет) относительно apps\.
void addPendingDelete(const FlanPaths& paths, const std::string& entry);

// Повторяет отложенные удаления; вызывается в начале каждой команды под блокировкой.
void processPendingDeletes(const FlanPaths& paths);

// Удаляет каталог версии, только если в нём ничего не занято; иначе не трогает вовсе
// (DESIGN.md §7.6, шаг 9: «оставить»). Удалять по частям нельзя: у работающей программы
// пропали бы её незаблокированные файлы — например, .py рядом с python.exe.
bool removeTreeIfUnused(const std::string& path);
