#pragma once
#include <cstdint>
#include <string>
#include <vector>

// Слой файловой системы (DESIGN.md §7.1). Пути снаружи — UTF-8; в UTF-16 с префиксом \\?\
// их переводит extendedPath прямо перед вызовом W-функции. A-функций в клиенте нет.

// UTF-8 путь -> UTF-16 для W-функций: абсолютный, с '\' вместо '/', без "." и "..",
// с префиксом \\?\ (сетевой путь — \\?\UNC\). Уже начинающийся с \\?\ путь не меняется.
std::wstring extendedPath(const std::string& path);

// То же без префикса \\?\ — для мест, где он не годится (командная строка процесса, вывод).
std::wstring fullPath(const std::string& path);

// Корень flan (DESIGN.md §7.1): FLAN_HOME или %USERPROFILE%\.flan.
bool resolveFlanHome(std::string& home, std::string& error);

// Проверка и нормализация значения FLAN_HOME: абсолютный путь (X:\… или \\server\share\…),
// '/' -> '\', без "." и "..", без завершающего '\'. Отдельно от resolveFlanHome — ради тестов.
bool parseFlanHome(const std::string& value, std::string& home, std::string& error);

bool createDirectory(const std::string& path);
bool deleteFile(const std::string& path);
bool pathExists(const std::string& path);

// MoveFileExW с MOVEFILE_WRITE_THROUGH; replace — с MOVEFILE_REPLACE_EXISTING.
bool moveFile(const std::string& from, const std::string& to, bool replace);
bool copyFile(const std::string& from, const std::string& to, bool overwrite);

// Файл целиком, но не больше limit байт: размер проверяется до чтения,
// поэтому огромный файл не попадает в память. tooLarge различает «больше limit» и «не прочитать».
bool readWholeFile(const std::string& path, uint64_t limit, std::vector<uint8_t>& out, bool& tooLarge);

// Атомарная запись: <path>.tmp, затем MoveFileExW с заменой. Читатель без блокировки
// видит либо старый файл, либо новый, но не половину (DESIGN.md §7.6).
bool saveFileAtomically(const std::string& path, const std::string& data);

bool isDirectory(const std::string& path);
bool isRegularFile(const std::string& path);

// Размер файла; false — файла нет или он недоступен.
bool fileSize(const std::string& path, uint64_t& size);

// Сколько байт доступно текущему пользователю на томе, где лежит каталог.
bool freeDiskSpace(const std::string& directory, uint64_t& bytes);

// Обход каталога (DESIGN.md §7.1): только шаблон "*", FindExInfoBasic; "." и ".." пропускаются.
// Имена — UTF-16 как есть: в UTF-8 они не переводятся никогда.
struct DirEntry {
	std::wstring name;
	uint32_t attributes = 0;
};
bool listDirectory(const std::wstring& dir, std::vector<DirEntry>& entries);

// Имя из обхода -> строка, только если оно целиком из печатных ASCII-символов. Дальше вызывающий
// проверяет его белым списком (isSafePackageName, isSafeName); прочие имена пропускаются.
bool asciiName(const std::wstring& name, std::string& out);

// Удаление дерева и проверка занятости — целиком на UTF-16 (DESIGN.md §7.1, §7.6).
// По ссылкам (junction, symlink) не ходит: удаляет саму ссылку. «Только чтение» снимает.
// false — что-то осталось (обычно занятый файл).
bool removeTree(const std::string& path);
bool removeTreeW(const std::wstring& path);

// Занят ли хоть один файл в дереве (DESIGN.md §7.6, «Занятость каталога»).
bool treeInUse(const std::wstring& dir);

// Один ли это файл: сравниваются идентификаторы, а не строки путей (регистр, 8.3, жёсткие ссылки).
bool sameFileId(const std::string& a, const std::string& b);

// Точка повторного анализа (junction, symlink) ли это — по атрибутам самой записи.
bool isReparsePoint(const std::string& path);

// Junction (точка подключения каталога) link -> target (DESIGN.md §7.12): создаётся без прав администратора.
// link не должно существовать; target — существующий локальный каталог.
bool createJunction(const std::string& link, const std::string& target);

// Можно ли на томе, где лежит path, делать junction и жёсткие ссылки: локальный том с
// FILE_SUPPORTS_REPARSE_POINTS и FILE_SUPPORTS_HARD_LINKS (NTFS — да, FAT32 и сетевой путь — нет).
bool linksSupported(const std::string& path);


