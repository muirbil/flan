#pragma once
#include <cstddef>
#include <cstdint>

// Раскладка index.flan, формат 2 (DESIGN.md §6).
// Все числа little-endian — как и на всех архитектурах Windows, поэтому структуры
// читаются из буфера простым memcpy. Размеры и смещения закреплены static_assert:
// случайно сдвинутое поле ломает сборку, а не совместимость с уже выпущенными индексами.

#pragma pack(push, 1)

// Конверт — то, что лежит на сервере.
struct Envelope {
	char     magic[8];									// "FLANIDX\0"
	uint16_t envelope_version;							// = ENVELOPE_VERSION
	uint8_t  key_id;									// какой встроенный ключ проверяет подпись; 0 = без подписи
	uint8_t  compression;								// COMPRESSION_*
	uint32_t payload_size;								// байт тела после конверта (сжатого)
	uint32_t raw_size;									// байт тела после распаковки
	uint32_t reserved;									// = 0
	uint8_t  signature[64];								// ECDSA P-256, r||s; при key_id = 0 — нули
};

// Заголовок тела. Таблица записей идёт сразу за ним.
struct IndexHeader {
	char     magic[8];									// "FLANBODY"
	uint16_t format;									// = INDEX_FORMAT
	uint16_t entry_size;								// >= sizeof(IndexEntry): новые поля дописываются в конец записи
	uint32_t entry_count;
	uint64_t generated_at;								// unix-время сборки; монотонно растёт
	uint32_t strings_offset;							// от начала тела
	uint32_t strings_size;
};

// Строка в пуле: off — от начала пула (strings_offset), без '\0'.
struct StrRef {
	uint32_t off;
	uint32_t len;
};

struct IndexEntry {
	StrRef   name;
	StrRef   version;
	StrRef   url;
	StrRef   extract_dir;								// len = 0 -> корень архива
	StrRef   bins;										// "rg.exe" или "bin\\a.exe;bin\\b.exe"
	StrRef   description;
	uint32_t archive_size;								// точный размер архива в байтах
	uint8_t  arch;										// ARCH_*
	uint8_t  kind;										// KIND_*
	uint16_t reserved;
	uint8_t  sha256[32];								// бинарный, не hex

	// --- этап 5 (DESIGN.md §6.2). В индексах с entry_size = 88 этих полей нет: они нулевые. ---
	uint32_t required_caps;								// CAP_*: что клиент обязан уметь, иначе запись пропускается
	uint8_t  gui_bins;									// бит i — команда i — GUI-программа
	uint8_t  reserved8;
	uint16_t reserved16;
	StrRef   bin_specs;									// "команда\tпуть\tаргументы\n"…
	StrRef   shortcuts;									// "имя\tкоманда\tиконка\n"…
	StrRef   persist;									// "путь\n"…
	StrRef   env;										// "ИМЯ\tзначение\n"…
	StrRef   depends;									// "имя\n"…
	StrRef   exclude;									// "путь\n"…; в индексах с entry_size = 136 его нет
};

#pragma pack(pop)

static_assert(sizeof(Envelope) == 88, "Envelope layout changed!");
// Подпись покрывает ровно первые 24 байта конверта.
static_assert(offsetof(Envelope, signature) == 24, "Envelope signature offset changed!");
static_assert(sizeof(IndexHeader) == 32, "IndexHeader layout changed!");
static_assert(sizeof(StrRef) == 8, "StrRef layout changed!");
static_assert(sizeof(IndexEntry) == 144, "IndexEntry layout changed!");
// Первые 88 байт — запись этапов 1–4: клиенты 0.4.x читают только их.
static_assert(offsetof(IndexEntry, required_caps) == 88, "IndexEntry stage 1-4 part changed!");
static_assert(offsetof(IndexEntry, bin_specs) == 96, "IndexEntry stage 5 part changed!");
// Первые 136 байт — запись клиента 0.5.0: exclude он не видит, а запись с ним пропускает по CAP_EXCLUDE.
static_assert(offsetof(IndexEntry, exclude) == 136, "IndexEntry 0.5.0 part changed!");

constexpr char ENVELOPE_MAGIC[8] = { 'F', 'L', 'A', 'N', 'I', 'D', 'X', '\0' };
constexpr char INDEX_BODY_MAGIC[8] = { 'F', 'L', 'A', 'N', 'B', 'O', 'D', 'Y' };

constexpr uint16_t ENVELOPE_VERSION = 1;
constexpr uint16_t INDEX_FORMAT = 2;

// Длина той части конверта, которую покрывает подпись (DESIGN.md §6.1).
constexpr size_t SIGNED_ENVELOPE_PREFIX = offsetof(Envelope, signature);

constexpr uint8_t KEY_ID_UNSIGNED = 0;

constexpr uint8_t COMPRESSION_NONE = 0;
constexpr uint8_t COMPRESSION_DEFLATE = 1;

constexpr uint8_t ARCH_X86 = 1;
constexpr uint8_t ARCH_X64 = 2;
constexpr uint8_t ARCH_ARM64 = 3;

constexpr uint8_t KIND_ZIP = 1;
constexpr uint8_t KIND_EXE = 2;
constexpr uint8_t KIND_7Z = 3;									// зарезервирован (DESIGN.md §13, вопрос 7)

// Возможности записи (DESIGN.md §6.2): поле записи непустое тогда и только тогда, когда стоит его бит.
constexpr uint32_t CAP_GUI = 0x01;
constexpr uint32_t CAP_BIN_SPEC = 0x02;
constexpr uint32_t CAP_SCRIPT = 0x04;
constexpr uint32_t CAP_SHORTCUT = 0x08;
constexpr uint32_t CAP_PERSIST = 0x10;
constexpr uint32_t CAP_ENV = 0x20;
constexpr uint32_t CAP_DEPENDS = 0x40;
constexpr uint32_t CAP_7Z = 0x80;
constexpr uint32_t CAP_EXCLUDE = 0x100;

// Что умеет этот клиент. Запись с другими битами пропускается.
constexpr uint32_t KNOWN_CAPS = CAP_GUI | CAP_BIN_SPEC | CAP_SCRIPT | CAP_SHORTCUT | CAP_PERSIST | CAP_ENV | CAP_DEPENDS | CAP_EXCLUDE;

// Потолки из DESIGN.md §6.1 и §5.3.
constexpr uint64_t MAX_INDEX_FILE_SIZE = 8ull * 1024 * 1024;
constexpr uint64_t MAX_INDEX_RAW_SIZE = 32ull * 1024 * 1024;
constexpr uint32_t MAX_ARCHIVE_SIZE = 1024u * 1024 * 1024;				// с 0.5.0; до него — 512 МБ

// Запись короче этого — повреждение: столько байт было уже в формате 2 этапов 1–4.
constexpr uint16_t MIN_ENTRY_SIZE = 88;
// Запись длиннее этого — заведомо мусор, а не поля из будущих версий.
constexpr uint16_t MAX_ENTRY_SIZE = 4096;

// Самая длинная законная строка индекса — список bins (8 путей по 160 байт) или URL.
constexpr uint32_t MAX_INDEX_STRING_LENGTH = 4096;
