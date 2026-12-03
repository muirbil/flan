#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

// Заголовок PE (DESIGN.md §7.4): подсистема программы. Общий для flan (GUI-эталон прослойки —
// копия shim.exe с другим байтом подсистемы) и flan-build (какие команды пакета — GUI-программы).
// Все смещения берутся из недоверенного файла и проверяются по размеру прочитанного.

constexpr uint16_t PE_SUBSYSTEM_GUI = 2;				// IMAGE_SUBSYSTEM_WINDOWS_GUI
constexpr uint16_t PE_SUBSYSTEM_CONSOLE = 3;			// IMAGE_SUBSYSTEM_WINDOWS_CUI

namespace pe_detail {
	// Subsystem — на одном смещении в необязательном заголовке PE32 и PE32+: сигнатура (4) +
	// COFF-заголовок (20) + 68.
	constexpr size_t SUBSYSTEM_OFFSET = 4 + 20 + 68;

	inline bool subsystemOffset(const uint8_t* data, size_t size, size_t& offset) {
		if (size < 0x40 || data[0] != 'M' || data[1] != 'Z') {
			return false;
		}
		uint32_t peOffset = 0;
		std::memcpy(&peOffset, data + 0x3C, sizeof(peOffset));
		if ((uint64_t)peOffset + SUBSYSTEM_OFFSET + 2 > size || std::memcmp(data + peOffset, "PE\0\0", 4) != 0) {
			return false;
		}
		// Необязательный заголовок должен быть не короче нужного поля.
		uint16_t optionalSize = 0;
		std::memcpy(&optionalSize, data + peOffset + 4 + 16, sizeof(optionalSize));
		if (optionalSize < 68 + 2) {
			return false;
		}
		offset = peOffset + SUBSYSTEM_OFFSET;
		return true;
	}
}

// Подсистема программы; false — это не PE или заголовок обрезан.
inline bool peSubsystem(const uint8_t* data, size_t size, uint16_t& subsystem) {
	size_t offset = 0;
	if (!pe_detail::subsystemOffset(data, size, offset)) {
		return false;
	}
	std::memcpy(&subsystem, data + offset, sizeof(subsystem));
	return true;
}

// Меняет подсистему на месте. Контрольная сумма PE у программ пользовательского режима не проверяется.
inline bool setPeSubsystem(uint8_t* data, size_t size, uint16_t subsystem) {
	size_t offset = 0;
	if (!pe_detail::subsystemOffset(data, size, offset)) {
		return false;
	}
	std::memcpy(data + offset, &subsystem, sizeof(subsystem));
	return true;
}
