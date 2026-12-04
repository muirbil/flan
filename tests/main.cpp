#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "test.hpp"
#include "build.hpp"
#include "keystore.hpp"
#include "signing.hpp"
#include "flan/format.hpp"
#include "flan/inflate.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {
	int passed = 0;
	int failed = 0;
	bool verbose = false;
	const char* currentSuite = "";
}

void beginSuite(const char* name) {
	currentSuite = name;
	if (verbose) {
		std::printf("\n[%s]\n", name);
	}
}

void check(bool ok, const std::string& label, const std::string& detail) {
	if (ok) {
		passed++;
	}
	else {
		failed++;
	}

	if (!ok || verbose) {
		std::printf("%s  %s: %s%s%s\n", ok ? "PASS" : "FAIL", currentSuite, label.c_str(),
			detail.empty() ? "" : "  -- ", detail.c_str());
	}
}

// Служебные режимы для сквозных проверок shim.exe (DESIGN.md §7.4); тестов они не запускают.
namespace {

	BOOL WINAPI onCtrl(DWORD type) {
		if (type == CTRL_C_EVENT) {
			std::printf("child: Ctrl+C received\n");
			std::fflush(stdout);
			ExitProcess(130);
		}
		return FALSE;
	}

	int runHelper(int argc, char* argv[]) {
		const std::string mode = argv[1];

		// --print-cmdline <код>: командная строка как есть (UTF-8) и выход с этим кодом.
		if (mode == "--print-cmdline") {
			const wchar_t* line = GetCommandLineW();
			const int size = WideCharToMultiByte(CP_UTF8, 0, line, -1, NULL, 0, NULL, NULL);
			std::string utf8(size > 0 ? size - 1 : 0, '\0');
			if (size > 1) {
				WideCharToMultiByte(CP_UTF8, 0, line, -1, &utf8[0], size, NULL, NULL);
			}
			std::printf("cmdline: %s\n", utf8.c_str());
			return argc > 2 ? std::atoi(argv[2]) : 0;
		}

		// --print-env <имя>...: командная строка и значения переменных окружения (сквозная проверка
		// args= и env= в .shim, этап 5). Неизвестные имена печатаются как (unset).
		if (mode == "--print-env") {
			auto utf8 = [](const wchar_t* text) {
				const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
				std::string out(size > 0 ? size - 1 : 0, '\0');
				if (size > 1) {
					WideCharToMultiByte(CP_UTF8, 0, text, -1, &out[0], size, NULL, NULL);
				}
				return out;
			};
			std::printf("cmdline: %s\n", utf8(GetCommandLineW()).c_str());
			for (int i = 2; i < argc; i++) {
				const std::wstring name(argv[i], argv[i] + std::strlen(argv[i]));
				std::vector<wchar_t> value(32768);
				const DWORD got = GetEnvironmentVariableW(name.c_str(), value.data(), (DWORD)value.size());
				std::printf("env %s=%s\n", argv[i], got == 0 ? "(unset)" : utf8(value.data()).c_str());
			}
			return 0;
		}

		// --print-argv <аргументы>...: argv так, как его разобрал CRT, — по аргументу в [] (сквозная проверка
		// экранирования аргументов скриптов, этап 5). Код выхода — число аргументов.
		if (mode == "--print-argv") {
			for (int i = 2; i < argc; i++) {
				std::printf("[%s] ", argv[i]);
			}
			std::printf("\n");
			return argc - 2;
		}

		// --wait-ctrl: ждать Ctrl+C до 15 с.
		if (mode == "--wait-ctrl") {
			SetConsoleCtrlHandler(onCtrl, TRUE);
			std::printf("child: waiting for Ctrl+C\n");
			std::fflush(stdout);
			Sleep(15000);
			std::printf("child: no Ctrl+C within 15 s\n");
			return 0;
		}

		// --spawn-ignoring <exe>: SetConsoleCtrlHandler(NULL, TRUE), затем <exe> --wait-ctrl.
		// Показывает, наследует ли ребёнок признак «игнорировать Ctrl+C».
		// --spawn-detached <exe> <файл>: запустить <exe> --touch-later <файл> и сразу выйти.
		if ((mode == "--spawn-ignoring" || mode == "--spawn-detached") && argc > 2) {
			if (mode == "--spawn-ignoring") {
				SetConsoleCtrlHandler(NULL, TRUE);
			}
			std::string line = std::string("\"") + argv[2] + "\" " +
				(mode == "--spawn-ignoring" ? std::string("--wait-ctrl") : std::string("--touch-later \"") + (argc > 3 ? argv[3] : "") + "\"");
			STARTUPINFOA startup = {};
			startup.cb = sizeof(startup);
			PROCESS_INFORMATION process = {};
			if (!CreateProcessA(argv[2], &line[0], NULL, NULL, TRUE, 0, NULL, NULL, &startup, &process)) {
				std::printf("cannot start the child (%lu)\n", GetLastError());
				return 1;
			}
			CloseHandle(process.hThread);
			if (mode == "--spawn-detached") {
				CloseHandle(process.hProcess);
				return 0;
			}
			WaitForSingleObject(process.hProcess, INFINITE);
			DWORD code = 0;
			GetExitCodeProcess(process.hProcess, &code);
			std::printf("parent: child exited with %lu\n", code);
			return (int)code;
		}

		// --hold-image <exe> <секунды>: держать exe загруженным как образ — для ФС это то же, что
		// запущенная программа: файл не удалить и не перезаписать, а переименовать можно.
		if (mode == "--hold-image" && argc > 3) {
			const HMODULE image = LoadLibraryExA(argv[2], NULL, DONT_RESOLVE_DLL_REFERENCES);
			std::printf(image != NULL ? "holding the image\n" : "cannot load the image\n");
			std::fflush(stdout);
			Sleep((DWORD)std::atoi(argv[3]) * 1000);
			return image != NULL ? 0 : 1;
		}

		// --set-caps <in> <out> <рабочий ключ> <пакет> <маска>: копия индекса, где у всех записей пакета
		// required_caps = маска, переподписанная ключом (сквозная проверка пропуска записей, DESIGN.md §6.2;
		// только тестовые ключи). flan-build такой индекс не соберёт: он проверяет, что клиент примет всё.
		// ... --depends-from <другой пакет>: ещё и поле depends — то же, что у другого пакета (цикл зависимостей,
		// который flan-build не пропустит, для проверки клиента).
		if (mode == "--set-caps" && argc > 6) {
			std::vector<uint8_t> file;
			std::string error;
			FILE* in = nullptr;
			if (fopen_s(&in, argv[2], "rb") != 0 || in == nullptr) {
				std::printf("cannot read %s\n", argv[2]);
				return 1;
			}
			uint8_t buffer[65536];
			size_t got = 0;
			while ((got = std::fread(buffer, 1, sizeof(buffer), in)) > 0) {
				file.insert(file.end(), buffer, buffer + got);
			}
			std::fclose(in);
			if (file.size() < sizeof(Envelope)) {
				std::printf("not an index\n");
				return 1;
			}
			Envelope envelope;
			std::memcpy(&envelope, file.data(), sizeof(envelope));
			std::vector<uint8_t> body;
			if (envelope.compression == COMPRESSION_DEFLATE) {
				if (!inflateRawExact(file.data() + sizeof(Envelope), envelope.payload_size, envelope.raw_size, body, error)) {
					std::printf("cannot inflate: %s\n", error.c_str());
					return 1;
				}
			}
			else {
				body.assign(file.begin() + sizeof(Envelope), file.end());
			}

			IndexHeader header;
			std::memcpy(&header, body.data(), sizeof(header));
			const std::string package = argv[5];
			const uint32_t caps = (uint32_t)std::strtoul(argv[6], nullptr, 0);
			const std::string dependsFrom = argc > 8 && std::string(argv[7]) == "--depends-from" ? argv[8] : "";
			auto entryAt = [&](uint32_t i) { return body.data() + sizeof(IndexHeader) + (size_t)i * header.entry_size; };
			auto nameOf = [&](const uint8_t* entry) {
				StrRef name;
				std::memcpy(&name, entry + offsetof(IndexEntry, name), sizeof(name));
				return std::string(reinterpret_cast<const char*>(body.data() + header.strings_offset + name.off), name.len);
			};
			const bool full = header.entry_size >= sizeof(IndexEntry);
			StrRef depends = {};
			for (uint32_t i = 0; full && !dependsFrom.empty() && i < header.entry_count; i++) {
				if (nameOf(entryAt(i)) == dependsFrom) {
					std::memcpy(&depends, entryAt(i) + offsetof(IndexEntry, depends), sizeof(depends));
				}
			}
			int changed = 0;
			for (uint32_t i = 0; i < header.entry_count && header.entry_size >= offsetof(IndexEntry, required_caps) + 4; i++) {
				uint8_t* entry = entryAt(i);
				if (nameOf(entry) == package) {
					std::memcpy(entry + offsetof(IndexEntry, required_caps), &caps, sizeof(caps));
					if (full && !dependsFrom.empty()) {
						std::memcpy(entry + offsetof(IndexEntry, depends), &depends, sizeof(depends));
					}
					changed++;
				}
			}

			std::vector<uint8_t> payload;
			deflateRaw(body, payload);
			envelope.compression = COMPRESSION_DEFLATE;
			envelope.payload_size = (uint32_t)payload.size();
			envelope.raw_size = (uint32_t)body.size();
			file.assign(sizeof(Envelope), 0);
			std::memcpy(file.data(), &envelope, sizeof(envelope));
			file.insert(file.end(), payload.begin(), payload.end());

			SigningKey key;
			if (!loadWorkingKey(fs::u8path(argv[4]), key, error) || !signIndexFile(file, key, error)) {
				std::printf("cannot sign: %s\n", error.c_str());
				return 1;
			}
			FILE* out = nullptr;
			if (fopen_s(&out, argv[3], "wb") != 0 || out == nullptr || std::fwrite(file.data(), 1, file.size(), out) != file.size()) {
				std::printf("cannot write %s\n", argv[3]);
				return 1;
			}
			std::fclose(out);
			std::printf("%d record(s) of %s now require 0x%X, signed with key %d\n", changed, package.c_str(), caps, (int)key.id);
			return changed > 0 ? 0 : 1;
		}

		// --touch-later <файл>: через 3 с создать файл (жив ли «внук» после выхода прослойки).
		if (mode == "--touch-later" && argc > 2) {
			Sleep(3000);
			const HANDLE file = CreateFileA(argv[2], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
			if (file != INVALID_HANDLE_VALUE) {
				CloseHandle(file);
			}
			return 0;
		}
		return -1;
	}
}

int main(int argc, char* argv[]) {
	if (argc > 1 && std::strncmp(argv[1], "--", 2) == 0) {
		const int code = runHelper(argc, argv);
		if (code >= 0) {
			return code;
		}
	}

	verbose = argc > 1 && std::strcmp(argv[1], "-v") == 0;

	runValidateTests();
	runIndexTests();
	runReceiptTests();
	runCryptoTests();
	runHttpTests();
	runFsTests();
	runConsoleTests();
	runZipTests();
	runSetupTests();
	runSignatureTests();
	runKeystoreTests();
	runManifestTests();

	// Разрядность в выводе: переполнения смещений проверяются осмысленно только в 32 битах.
	std::printf("%d passed, %d failed (%d-bit)\n", passed, failed, (int)(sizeof(void*) * 8));
	return failed == 0 ? 0 : 1;
}
