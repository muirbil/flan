// shim.exe — прослойка flan (DESIGN.md §7.4). Без CRT: только kernel32, точка входа ShimMain,
// /GS- (инициализировать защитную метку стека некому), memset/memcpy свои.
//
// 1. Своё имя (GetModuleFileNameW) -> соседний <имя>.shim, строка target= (путь относительно bin\).
// 2. CreateProcessW(target, "<target>" + хвост GetCommandLineW() после argv[0]) — аргументы байт в байт.
// 3. Job Object с KILL_ON_JOB_CLOSE и SILENT_BREAKAWAY_OK: убили прослойку — умер и ребёнок,
//    а то, что программа запустила и оставила работать, живёт дальше.
// 4. Ctrl+C у себя игнорируется обработчиком, возвращающим TRUE. Не SetConsoleCtrlHandler(NULL, TRUE):
//    этот признак наследуется дочерним процессом, и программа тоже перестала бы реагировать на Ctrl+C.
// 5. Код выхода — тот же, что у программы.
//
// GUI-режим (этап 5): GUI-эталон — копия этого же файла с подсистемой 2 в заголовке PE. Прослойка смотрит
// свой заголовок и в GUI-режиме не ждёт программу, не создаёт задание и не ставит обработчик Ctrl+C,
// а ошибку пишет в stderr, если он перенаправлен, иначе показывает через MessageBoxW.
//
// Скрипты (этап 5): цель .bat/.cmd или kind=script — через cmd.exe из системного каталога, аргументы заново
// экранированы для cmd (shim_cmdline.h); в GUI-режиме cmd создаётся без окна.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include "flan/shim_cmdline.h"

extern "C" {
#pragma function(memset)
	void* __cdecl memset(void* destination, int value, size_t size) {
		__stosb(static_cast<unsigned char*>(destination), (unsigned char)value, size);
		return destination;
	}

#pragma function(memcpy)
	void* __cdecl memcpy(void* destination, const void* source, size_t size) {
		__movsb(static_cast<unsigned char*>(destination), static_cast<const unsigned char*>(source), size);
		return destination;
	}
}

namespace {

	constexpr DWORD MAX_LONG_PATH = 32768;
	constexpr DWORD MAX_SHIM_FILE = 64 * 1024;
	constexpr UINT SHIM_FAILED = 1;

	void* allocate(SIZE_T bytes) {
		return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
	}

	int length(const wchar_t* text) {
		return lstrlenW(text);
	}

	// GUI-режим — по своему заголовку PE: эталон для GUI-команд — та же прослойка с подсистемой 2.
	// Свой загруженный образ — не недоверенные данные, смещения берутся как есть.
	bool guiMode() {
		const BYTE* base = reinterpret_cast<const BYTE*>(GetModuleHandleW(NULL));
		const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
		const IMAGE_NT_HEADERS* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
		return nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI;
	}

	// stderr есть, если он консоль, файл или канал. У GUI-процесса без перенаправления его нет.
	bool haveStderr(HANDLE handle) {
		return handle != NULL && handle != INVALID_HANDLE_VALUE && GetFileType(handle) != FILE_TYPE_UNKNOWN;
	}

	// Сообщение в stderr: в консоль — UTF-16, при перенаправлении — UTF-8.
	void writeError(const wchar_t* text) {
		const HANDLE handle = GetStdHandle(STD_ERROR_HANDLE);
		if (!haveStderr(handle)) {
			return;
		}
		DWORD written = 0;
		DWORD mode = 0;
		if (GetConsoleMode(handle, &mode)) {
			WriteConsoleW(handle, text, (DWORD)length(text), &written, NULL);
			return;
		}
		const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
		char* utf8 = static_cast<char*>(allocate(size > 0 ? size : 1));
		if (utf8 != NULL && size > 1 && WideCharToMultiByte(CP_UTF8, 0, text, -1, utf8, size, NULL, NULL) == size) {
			WriteFile(handle, utf8, (DWORD)(size - 1), &written, NULL);
		}
	}

	// GUI-режим без перенаправленного stderr: окно с ошибкой. user32 — по требованию, чтобы консольная
	// прослойка по-прежнему импортировала только kernel32; системная библиотека из KnownDLLs.
	void showError(const wchar_t* text) {
		typedef int (WINAPI* MessageBoxWFn)(HWND, LPCWSTR, LPCWSTR, UINT);
		const HMODULE user32 = LoadLibraryW(L"user32.dll");
		const MessageBoxWFn messageBox = user32 != NULL
			? reinterpret_cast<MessageBoxWFn>(reinterpret_cast<void*>(GetProcAddress(user32, "MessageBoxW"))) : NULL;
		if (messageBox != NULL) {
			messageBox(NULL, text, L"flan", MB_OK | MB_ICONERROR);
		}
	}

	[[noreturn]] void fail(const wchar_t* what, const wchar_t* detail, DWORD code) {
		// Сообщение целиком — одной строкой: в окно его не допишешь по частям.
		wchar_t number[16];
		int i = 15;
		number[i] = L'\0';
		if (code != 0) {
			do {
				number[--i] = (wchar_t)(L'0' + code % 10);
				code /= 10;
			} while (code != 0 && i > 0);
		}
		const int size = 32 + length(what) + (detail != NULL ? length(detail) : 0) + 16;
		wchar_t* message = static_cast<wchar_t*>(allocate((SIZE_T)size * sizeof(wchar_t)));
		if (message != NULL) {
			lstrcpyW(message, L"flan shim: ");
			lstrcatW(message, what);
			if (detail != NULL) {
				lstrcatW(message, L" ");
				lstrcatW(message, detail);
			}
			if (number[i] != L'\0') {
				lstrcatW(message, L" (code ");
				lstrcatW(message, number + i);
				lstrcatW(message, L")");
			}
			if (guiMode() && !haveStderr(GetStdHandle(STD_ERROR_HANDLE))) {
				showError(message);
			}
			else {
				lstrcatW(message, L"\r\n");
				writeError(message);
			}
		}
		ExitProcess(SHIM_FAILED);
	}

	BOOL WINAPI onConsoleControl(DWORD type) {
		// Ctrl+C и Ctrl+Break получает и обрабатывает сама программа; прослойка ждёт её кода выхода.
		return type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT;
	}

	bool endsWithExe(const wchar_t* path, int size) {
		return size >= 4 && lstrcmpiW(path + size - 4, L".exe") == 0;
	}

	// Значение следующей строки key= в содержимом .shim (UTF-8, строки через LF или CRLF, BOM допустим),
	// начиная с pos; pos сдвигается за найденную строку. NULL — строки больше нет или она не UTF-8.
	wchar_t* nextValue(const char* text, DWORD size, const char* key, DWORD& pos) {
		if (pos == 0 && size >= 3 && (unsigned char)text[0] == 0xEF && (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF) {
			pos = 3;
		}
		const DWORD keyLength = (DWORD)lstrlenA(key);

		while (pos < size) {
			DWORD end = pos;
			while (end < size && text[end] != '\n') {
				end++;
			}
			DWORD lineEnd = end;
			if (lineEnd > pos && text[lineEnd - 1] == '\r') {
				lineEnd--;
			}
			const DWORD start = pos;
			pos = end + 1;

			bool match = lineEnd - start > keyLength;
			for (DWORD k = 0; match && k < keyLength; k++) {
				match = text[start + k] == key[k];
			}
			if (match) {
				const int bytes = (int)(lineEnd - start - keyLength);
				const int chars = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text + start + keyLength, bytes, NULL, 0);
				wchar_t* value = chars > 0 ? static_cast<wchar_t*>(allocate(((SIZE_T)chars + 1) * sizeof(wchar_t))) : NULL;
				if (value == NULL ||
					MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text + start + keyLength, bytes, value, chars) != chars) {
					return NULL;
				}
				return value;
			}
		}
		return NULL;
	}

	bool startsWithW(const wchar_t* text, const wchar_t* prefix) {
		while (*prefix != L'\0') {
			if (*text++ != *prefix++) {
				return false;
			}
		}
		return true;
	}

	// Подстановки .shim (DESIGN.md §7.4): $bin — каталог прослойки, $$ — знак '$'; затем %VAR% через
	// ExpandEnvironmentStringsW. normalize (значения env) — элемент (через ';'), начинавшийся с $bin,
	// проходит GetFullPathNameW: программа видит путь без "..".
	wchar_t* expandValue(const wchar_t* value, const wchar_t* binDir, bool normalize) {
		const int binLength = length(binDir);
		int tokens = 1;
		for (const wchar_t* p = value; *p != L'\0'; p++) {
			tokens += *p == L'$' ? 1 : 0;
		}
		const SIZE_T size = (SIZE_T)length(value) + (SIZE_T)tokens * (binLength + MAX_PATH) + 1;
		wchar_t* out = static_cast<wchar_t*>(allocate(size * sizeof(wchar_t)));
		wchar_t* element = static_cast<wchar_t*>(allocate(size * sizeof(wchar_t)));
		if (out == NULL || element == NULL) {
			fail(L"out of memory", NULL, 0);
		}

		int written = 0;
		const wchar_t* p = value;
		while (true) {
			// Один элемент — до ';' (у args разделителей нет: весь текст — один элемент).
			const bool path = normalize && startsWithW(p, L"$bin");
			int used = 0;
			while (*p != L'\0' && !(normalize && *p == L';')) {
				if (startsWithW(p, L"$bin")) {
					lstrcpyW(element + used, binDir);
					used += binLength;
					p += 4;
				}
				else {
					element[used++] = *p;
					p += startsWithW(p, L"$$") ? 2 : 1;
				}
			}
			element[used] = L'\0';
			if (path) {
				const DWORD full = GetFullPathNameW(element, (DWORD)(size - written), out + written, NULL);
				if (full == 0 || full >= size - written) {
					fail(L"bad path in env", element, GetLastError());
				}
				written += (int)full;
			}
			else {
				lstrcpyW(out + written, element);
				written += used;
			}
			if (*p != L';') {
				break;
			}
			out[written++] = *p++;
		}
		out[written] = L'\0';

		const DWORD needed = ExpandEnvironmentStringsW(out, NULL, 0);
		wchar_t* expanded = needed > 0 ? static_cast<wchar_t*>(allocate((SIZE_T)needed * sizeof(wchar_t))) : NULL;
		if (expanded == NULL || ExpandEnvironmentStringsW(out, expanded, needed) == 0) {
			return out;
		}
		return expanded;
	}
}

extern "C" void ShimMain() {
	// 1. Своё имя и соседний .shim.
	wchar_t* self = static_cast<wchar_t*>(allocate(MAX_LONG_PATH * sizeof(wchar_t)));
	if (self == NULL) {
		fail(L"out of memory", NULL, 0);
	}
	const DWORD selfLength = GetModuleFileNameW(NULL, self, MAX_LONG_PATH);
	if (selfLength == 0 || selfLength >= MAX_LONG_PATH) {
		fail(L"cannot get its own path", NULL, GetLastError());
	}

	wchar_t* shimFile = static_cast<wchar_t*>(allocate((MAX_LONG_PATH + 8) * sizeof(wchar_t)));
	if (shimFile == NULL) {
		fail(L"out of memory", NULL, 0);
	}
	lstrcpynW(shimFile, self, (int)MAX_LONG_PATH);
	const int stem = endsWithExe(self, (int)selfLength) ? (int)selfLength - 4 : (int)selfLength;
	lstrcpyW(shimFile + stem, L".shim");

	const HANDLE file = CreateFileW(shimFile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
		OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (file == INVALID_HANDLE_VALUE) {
		fail(L"cannot open", shimFile, GetLastError());
	}
	char* text = static_cast<char*>(allocate(MAX_SHIM_FILE));
	DWORD textSize = 0;
	if (text == NULL || !ReadFile(file, text, MAX_SHIM_FILE, &textSize, NULL)) {
		fail(L"cannot read", shimFile, GetLastError());
	}
	CloseHandle(file);

	DWORD position = 0;
	const wchar_t* target = nextValue(text, textSize, "target=", position);
	if (target == NULL) {
		fail(L"no valid target= line in", shimFile, 0);
	}

	// Каталог прослойки — для $bin в args= и env= (с этапа 5).
	wchar_t* binDir = static_cast<wchar_t*>(allocate(((SIZE_T)selfLength + 1) * sizeof(wchar_t)));
	if (binDir == NULL) {
		fail(L"out of memory", NULL, 0);
	}
	lstrcpyW(binDir, self);
	for (int i = (int)selfLength; i > 0; i--) {
		if (binDir[i - 1] == L'\\') {
			binDir[i - 1] = L'\0';
			break;
		}
	}

	// Переменные процесса (env=ИМЯ=значение): прослойка ставит их себе, ребёнок наследует.
	position = 0;
	for (wchar_t* line = nextValue(text, textSize, "env=", position); line != NULL; line = nextValue(text, textSize, "env=", position)) {
		wchar_t* equals = line;
		while (*equals != L'\0' && *equals != L'=') {
			equals++;
		}
		if (*equals != L'=' || equals == line) {
			fail(L"bad env= line in", shimFile, 0);
		}
		*equals = L'\0';
		if (!SetEnvironmentVariableW(line, expandValue(equals + 1, binDir, true))) {
			fail(L"cannot set", line, GetLastError());
		}
	}

	// Фиксированные аргументы (args=): перед аргументами пользователя.
	position = 0;
	const wchar_t* argsLine = nextValue(text, textSize, "args=", position);
	const wchar_t* args = argsLine != NULL ? expandValue(argsLine, binDir, false) : L"";

	// 2. Полный путь программы: target относителен каталогу самой прослойки (bin\), поэтому
	//    перенос FLAN_HOME ничего не ломает. Абсолютный target тоже допустим.
	wchar_t* combined = static_cast<wchar_t*>(allocate((MAX_LONG_PATH * 2 + 2) * sizeof(wchar_t)));
	wchar_t* program = static_cast<wchar_t*>(allocate(MAX_LONG_PATH * sizeof(wchar_t)));
	if (combined == NULL || program == NULL) {
		fail(L"out of memory", NULL, 0);
	}
	const bool absolute = target[0] == L'\\' || (target[0] != L'\0' && target[1] == L':');
	if (absolute) {
		lstrcpynW(combined, target, (int)MAX_LONG_PATH);
	}
	else {
		lstrcpynW(combined, self, (int)MAX_LONG_PATH);
		int slash = (int)selfLength;
		while (slash > 0 && combined[slash - 1] != L'\\') {
			slash--;
		}
		combined[slash] = L'\0';
		lstrcpynW(combined + slash, target, (int)MAX_LONG_PATH);
	}
	const DWORD programLength = GetFullPathNameW(combined, MAX_LONG_PATH, program, NULL);
	if (programLength == 0 || programLength >= MAX_LONG_PATH) {
		fail(L"bad target path in", shimFile, GetLastError());
	}

	// 3. Командная строка: "<программа>" + хвост своей строки после argv[0], как есть.
	const wchar_t* tail = shimSkipArgv0(GetCommandLineW());
	const int tailLength = length(tail);
	const int argsLength = length(args);
	position = 0;
	const wchar_t* kind = nextValue(text, textSize, "kind=", position);
	const bool script = shimIsScript(program, (int)programLength) || (kind != NULL && lstrcmpW(kind, L"script") == 0);
	const bool gui = guiMode();

	wchar_t* commandLine = NULL;
	const wchar_t* launch = program;
	if (script) {
		// Скрипт: cmd.exe по пути из GetSystemDirectoryW (не ComSpec и не поиск по PATH), /d — без AutoRun,
		// /s /c ""скрипт" аргументы" — внешние кавычки cmd снимает. Аргументы разбираются и экранируются заново.
		wchar_t* cmd = static_cast<wchar_t*>(allocate((MAX_PATH + 16) * sizeof(wchar_t)));
		const UINT systemLength = cmd != NULL ? GetSystemDirectoryW(cmd, MAX_PATH) : 0;
		if (systemLength == 0 || systemLength >= MAX_PATH) {
			fail(L"cannot find cmd.exe", NULL, GetLastError());
		}
		lstrcpyW(cmd + systemLength, L"\\cmd.exe");
		wchar_t* arg = static_cast<wchar_t*>(allocate(((SIZE_T)programLength + argsLength + tailLength + 1) * sizeof(wchar_t)));
		commandLine = static_cast<wchar_t*>(allocate(((SIZE_T)systemLength + 64 + shimEscapedBound((int)programLength) +
			shimEscapedBound(argsLength) + shimEscapedBound(tailLength)) * sizeof(wchar_t)));
		if (arg == NULL || commandLine == NULL) {
			fail(L"out of memory", NULL, 0);
		}
		lstrcpyW(commandLine, L"\"");
		lstrcatW(commandLine, cmd);
		lstrcatW(commandLine, L"\" /e:on /v:off /d /s /c \"");
		int at = length(commandLine);
		shimEscapeForCmd(program, (int)programLength, true, commandLine, at);
		if (!shimAppendArgsForCmd(args, arg, commandLine, at) || !shimAppendArgsForCmd(tail, arg, commandLine, at)) {
			fail(L"an argument with a line break cannot be passed to", program, 0);
		}
		commandLine[at++] = L'"';
		commandLine[at] = L'\0';
		launch = cmd;
	}
	else {
		commandLine = static_cast<wchar_t*>(allocate(((SIZE_T)programLength + argsLength + tailLength + 4) * sizeof(wchar_t)));
		if (commandLine == NULL) {
			fail(L"out of memory", NULL, 0);
		}
		commandLine[0] = L'"';
		lstrcpyW(commandLine + 1, program);
		commandLine[programLength + 1] = L'"';
		int at = (int)programLength + 2;
		if (argsLength > 0) {
			commandLine[at++] = L' ';
			lstrcpyW(commandLine + at, args);
			at += argsLength;
		}
		lstrcpyW(commandLine + at, tail);
	}

	// 4. Задание: ребёнок умирает вместе с прослойкой; его собственные потомки в задание не входят.
	//    В GUI-режиме задания нет: прослойка выходит сразу, и программа умерла бы вместе с ней.
	const HANDLE job = gui ? NULL : CreateJobObjectW(NULL, NULL);
	if (job != NULL) {
		JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
		memset(&limits, 0, sizeof(limits));
		limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
		SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
	}

	STARTUPINFOW startup;
	memset(&startup, 0, sizeof(startup));
	startup.cb = sizeof(startup);
	PROCESS_INFORMATION process;
	memset(&process, 0, sizeof(process));

	// Путь длиннее MAX_PATH CreateProcessW принимает только с префиксом \\?\ (проверено: без него —
	// ERROR_PATH_NOT_FOUND). Сама прослойка в bin\ запускается оболочкой без префикса, а путь
	// программы внутри apps\ длиннее — его и спасает префикс. argv[0] в командной строке остаётся обычным.
	const bool prefixed = program[0] == L'\\' && program[1] == L'\\' && program[2] == L'?' && program[3] == L'\\';
	if (!script && programLength >= MAX_PATH && !prefixed) {
		const bool unc = program[0] == L'\\' && program[1] == L'\\';
		wchar_t* extended = static_cast<wchar_t*>(allocate(((SIZE_T)programLength + 9) * sizeof(wchar_t)));
		if (extended == NULL) {
			fail(L"out of memory", NULL, 0);
		}
		lstrcpyW(extended, unc ? L"\\\\?\\UNC\\" : L"\\\\?\\");
		lstrcpyW(extended + length(extended), unc ? program + 2 : program);
		launch = extended;
	}

	// Скрипт из ярлыка (GUI-прослойка): у cmd нет консоли — без CREATE_NO_WINDOW мелькнуло бы её окно.
	const DWORD flags = CREATE_SUSPENDED | (script && gui ? CREATE_NO_WINDOW : 0);
	if (!CreateProcessW(launch, commandLine, NULL, NULL, TRUE, flags, NULL, NULL, &startup, &process)) {
		fail(L"cannot start", program, GetLastError());
	}

	// Не удалось включить в задание (Windows 7: прослойка уже в чужом задании) — работаем без него.
	if (job != NULL) {
		AssignProcessToJobObject(job, process.hProcess);
	}
	if (!gui) {
		SetConsoleCtrlHandler(onConsoleControl, TRUE);
	}
	ResumeThread(process.hThread);
	CloseHandle(process.hThread);

	// GUI-режим: программа запущена — прослойке ждать нечего.
	if (gui) {
		CloseHandle(process.hProcess);
		ExitProcess(0);
	}

	// 5. Тот же код выхода.
	WaitForSingleObject(process.hProcess, INFINITE);
	DWORD exitCode = SHIM_FAILED;
	GetExitCodeProcess(process.hProcess, &exitCode);
	ExitProcess(exitCode);
}
