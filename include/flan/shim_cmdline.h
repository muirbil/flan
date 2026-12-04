#pragma once

// Общее для shim.exe (без CRT) и тестов: где в командной строке кончается argv[0].
// Правило то же, что у CommandLineToArgvW для имени программы: в кавычках — до следующей
// кавычки, без них — до первого пробела или табуляции. Хвост (вместе с ведущим пробелом)
// прослойка передаёт программе байт в байт, без повторного разбора (DESIGN.md §7.4).
inline const wchar_t* shimSkipArgv0(const wchar_t* line) {
	const wchar_t* p = line;
	if (*p == L'"') {
		p++;
		while (*p != L'\0' && *p != L'"') {
			p++;
		}
		if (*p == L'"') {
			p++;
		}
	}
	else {
		while (*p != L'\0' && *p != L' ' && *p != L'\t') {
			p++;
		}
	}
	return p;
}

// ----- Скрипты .bat/.cmd (DESIGN.md §7.4, с этапа 5) -----
// Скрипт прослойка запускает только как cmd.exe /e:on /v:off /d /s /c ""<скрипт>" <аргументы>", а каждый аргумент
// разбирает и экранирует для cmd заново — по образцу Rust после CVE-2024-24576 (BatBadBut): метасимволы cmd
// не должны выйти из аргумента. Без CRT: код общий для shim.exe и тестов.

// Цель — скрипт: расширение .bat или .cmd (в любом регистре).
inline bool shimIsScript(const wchar_t* path, int size) {
	if (size < 4 || path[size - 4] != L'.') {
		return false;
	}
	wchar_t extension[3];
	for (int i = 0; i < 3; i++) {
		const wchar_t c = path[size - 3 + i];
		extension[i] = c >= L'A' && c <= L'Z' ? (wchar_t)(c + 32) : c;
	}
	return (extension[0] == L'b' && extension[1] == L'a' && extension[2] == L't') ||
		(extension[0] == L'c' && extension[1] == L'm' && extension[2] == L'd');
}

// Сколько символов самое большее даёт экранирование текста длины size (вместе с пробелами между аргументами):
// '%' превращается в 8 символов, '\' перед кавычкой удваивается.
inline int shimEscapedBound(int size) {
	return size * 12 + 16;
}

// Один аргумент для cmd. В кавычках — если пустой, оканчивается на '\', есть символ ASCII не из
// [A-Za-z0-9#$*+-./:?@\_] или управляющий; quote — в кавычках в любом случае. Внутри: '"' удваивается
// (и '\' перед ним), '%' -> "%%cd:~,%": пустая подстрока переменной cd, так cmd не раскроет %VAR%.
inline void shimEscapeForCmd(const wchar_t* arg, int size, bool quote, wchar_t* out, int& written) {
	quote = quote || size == 0 || arg[size - 1] == L'\\';
	for (int i = 0; i < size && !quote; i++) {
		const wchar_t c = arg[i];
		const bool plain = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') ||
			c == L'#' || c == L'$' || c == L'*' || c == L'+' || c == L'-' || c == L'.' || c == L'/' || c == L':' ||
			c == L'?' || c == L'@' || c == L'\\' || c == L'_';
		quote = (c < 0x80 && !plain) || (c >= 0x80 && c < 0xA0);
	}
	if (quote) {
		out[written++] = L'"';
	}
	int backslashes = 0;
	for (int i = 0; i < size; i++) {
		const wchar_t c = arg[i];
		if (c == L'\\') {
			backslashes++;
		}
		else {
			if (c == L'"') {
				for (int b = 0; b < backslashes; b++) {
					out[written++] = L'\\';
				}
				out[written++] = L'"';
			}
			else if (c == L'%') {
				for (const wchar_t* hack = L"%%cd:~,"; *hack != L'\0'; hack++) {
					out[written++] = *hack;
				}
			}
			backslashes = 0;
		}
		out[written++] = c;
	}
	if (quote) {
		for (int b = 0; b < backslashes; b++) {
			out[written++] = L'\\';
		}
		out[written++] = L'"';
	}
}

// Аргументы из text — по правилам разбора argv[1…] у UCRT: пробелы и табуляции разделяют вне кавычек;
// 2n '\' + '"' -> n '\' и кавычка переключает режим, 2n+1 '\' + '"' -> n '\' и '"'; "" внутри кавычек -> '"'.
// Каждый дописывается в out через пробел, экранированный shimEscapeForCmd. arg — рабочий буфер не короче text.
// false — в аргументе CR или LF: безопасно передать его cmd нельзя (NUL в командной строке не бывает).
inline bool shimAppendArgsForCmd(const wchar_t* text, wchar_t* arg, wchar_t* out, int& written) {
	const wchar_t* p = text;
	for (;;) {
		while (*p == L' ' || *p == L'\t') {
			p++;
		}
		if (*p == L'\0') {
			return true;
		}
		int size = 0;
		bool inQuotes = false;
		for (;;) {
			int backslashes = 0;
			while (*p == L'\\') {
				backslashes++;
				p++;
			}
			if (*p == L'"') {
				for (int b = 0; b < backslashes / 2; b++) {
					arg[size++] = L'\\';
				}
				if (backslashes % 2 == 1) {
					arg[size++] = L'"';
					p++;
				}
				else if (inQuotes && p[1] == L'"') {
					arg[size++] = L'"';
					p += 2;
				}
				else {
					inQuotes = !inQuotes;
					p++;
				}
				continue;
			}
			for (int b = 0; b < backslashes; b++) {
				arg[size++] = L'\\';
			}
			if (*p == L'\0' || (!inQuotes && (*p == L' ' || *p == L'\t'))) {
				break;
			}
			if (*p == L'\r' || *p == L'\n') {
				return false;
			}
			arg[size++] = *p++;
		}
		out[written++] = L' ';
		shimEscapeForCmd(arg, size, false, out, written);
	}
}