#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include "build.hpp"
#include "flan/fs.hpp"
#include "flan/http.hpp"
#include "flan/pe.hpp"
#include "flan/sha256.hpp"
#include "flan/validate.hpp"
#include "flan/zip.hpp"
#include <fstream>

bool downloadToCache(const std::string& url, const fs::path& cacheDir, CachedArchive& out, std::string& error) {
	std::error_code ec;
	fs::create_directories(cacheDir, ec);
	if (ec) {
		error = "cannot create cache directory " + cacheDir.string() + ": " + ec.message();
		return false;
	}

	// Имя временного файла уникально для процесса: два flan-build не мешают друг другу.
	const fs::path temporary = cacheDir / ("download-" + std::to_string(GetCurrentProcessId()) + ".tmp");
	if (!downloadFile(url, temporary.u8string())) {
		error = "download failed: " + url;
		return false;
	}

	const std::string sha256 = crypto::calculateSHA256(temporary.u8string());
	const uintmax_t size = fs::file_size(temporary, ec);
	if (sha256.empty() || ec) {
		fs::remove(temporary, ec);
		error = "cannot hash the downloaded archive";
		return false;
	}

	// Кэш адресуется содержимым: файл с тем же именем — тот же самый архив.
	const fs::path cached = cacheDir / sha256;
	if (fs::exists(cached, ec)) {
		fs::remove(temporary, ec);
	}
	else if (!MoveFileExW(temporary.wstring().c_str(), cached.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {
		error = "cannot move the archive into the cache (code " + std::to_string(GetLastError()) + ")";
		fs::remove(temporary, ec);
		return false;
	}

	out.path = cached.u8string();
	out.sha256 = sha256;
	out.size = size;
	return true;
}

bool findInCache(const fs::path& cacheDir, const std::string& sha256, CachedArchive& out) {
	std::error_code ec;
	const fs::path cached = cacheDir / sha256;
	if (!fs::is_regular_file(cached, ec)) {
		return false;
	}

	// Файл в кэше мог испортиться на диске: хэш пересчитывается, испорченный удаляется.
	if (crypto::calculateSHA256(cached.u8string()) != sha256) {
		fs::remove(cached, ec);
		return false;
	}

	out.path = cached.u8string();
	out.sha256 = sha256;
	out.size = fs::file_size(cached, ec);
	return !ec;
}

namespace {

	bool isGuiHead(const std::vector<uint8_t>& head) {
		uint16_t subsystem = 0;
		return peSubsystem(head.data(), head.size(), subsystem) && subsystem == PE_SUBSYSTEM_GUI;
	}

	// Одиночный .exe: проверяется заголовок PE. Заголовок лежит в начале файла,
	// поэтому хватает первых 64 КБ; e_lfanew дальше этого — заведомо не обычный .exe.
	bool verifyExecutable(const std::string& path, uint8_t arch, bool& gui, std::string& error) {
		std::ifstream in(fs::u8path(path), std::ios::binary);		// путь — UTF-8, как в слое fs
		if (!in) {
			error = "cannot open the downloaded file";
			return false;
		}

		std::vector<uint8_t> head(64 * 1024);
		in.read(reinterpret_cast<char*>(head.data()), (std::streamsize)head.size());
		head.resize((size_t)in.gcount());
		gui = isGuiHead(head);
		return checkPeHeader(head.data(), head.size(), arch, error);
	}

	// Начало файла внутри zip — для заголовка PE: запись распаковывается во временный файл, который
	// удаляется при закрытии.
	bool zipEntryHead(ZipArchive& archive, const ZipEntry& entry, std::vector<uint8_t>& head, std::string& error) {
		wchar_t folder[MAX_PATH];
		static unsigned counter = 0;
		if (GetTempPathW(MAX_PATH, folder) == 0) {
			error = "cannot find the temporary folder";
			return false;
		}
		const std::wstring path = std::wstring(folder) + L"flan-build-pe-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
			std::to_wstring(counter++) + L".tmp";
		const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
			FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
		if (file == INVALID_HANDLE_VALUE) {
			error = "cannot create a temporary file (code " + std::to_string(GetLastError()) + ")";
			return false;
		}
		bool ok = archive.readEntry(entry, file, error);
		if (ok) {
			LARGE_INTEGER start = {};
			head.resize(64 * 1024);
			DWORD got = 0;
			ok = SetFilePointerEx(file, start, NULL, FILE_BEGIN) && ReadFile(file, head.data(), (DWORD)head.size(), &got, NULL);
			head.resize(ok ? got : 0);
			if (!ok) {
				error = "cannot read back an unpacked bin";
			}
		}
		CloseHandle(file);
		return ok;
	}
}

bool verifyPackageContents(const std::string& archivePath, const ArchTarget& target, const std::vector<std::string>& bins,
	const std::vector<std::string>& files, const std::vector<std::string>& exclude, uint8_t& guiBins, std::string& error) {

	guiBins = 0;
	if (target.kind == KIND_EXE) {
		bool gui = false;
		if (!verifyExecutable(archivePath, target.arch, gui, error)) {
			return false;
		}
		guiBins = gui ? 1 : 0;
		return true;
	}

	// Тот же zip.cpp, что у клиента (DESIGN.md §8): все запреты §7.3, в том числе предел
	// распакованного размера (§5.3), — уже в open.
	ZipArchive archive;
	if (!archive.open(archivePath, error)) {
		return false;
	}

	// В zip может не быть отдельных записей для каталогов, поэтому extract_dir ищется
	// и как префикс любого имени. Сравнение — без учёта регистра, как его увидит NTFS.
	if (!target.extractDir.empty() && !zipHasDirectory(archive.entries(), target.extractDir)) {
		error = "extract_dir '" + target.extractDir + "' is not in the archive";
		return false;
	}

	const std::string prefix = target.extractDir.empty() ? std::string() : target.extractDir + "\\";
	for (size_t i = 0; i < bins.size(); i++) {
		const ZipEntry* entry = findZipFile(archive.entries(), prefix + bins[i]);
		if (entry == nullptr) {
			error = "bin '" + bins[i] + "' is not a file in the archive (looked for '" + prefix + bins[i] + "')";
			return false;
		}
		std::vector<uint8_t> head;
		if (!zipEntryHead(archive, *entry, head, error)) {
			return false;
		}
		if (isGuiHead(head)) {
			guiBins = (uint8_t)(guiBins | (1u << i));
		}
	}

	// Прочие файлы, на которые ссылается манифест (иконки ярлыков), — тоже файлы архива.
	for (const std::string& file : files) {
		if (findZipFile(archive.entries(), prefix + file) == nullptr) {
			error = "'" + file + "' is not a file in the archive (looked for '" + prefix + file + "')";
			return false;
		}
	}

	// exclude — файл или папка архива: путь, которого нет, — опечатка, и обновлялка осталась бы на месте.
	for (const std::string& path : exclude) {
		if (findZipFile(archive.entries(), prefix + path) == nullptr && !zipHasDirectory(archive.entries(), prefix + path)) {
			error = "exclude '" + path + "' is not in the archive (looked for '" + prefix + path + "')";
			return false;
		}
	}

	// Каждая запись распаковывается вхолостую: битый поток или CRC клиент увидел бы
	// только при установке, а генератор обязан отвергнуть такой архив до публикации.
	for (const ZipEntry& entry : archive.entries()) {
		if (!archive.readEntry(entry, nullptr, error)) {
			return false;
		}
	}

	return true;
}
