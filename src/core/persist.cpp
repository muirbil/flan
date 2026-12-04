#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include "core/persist.hpp"
#include "flan/fs.hpp"

namespace {

	std::string parentOf(const std::string& path) {
		return path.substr(0, path.find_last_of('\\'));
	}

	// Файл, каталог или ссылка на каталог (junction удаляется как сама ссылка, без цели).
	bool removeAny(const std::string& path) {
		if (isDirectory(path) && !isReparsePoint(path)) {
			return removeTree(path);
		}
		return deleteFile(path) || RemoveDirectoryW(extendedPath(path).c_str()) != 0;
	}
}

std::string persistDir(const FlanPaths& paths, const std::string& name) {
	return paths.persist + "\\" + name;
}

bool attachPersist(const FlanPaths& paths, const std::string& name, const std::vector<std::string>& items,
	const std::string& staging, const std::string& oldDir, std::string& error) {
	if (items.empty()) {
		return true;
	}
	const bool links = linksSupported(paths.home);

	// Перенесённое в staging при сбое возвращается назад: иначе удаление staging унесло бы данные пользователя.
	std::vector<std::string> moved;
	auto rollback = [&]() {
		for (const std::string& item : moved) {
			moveFile(staging + "\\" + item, oldDir + "\\" + item, false);
		}
	};

	for (const std::string& item : items) {
		const std::string inApp = staging + "\\" + item;
		const std::string old = oldDir.empty() ? std::string() : oldDir + "\\" + item;
		const bool haveOld = !old.empty() && pathExists(old) && !isReparsePoint(old);

		// Том без junction и жёстких ссылок: данные переезжают из прежнего каталога версии в новый.
		// Перенос — переименование: занятый работающей программой файл не даст его сделать.
		if (!links) {
			if (!haveOld) {
				continue;
			}
			if ((pathExists(inApp) && !removeAny(inApp)) || !createDirectory(parentOf(inApp)) || !moveFile(old, inApp, false)) {
				error = "cannot carry '" + item + "' over from the previous version (code " + std::to_string(GetLastError()) +
					"). Close the program and try again";
				rollback();
				return false;
			}
			moved.push_back(item);
			continue;
		}

		const std::string data = persistDir(paths, name) + "\\" + item;
		if (!pathExists(data)) {
			// Данных ещё нет: настройки прежней версии (persist появился в манифесте позже), иначе — то, что
			// пришло в архиве, иначе — пустой каталог (путь, которого нет нигде, считается каталогом).
			createDirectory(parentOf(data));
			bool placed = haveOld && moveFile(old, data, false);
			placed = placed || (pathExists(inApp) && moveFile(inApp, data, false));
			if (!placed && !createDirectory(data)) {
				error = "cannot create " + data;
				return false;
			}
		}
		else if (haveOld && isRegularFile(data) && !sameFileId(old, data)) {
			// Программа сохранила файл как «временный -> переименование поверх», и ссылка разорвалась:
			// свежая копия — в прежнем каталоге версии.
			copyFile(old, data, true);
		}

		// То, что пришло в архиве под этим путём, уступает место данным из persist.
		if ((pathExists(inApp) && !removeAny(inApp)) || !createDirectory(parentOf(inApp))) {
			error = "cannot prepare '" + item + "' in the new version";
			return false;
		}
		const bool linked = isDirectory(data) ? createJunction(inApp, data)
			: CreateHardLinkW(extendedPath(inApp).c_str(), extendedPath(data).c_str(), NULL) != 0;
		if (!linked) {
			error = "cannot link '" + item + "' to " + data + " (code " + std::to_string(GetLastError()) + ")";
			return false;
		}
	}
	return true;
}
