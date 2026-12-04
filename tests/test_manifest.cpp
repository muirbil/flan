#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include "test.hpp"
#include "build.hpp"
#include <fstream>
#include <string>
#include <vector>

// Разбор манифестов flan-build (DESIGN.md §5.2): правила, которые проверяются без архива.
// Есть ли файлы в архиве — дело verifyPackageContents, его проверяет сквозной сценарий.

namespace {

	fs::path manifestDir() {
		wchar_t temp[MAX_PATH];
		GetTempPathW(MAX_PATH, temp);
		const fs::path dir = fs::path(temp) / (std::wstring(L"flan-manifest-test-") + std::to_wstring(GetCurrentProcessId()));
		std::error_code ec;
		fs::create_directories(dir, ec);
		return dir;
	}

	// Пишет <name>.json и разбирает его; errors — что нашёл loadManifest.
	bool load(const std::string& name, const std::string& json, Manifest& manifest, std::vector<std::string>& errors) {
		const fs::path file = manifestDir() / (name + ".json");
		{
			std::ofstream out(file, std::ios::binary | std::ios::trunc);
			out << json;
		}
		errors.clear();
		return loadManifest(file, true, manifest, errors);
	}

	const char* SHA = "0000000000000000000000000000000000000000000000000000000000000001";

	std::string archive(const std::string& extra = std::string()) {
		return std::string("\"arch\": {\"x64\": {\"url\": \"https://example.com/{version}/a.zip\", ") + extra + "\"sha256\": \"" + SHA + "\"}}";
	}

	void expectOk(const char* label, const std::string& name, const std::string& json, Manifest& manifest) {
		std::vector<std::string> errors;
		const bool ok = load(name, json, manifest, errors);
		check(ok, label, errors.empty() ? std::string() : errors[0]);
	}

	void expectError(const char* label, const std::string& name, const std::string& json, const std::string& expected) {
		Manifest manifest;
		std::vector<std::string> errors;
		const bool ok = load(name, json, manifest, errors);
		bool found = false;
		for (const std::string& error : errors) {
			found = found || error.find(expected) != std::string::npos;
		}
		check(!ok && found, label, ok ? "ACCEPTED" : errors[0]);
	}
}

void runManifestTests() {
	beginSuite("manifest: the flan package");
	{
		// Команда flan — у самого flan (регрессия шага 5 этапа 5: check отвергал настоящий flan.json).
		Manifest manifest;
		expectOk("flan.json with the command flan", "flan",
			"{\"name\": \"flan\", \"version\": \"0.6.0\", \"bin\": [\"flan.exe\"], \"arch\": {\"x64\": {\"url\": "
			"\"https://github.com/muirbil/flan/releases/download/v{version}/flan-x64.exe\", \"kind\": \"exe\", \"sha256\": \"" +
			std::string(SHA) + "\"}}}", manifest);
		check(manifest.commands.size() == 1 && manifest.commands[0].name == "flan" && manifest.binSpecList.empty(),
			"flan: one plain command, no bin_specs");
		expectError("another package's command flan", "tool", "{\"name\": \"tool\", \"version\": \"1.0\", \"bin\": [\"bin\\\\flan.exe\"], " +
			archive() + "}", "not 'flan'");
		expectError("another package's command named flan", "tool", "{\"name\": \"tool\", \"version\": \"1.0\", "
			"\"bin\": [{\"path\": \"tool.exe\", \"name\": \"FLAN\"}], " + archive() + "}", "not 'flan'");
	}

	beginSuite("manifest: '+' in paths, exclude");
	{
		Manifest manifest;
		expectOk("'+' in version, extract_dir and bin", "temurin-jdk",
			"{\"name\": \"temurin-jdk\", \"version\": \"25.0.5.1+2\", \"bin\": [\"bin\\\\java.exe\"], " +
			archive("\"extract_dir\": \"jdk-{version}\", ") + "}", manifest);
		check(manifest.targets.size() == 1 && manifest.targets[0].extractDir == "jdk-25.0.5.1+2" &&
			manifest.targets[0].url == "https://example.com/25.0.5.1+2/a.zip", "{version} with '+' expanded");

		const std::string throne = "{\"name\": \"throne\", \"version\": \"1.4.6\", \"bin\": [\"Throne.exe\"], "
			"\"shortcuts\": [{\"name\": \"Throne\", \"command\": \"Throne\", \"icon\": \"res\\\\throne.ico\"}], \"persist\": [\"config\"], ";
		expectOk("exclude", "throne", throne + "\"exclude\": [\"updater.exe\", \"tools/uninstall.exe\"], " + archive() + "}", manifest);
		check(manifest.excludeList == "updater.exe\ntools\\uninstall.exe\n" && manifest.exclude.size() == 2, "exclude list, canonical paths",
			manifest.excludeList);
		expectError("exclude of the command's file", "throne", throne + "\"exclude\": [\"throne.exe\"], " + archive() + "}", "'exclude'");
		expectError("exclude of the shortcut icon's folder", "throne", throne + "\"exclude\": [\"res\"], " + archive() + "}", "'exclude'");
		expectError("exclude inside persist", "throne", throne + "\"exclude\": [\"config\\\\update.json\"], " + archive() + "}", "'exclude'");
		expectError("exclude repeated", "throne", throne + "\"exclude\": [\"a.exe\", \"A.exe\"], " + archive() + "}", "'exclude'");
		expectError("exclude empty", "throne", throne + "\"exclude\": [], " + archive() + "}", "'exclude'");
		expectError("exclude with kind exe", "jq", "{\"name\": \"jq\", \"version\": \"1.8\", \"bin\": [\"jq.exe\"], \"exclude\": [\"x.txt\"], " +
			archive("\"kind\": \"exe\", ") + "}", "nothing to exclude");
	}

	std::error_code ec;
	fs::remove_all(manifestDir(), ec);
}
