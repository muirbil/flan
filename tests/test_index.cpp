#include "test.hpp"
#include "build.hpp"
#include "signing.hpp"
#include "flan/index.hpp"
#include "flan/pe.hpp"
#include "flan/validate.hpp"
#include <cstring>
#include <functional>
#include <string>
#include <vector>

// Разбор index.flan (формат 2). Испорченные файлы собирает свой «сырой» писатель:
// настоящий (buildIndexFile) не умеет писать неотсортированный или битый индекс,
// а именно такие клиент обязан отвергать.
//
// Все индексы подписаны ключом, созданным при запуске тестов (DESIGN.md §6.3). После каждой
// порчи подпись пересчитывается: иначе файл отвергался бы подписью, а не той проверкой,
// которую тест хочет увидеть.

namespace {

	constexpr uint8_t TEST_INDEX_KEY = 7;

	const SigningKey& testKey() {
		static SigningKey key;
		static bool made = false;
		if (!made) {
			std::string error;
			made = generateSigningKey(TEST_INDEX_KEY, key, error);
		}
		return key;
	}

	IndexTrust testTrust() {
		static IndexKey keys[1];
		keys[0].id = testKey().id;
		std::memcpy(keys[0].publicKey, testKey().publicKey, 64);
		IndexTrust trust;
		trust.keys = keys;
		trust.count = 1;
		return trust;
	}

	IndexTrust unsignedTrust() {
		IndexTrust trust = testTrust();
		trust.allowUnsigned = true;
		return trust;
	}

	// Подписать тестовым ключом (key_id = 7).
	std::vector<uint8_t> sealed(std::vector<uint8_t> file) {
		std::string error;
		signIndexFile(file, testKey(), error);
		return file;
	}

	// Пересчитать подпись, не трогая key_id.
	void reseal(std::vector<uint8_t>& file) {
		std::string error;
		resignIndexFile(file, testKey(), error);
	}

	struct Pkg {
		std::string name, version, url, extractDir, bins, description;
		uint32_t archiveSize;
		uint8_t arch, kind;
		std::string shortcuts = std::string();			// поля этапа 5
		uint32_t caps = 0;
		std::string persist = std::string();
		std::string binSpecs = std::string();
		std::string env = std::string();
		uint8_t guiBins = 0;
		std::string depends = std::string();
		std::string exclude = std::string();
	};

	std::vector<uint8_t> rawIndex(const std::vector<Pkg>& pkgs, uint16_t entrySize = sizeof(IndexEntry)) {
		std::string pool;
		auto add = [&](const std::string& s) {
			const StrRef r{ (uint32_t)pool.size(), (uint32_t)s.size() };
			pool += s;
			return r;
		};

		std::vector<uint8_t> table(pkgs.size() * entrySize, 0);
		for (size_t i = 0; i < pkgs.size(); i++) {
			IndexEntry e = {};
			e.name = add(pkgs[i].name);
			e.version = add(pkgs[i].version);
			e.url = add(pkgs[i].url);
			e.extract_dir = add(pkgs[i].extractDir);
			e.bins = add(pkgs[i].bins);
			e.description = add(pkgs[i].description);
			e.archive_size = pkgs[i].archiveSize;
			e.arch = pkgs[i].arch;
			e.kind = pkgs[i].kind;
			e.shortcuts = add(pkgs[i].shortcuts);
			e.persist = add(pkgs[i].persist);
		e.bin_specs = add(pkgs[i].binSpecs);
		e.env = add(pkgs[i].env);
		e.gui_bins = pkgs[i].guiBins;
		e.depends = add(pkgs[i].depends);
			e.exclude = add(pkgs[i].exclude);
			e.required_caps = pkgs[i].caps;
			for (int b = 0; b < 32; b++) e.sha256[b] = (uint8_t)(i * 32 + b);
			// Запись короче известной (88 байт — индекс этапов 1–4): поля этапа 5 не пишутся.
			std::memcpy(table.data() + i * entrySize, &e, entrySize < sizeof(e) ? entrySize : sizeof(e));
		}

		IndexHeader h = {};
		std::memcpy(h.magic, INDEX_BODY_MAGIC, 8);
		h.format = INDEX_FORMAT;
		h.entry_size = entrySize;
		h.entry_count = (uint32_t)pkgs.size();
		h.generated_at = 1763500000;
		h.strings_offset = (uint32_t)(sizeof(IndexHeader) + table.size());
		h.strings_size = (uint32_t)pool.size();

		std::vector<uint8_t> body(sizeof(h));
		std::memcpy(body.data(), &h, sizeof(h));
		body.insert(body.end(), table.begin(), table.end());
		body.insert(body.end(), pool.begin(), pool.end());

		Envelope env = {};
		std::memcpy(env.magic, ENVELOPE_MAGIC, 8);
		env.envelope_version = ENVELOPE_VERSION;
		env.payload_size = env.raw_size = (uint32_t)body.size();

		std::vector<uint8_t> file(sizeof(env));
		std::memcpy(file.data(), &env, sizeof(env));
		file.insert(file.end(), body.begin(), body.end());
		return sealed(file);
	}

	const char* RG_URL = "https://github.com/BurntSushi/ripgrep/releases/download/15.2.0/ripgrep-15.2.0-x86_64-pc-windows-msvc.zip";

	std::vector<Pkg> goodPkgs() {
		return {
			{ "fd", "10.2.0", "https://example.com/fd.zip", "", "fd.exe", "Find files", 1000, ARCH_X64, KIND_ZIP },
			{ "ripgrep", "15.2.0", RG_URL, "ripgrep-15.2.0-i686-pc-windows-msvc", "rg.exe", "Search", 1642641, ARCH_X86, KIND_ZIP },
			{ "ripgrep", "15.2.0", RG_URL, "ripgrep-15.2.0-x86_64-pc-windows-msvc", "rg.exe", "Search", 1789611, ARCH_X64, KIND_ZIP },
			{ "tools", "1.0", "https://example.com/t.zip", "", "bin\\a.exe;bin\\b.exe", "", 5, ARCH_X64, KIND_ZIP },
		};
	}

	// Индекс должен быть отвергнут на open или на validateAll.
	void expectRejected(const char* label, std::vector<uint8_t> file) {
		IndexView v;
		std::string err;
		const bool accepted = v.open(std::move(file), err, testTrust()) && v.validateAll(err);
		check(!accepted, label, accepted ? "ACCEPTED" : err);
	}

	void mutateEnvelope(const char* label, std::function<void(Envelope&)> f) {
		auto file = rawIndex(goodPkgs());
		Envelope e;
		std::memcpy(&e, file.data(), sizeof(e));
		f(e);
		std::memcpy(file.data(), &e, sizeof(e));
		reseal(file);
		expectRejected(label, file);
	}

	void mutateHeader(const char* label, std::function<void(IndexHeader&)> f) {
		auto file = rawIndex(goodPkgs());
		IndexHeader h;
		std::memcpy(&h, file.data() + sizeof(Envelope), sizeof(h));
		f(h);
		std::memcpy(file.data() + sizeof(Envelope), &h, sizeof(h));
		reseal(file);
		expectRejected(label, file);
	}

	void mutateEntry(const char* label, size_t i, std::function<void(IndexEntry&)> f) {
		auto file = rawIndex(goodPkgs());
		const size_t off = sizeof(Envelope) + sizeof(IndexHeader) + i * sizeof(IndexEntry);
		IndexEntry e;
		std::memcpy(&e, file.data() + off, sizeof(e));
		f(e);
		std::memcpy(file.data() + off, &e, sizeof(e));
		reseal(file);
		expectRejected(label, file);
	}

	// Значение записи не прошло проверку (DESIGN.md §6.2): индекс принят, ровно одна запись пропущена,
	// find по ней — Skipped с причиной, остальные записи находятся как обычно.
	void expectSkipped(const std::string& label, std::vector<uint8_t> file, const char* reason,
		const std::string& name = "ripgrep", uint8_t arch = ARCH_X64, bool othersPresent = true) {
		IndexView v;
		std::string err;
		uint32_t skipped = 0;
		const bool accepted = v.open(std::move(file), err, testTrust()) && v.validateAll(err, &skipped);
		IndexRecord r;
		std::string why;
		const FindResult found = accepted ? v.find(name, arch, r, why) : FindResult::Corrupt;
		IndexRecord other;
		std::string otherError;
		const bool othersOk = !othersPresent || (accepted &&
			v.find("tools", ARCH_X64, other, otherError) == FindResult::Found);
		const bool reasonOk = reason == nullptr || why.find(reason) != std::string::npos;
		check(accepted && skipped == 1 && found == FindResult::Skipped && othersOk && reasonOk, label,
			!accepted ? "REJECTED: " + err : "skipped " + std::to_string(skipped) + ", reason: " + why);
	}

	void mutateSkipped(const char* label, size_t i, std::function<void(IndexEntry&)> f, const char* reason,
		const std::string& name, uint8_t arch) {
		auto file = rawIndex(goodPkgs());
		const size_t off = sizeof(Envelope) + sizeof(IndexHeader) + i * sizeof(IndexEntry);
		IndexEntry e;
		std::memcpy(&e, file.data() + off, sizeof(e));
		f(e);
		std::memcpy(file.data() + off, &e, sizeof(e));
		reseal(file);
		expectSkipped(label, file, reason, name, arch);
	}

	void badPkg(const char* label, std::function<void(Pkg&)> f, const char* reason = nullptr) {
		auto pkgs = goodPkgs();
		f(pkgs[2]);
		expectSkipped(label, rawIndex(pkgs), reason);
	}

	// Пакет из одной записи с недопустимым именем: сортировка от значения не зависит.
	void badName(const char* label, const std::string& name) {
		expectSkipped(label, rawIndex({ { name, "1.0", "https://example.com/a.zip", "", "a.exe", "", 1, ARCH_X64, KIND_ZIP } }),
			"unsafe package name", name, ARCH_X64, false);
	}

	// Конверт с compression = 1 вокруг уже сжатого тела; rawSize — что заявлено в конверте.
	std::vector<uint8_t> envelopeAround(const std::vector<uint8_t>& payload, uint32_t rawSize) {
		Envelope env = {};
		std::memcpy(env.magic, ENVELOPE_MAGIC, 8);
		env.envelope_version = ENVELOPE_VERSION;
		env.compression = COMPRESSION_DEFLATE;
		env.payload_size = (uint32_t)payload.size();
		env.raw_size = rawSize;

		std::vector<uint8_t> file(sizeof(env));
		std::memcpy(file.data(), &env, sizeof(env));
		file.insert(file.end(), payload.begin(), payload.end());
		return sealed(file);
	}

	// Тот же индекс, что rawIndex, но с телом, сжатым настоящим deflateRaw генератора.
	// rawDelta сдвигает заявленный raw_size относительно настоящего.
	std::vector<uint8_t> compressedIndex(const std::vector<Pkg>& pkgs, int rawDelta = 0) {
		const std::vector<uint8_t> plain = rawIndex(pkgs);
		const std::vector<uint8_t> body(plain.begin() + sizeof(Envelope), plain.end());
		std::vector<uint8_t> packed;
		deflateRaw(body, packed);
		return envelopeAround(packed, (uint32_t)((int64_t)body.size() + rawDelta));
	}

	// После правки сжатого тела payload_size должен снова совпадать с размером файла,
	// иначе отказ случится на шаге 1, а не на распаковке, которую хотим проверить. Подпись — заново.
	void setPayloadSize(std::vector<uint8_t>& file) {
		Envelope env;
		std::memcpy(&env, file.data(), sizeof(env));
		env.payload_size = (uint32_t)(file.size() - sizeof(Envelope));
		std::memcpy(file.data(), &env, sizeof(env));
		reseal(file);
	}

	// Минимальный заголовок PE: MZ, e_lfanew, "PE\0\0", Machine и Characteristics.
	std::vector<uint8_t> fakePe(uint16_t machine, uint16_t characteristics, uint32_t peOffset = 0x80) {
		std::vector<uint8_t> bytes(512, 0);
		bytes[0] = 'M';
		bytes[1] = 'Z';
		std::memcpy(&bytes[0x3C], &peOffset, sizeof(peOffset));
		if ((uint64_t)peOffset + 24 <= bytes.size()) {
			std::memcpy(&bytes[peOffset], "PE\0\0", 4);
			std::memcpy(&bytes[peOffset + 4], &machine, sizeof(machine));
			std::memcpy(&bytes[peOffset + 22], &characteristics, sizeof(characteristics));
		}
		return bytes;
	}

	void expectPe(const char* label, const std::vector<uint8_t>& bytes, uint8_t arch, bool ok) {
		std::string error;
		const bool accepted = checkPeHeader(bytes.data(), bytes.size(), arch, error);
		check(accepted == ok, label, accepted ? "accepted" : error);
	}

	BuildEntry buildEntry(const char* name, uint8_t arch, const char* url, uint32_t size) {
		BuildEntry e;
		e.name = name;
		e.version = "1.0";
		e.url = url;
		e.binList = "bin\\tool.exe";
		e.description = "Shared description";
		e.archiveSize = size;
		e.arch = arch;
		e.kind = KIND_ZIP;
		e.sha256[0] = (uint8_t)size;
		return e;
	}
}

void runIndexTests() {
	beginSuite("index: valid");
	{
		IndexView v;
		std::string err;
		const bool ok = v.open(rawIndex(goodPkgs()), err, testTrust()) && v.validateAll(err);
		check(ok, "valid index accepted", err);
		check(v.count() == 4, "count = 4");
		check(v.generatedAt() == 1763500000, "generated_at read");

		IndexRecord r;
		check(v.find("ripgrep", ARCH_X64, r, err) == FindResult::Found &&
			r.extractDir == "ripgrep-15.2.0-x86_64-pc-windows-msvc" && r.archiveSize == 1789611 && r.sha256[0] == 64,
			"find ripgrep/x64", err);
		check(v.find("ripgrep", ARCH_X86, r, err) == FindResult::Found && r.archiveSize == 1642641, "find ripgrep/x86", err);
		check(v.find("ripgrep", ARCH_ARM64, r, err) == FindResult::NotFound, "find ripgrep/arm64 -> not found");
		check(v.find("zzz", ARCH_X64, r, err) == FindResult::NotFound, "find absent package -> not found");
		check(v.find("fd", ARCH_X64, r, err) == FindResult::Found, "find first entry");
		check(v.find("tools", ARCH_X64, r, err) == FindResult::Found &&
			r.bins.size() == 2 && r.bins[0] == "bin\\a.exe" && r.bins[1] == "bin\\b.exe", "bins split", err);
	}
	{
		IndexView v;
		std::string err;
		IndexRecord r;
		const bool ok = v.open(rawIndex({}), err, testTrust()) && v.validateAll(err);
		check(ok && v.find("x", ARCH_X64, r, err) == FindResult::NotFound, "empty index accepted, find -> not found", err);
	}
	{
		// Записи длиннее известного: поля из будущих версий пропускаются.
		IndexView v;
		std::string err;
		IndexRecord r;
		const bool ok = v.open(rawIndex(goodPkgs(), sizeof(IndexEntry) + 24), err, testTrust()) && v.validateAll(err) &&
			v.find("ripgrep", ARCH_X64, r, err) == FindResult::Found && r.archiveSize == 1789611;
		check(ok, "longer entry_size accepted", err);
	}

	beginSuite("index: envelope");
	expectRejected("too small", std::vector<uint8_t>(10, 0));
	expectRejected("too large (> 8 MB)", std::vector<uint8_t>(8 * 1024 * 1024 + 1, 0));
	{ auto f = rawIndex(goodPkgs()); f.pop_back(); expectRejected("truncated by one byte", f); }
	{ auto f = rawIndex(goodPkgs()); f.push_back(0); expectRejected("one extra byte", f); }
	mutateEnvelope("bad magic", [](Envelope& e) { e.magic[0] = 'X'; });
	mutateEnvelope("envelope_version 2", [](Envelope& e) { e.envelope_version = 2; });
	mutateEnvelope("reserved != 0", [](Envelope& e) { e.reserved = 1; });
	mutateEnvelope("key_id 1 (unknown key)", [](Envelope& e) { e.key_id = 1; });
	mutateEnvelope("compression 1 over an uncompressed body", [](Envelope& e) { e.compression = COMPRESSION_DEFLATE; });
	mutateEnvelope("compression 2 (unknown)", [](Envelope& e) { e.compression = 2; });
	mutateEnvelope("raw_size != payload_size", [](Envelope& e) { e.raw_size -= 1; });
	mutateEnvelope("payload_size = 0xFFFFFFFF", [](Envelope& e) { e.payload_size = 0xFFFFFFFFu; });

	// Сжатое тело (DESIGN.md §6.1, шаг 4): ровно raw_size байт, вход израсходован целиком,
	// потолок 32 МБ — до распаковки.
	beginSuite("index: compressed body");
	{
		IndexView v;
		std::string err;
		IndexRecord r;
		check(v.open(compressedIndex(goodPkgs()), err, testTrust()) && v.validateAll(err) &&
			v.find("ripgrep", ARCH_X64, r, err) == FindResult::Found && r.archiveSize == 1789611, "valid compressed index", err);
	}
	expectRejected("raw_size one byte too small", compressedIndex(goodPkgs(), -1));
	expectRejected("raw_size one byte too large", compressedIndex(goodPkgs(), +1));
	{ auto f = compressedIndex(goodPkgs()); f.push_back(0x42); setPayloadSize(f); expectRejected("data after the deflate stream", f); }
	{ auto f = compressedIndex(goodPkgs()); f.resize(f.size() - 5); setPayloadSize(f); expectRejected("truncated deflate stream", f); }
	{ auto f = compressedIndex(goodPkgs()); for (size_t i = sizeof(Envelope); i < f.size(); i++) f[i] ^= 0x5A; reseal(f); expectRejected("garbage deflate stream", f); }
	{
		// «Бомба»: 20 МБ нулей сжимаются в десятки килобайт, а raw_size заявлен 1 МБ —
		// распаковка обязана остановиться на 1 МБ, а не раздуть память.
		std::vector<uint8_t> zeros(20 * 1024 * 1024, 0);
		std::vector<uint8_t> packed;
		deflateRaw(zeros, packed);
		expectRejected("expands far beyond raw_size", envelopeAround(packed, 1024 * 1024));
	}
	{
		std::vector<uint8_t> packed;
		deflateRaw(std::vector<uint8_t>(64, 0), packed);
		expectRejected("raw_size over 32 MB", envelopeAround(packed, 33u * 1024 * 1024));
	}

	// Подпись (DESIGN.md §6.1, шаги 2–3): неподписанный индекс клиент не принимает никогда,
	// а любой изменённый байт подписанного даёт отказ — до распаковки и разбора.
	beginSuite("index: signature");
	{
		IndexView v;
		std::string err;
		check(v.open(rawIndex(goodPkgs()), err, testTrust()) && v.keyId() == TEST_INDEX_KEY, "signed index: key_id read", err);
	}
	{
		auto unsignedFile = rawIndex(goodPkgs());
		unsignedFile[offsetof(Envelope, key_id)] = KEY_ID_UNSIGNED;
		std::memset(unsignedFile.data() + offsetof(Envelope, signature), 0, 64);

		IndexView v;
		std::string err;
		check(!v.open(unsignedFile, err, testTrust()) && err.find("not signed") != std::string::npos,
			"unsigned index rejected by the client", err);
		check(v.open(unsignedFile, err, unsignedTrust()) && v.keyId() == KEY_ID_UNSIGNED,
			"unsigned index accepted only with allowUnsigned (flan-build, previous index)", err);

		auto withSignature = unsignedFile;
		withSignature[offsetof(Envelope, signature) + 63] = 1;
		check(!v.open(withSignature, err, unsignedTrust()) && err.find("non-zero signature") != std::string::npos,
			"unsigned index with a non-zero signature rejected even with allowUnsigned", err);
	}
	{
		IndexView v;
		std::string err;
		check(!v.open(rawIndex(goodPkgs()), err) && err.find("unknown to this version") != std::string::npos,
			"built-in trust does not know the runtime test key", err);
	}
	{
		auto file = rawIndex(goodPkgs());
		auto other = file;
		SigningKey stranger;
		std::string err;
		generateSigningKey(TEST_INDEX_KEY, stranger, err);
		signIndexFile(other, stranger, err);
		IndexView v;
		check(!v.open(other, err, testTrust()) && err.find("signature is invalid") != std::string::npos,
			"same key number, different key: rejected", err);
	}
	for (const bool compressed : { false, true }) {
		// Каждый байт файла по очереди: подпись покрывает всё, кроме самой себя, а сама она
		// без закрытого ключа не подбирается. Байты тела и подписи отвергаются именно подписью.
		const std::vector<uint8_t> good = compressed ? compressedIndex(goodPkgs()) : rawIndex(goodPkgs());
		size_t accepted = 0;
		size_t notBySignature = 0;
		std::string firstAccepted;
		for (size_t i = 0; i < good.size(); i++) {
			for (const uint8_t bit : { (uint8_t)0x01, (uint8_t)0x80 }) {
				auto file = good;
				file[i] ^= bit;
				IndexView v;
				std::string err;
				if (v.open(file, err, testTrust())) {
					accepted++;
					if (firstAccepted.empty()) {
						firstAccepted = "byte " + std::to_string(i);
					}
				}
				else if (i >= SIGNED_ENVELOPE_PREFIX && err.find("signature is invalid") == std::string::npos) {
					notBySignature++;
				}
			}
		}
		const std::string kind = compressed ? "compressed" : "uncompressed";
		check(accepted == 0, kind + ": every changed byte is rejected", firstAccepted);
		check(notBySignature == 0, kind + ": changes after the first 24 bytes are rejected by the signature",
			std::to_string(notBySignature) + " other reason(s)");
	}

	beginSuite("index: body header");
	mutateHeader("bad body magic", [](IndexHeader& h) { h.magic[7] = 'X'; });
	mutateHeader("format 1", [](IndexHeader& h) { h.format = 1; });
	mutateHeader("format 3", [](IndexHeader& h) { h.format = 3; });
	mutateHeader("entry_size < 88", [](IndexHeader& h) { h.entry_size = 87; });
	mutateHeader("entry_size huge", [](IndexHeader& h) { h.entry_size = 60000; });
	mutateHeader("entry_count = 0xFFFFFFFF (overflow)", [](IndexHeader& h) { h.entry_count = 0xFFFFFFFFu; });
	mutateHeader("entry_count + 1 (table overlaps pool)", [](IndexHeader& h) { h.entry_count += 1; });
	mutateHeader("strings_offset inside table", [](IndexHeader& h) { h.strings_offset -= 1; });
	mutateHeader("strings_size past end", [](IndexHeader& h) { h.strings_size += 1; });
	mutateHeader("strings_offset+size overflow", [](IndexHeader& h) { h.strings_offset = 0xFFFFFFF0u; h.strings_size = 0x20; });

	beginSuite("index: entry structure");
	mutateEntry("string off past pool", 2, [](IndexEntry& e) { e.url.off = 0x7FFFFFFF; });
	mutateEntry("string off+len overflow", 2, [](IndexEntry& e) { e.url.off = 0xFFFFFFFFu; e.url.len = 2; });
	mutateEntry("string len > 4096", 2, [](IndexEntry& e) { e.url.len = 5000; });
	mutateEntry("stage 5 string off past pool", 2, [](IndexEntry& e) { e.depends.off = 0x7FFFFFFF; e.depends.len = 1; });
	mutateEntry("stage 5 string len > 4096", 2, [](IndexEntry& e) { e.env.len = 5000; });

	// Значения записи (DESIGN.md §6.2): запись пропускается, индекс принимается.
	beginSuite("index: skipped records");
	mutateSkipped("archive_size 0", 2, [](IndexEntry& e) { e.archive_size = 0; }, "outside this flan's limits", "ripgrep", ARCH_X64);
	mutateSkipped("archive_size > 1 GiB", 2, [](IndexEntry& e) { e.archive_size = 1024u * 1024 * 1024 + 1; },
		"outside this flan's limits", "ripgrep", ARCH_X64);
	mutateSkipped("arch 4", 2, [](IndexEntry& e) { e.arch = 4; }, "unknown architecture", "ripgrep", 4);
	mutateSkipped("arch 0 (first entry, order kept)", 0, [](IndexEntry& e) { e.arch = 0; }, "unknown architecture", "fd", 0);
	mutateSkipped("kind 3 (7z, reserved)", 2, [](IndexEntry& e) { e.kind = KIND_7Z; }, "unknown package kind", "ripgrep", ARCH_X64);
	mutateSkipped("kind 200", 2, [](IndexEntry& e) { e.kind = 200; }, "unknown package kind", "ripgrep", ARCH_X64);
	mutateSkipped("unknown capability bit", 2, [](IndexEntry& e) { e.required_caps = CAP_7Z; }, "0x80", "ripgrep", ARCH_X64);
	mutateSkipped("future capability bit", 2, [](IndexEntry& e) { e.required_caps = 0x80000000u; }, "0x80000000", "ripgrep", ARCH_X64);
	mutateSkipped("gui_bins without CAP_GUI", 2, [](IndexEntry& e) { e.gui_bins = 1; }, "disagree", "ripgrep", ARCH_X64);
	mutateSkipped("CAP_GUI without gui_bins", 2, [](IndexEntry& e) { e.required_caps = CAP_GUI; }, "disagree", "ripgrep", ARCH_X64);
	mutateSkipped("gui bit of a command that does not exist", 2, [](IndexEntry& e) { e.required_caps = CAP_GUI; e.gui_bins = 2; },
		"does not exist", "ripgrep", ARCH_X64);
	{
		// CAP_GUI с шага 2 этапа 5 — известная возможность: запись ставится, бит команды читается.
		auto p = goodPkgs();
		auto file = rawIndex(p);
		const size_t off = sizeof(Envelope) + sizeof(IndexHeader) + 3 * sizeof(IndexEntry);
		IndexEntry e;
		std::memcpy(&e, file.data() + off, sizeof(e));
		e.required_caps = CAP_GUI;
		e.gui_bins = 2;										// bin\b.exe из "bin\a.exe;bin\b.exe"
		std::memcpy(file.data() + off, &e, sizeof(e));
		reseal(file);
		IndexView v;
		std::string err;
		IndexRecord r;
		uint32_t skipped = 9;
		check(v.open(file, err, testTrust()) && v.validateAll(err, &skipped) && skipped == 0 &&
			v.find("tools", ARCH_X64, r, err) == FindResult::Found && r.guiBins == 2 && r.requiredCaps == CAP_GUI,
			"CAP_GUI with gui_bins accepted", err);
	}
	mutateSkipped("depends without CAP_DEPENDS", 2, [](IndexEntry& e) { e.depends = e.name; }, "disagree", "ripgrep", ARCH_X64);
	mutateSkipped("shortcuts without CAP_SHORTCUT", 2, [](IndexEntry& e) { e.shortcuts = e.name; }, "disagree", "ripgrep", ARCH_X64);
	{
		// Ярлыки (шаг 3 этапа 5): поле проверяется по командам пакета.
		auto shortcutPkg = [](const std::string& field, uint32_t caps) {
			auto p = goodPkgs();
			p[3].shortcuts = field;
			p[3].caps = caps;
			return rawIndex(p);
		};
		IndexView v;
		std::string err;
		IndexRecord r;
		check(v.open(shortcutPkg("Tool A\ta\tbin\\a.exe\nTool B\tB\t\n", CAP_SHORTCUT), err, testTrust()) && v.validateAll(err) &&
			v.find("tools", ARCH_X64, r, err) == FindResult::Found && r.shortcuts == "Tool A\ta\tbin\\a.exe\nTool B\tB\t\n",
			"shortcuts accepted (command case-insensitive, icon optional)", err);
		auto skippedTools = [&](const char* label, const std::string& field, uint32_t caps, const char* reason) {
			expectSkipped(label, shortcutPkg(field, caps), reason, "tools", ARCH_X64, false);
		};
		skippedTools("shortcut of an unknown command", "X\tc\t\n", CAP_SHORTCUT, "unsafe shortcuts");
		skippedTools("shortcut name with ':'", "A:B\ta\t\n", CAP_SHORTCUT, "unsafe shortcuts");
		skippedTools("shortcut name with ';'", "A;B\ta\t\n", CAP_SHORTCUT, "unsafe shortcuts");
		skippedTools("duplicate shortcut names", "Tool\ta\t\ntool\tb\t\n", CAP_SHORTCUT, "unsafe shortcuts");
		skippedTools("shortcut icon traversal", "Tool\ta\t..\\x.ico\n", CAP_SHORTCUT, "unsafe shortcuts");
		skippedTools("shortcut icon .png", "Tool\ta\tbin\\a.png\n", CAP_SHORTCUT, "unsafe shortcuts");
		skippedTools("shortcut line without a newline", "Tool\ta\t", CAP_SHORTCUT, "unsafe shortcuts");
		skippedTools("shortcut line with two fields", "Tool\ta\n", CAP_SHORTCUT, "unsafe shortcuts");
		skippedTools("CAP_SHORTCUT without shortcuts", "", CAP_SHORTCUT, "disagree");
		skippedTools("9 shortcuts", "1\ta\t\n2\ta\t\n3\ta\t\n4\ta\t\n5\ta\t\n6\ta\t\n7\ta\t\n8\ta\t\n9\ta\t\n", CAP_SHORTCUT, "unsafe shortcuts");
	}
	{
		// persist (шаг 4 этапа 5): пути не вложены друг в друга и не задевают файлы команд ("bin\a.exe;bin\b.exe").
		auto persistPkg = [](const std::string& field, uint32_t caps) {
			auto p = goodPkgs();
			p[3].persist = field;
			p[3].caps = caps;
			return rawIndex(p);
		};
		IndexView v;
		std::string err;
		IndexRecord r;
		check(v.open(persistPkg("config\nbin\\settings.ini\ndata\\cache\n", CAP_PERSIST), err, testTrust()) && v.validateAll(err) &&
			v.find("tools", ARCH_X64, r, err) == FindResult::Found && r.persist == "config\nbin\\settings.ini\ndata\\cache\n",
			"persist accepted (a file next to a command is fine)", err);
		auto skippedPersist = [&](const char* label, const std::string& field, uint32_t caps, const char* reason) {
			expectSkipped(label, persistPkg(field, caps), reason, "tools", ARCH_X64, false);
		};
		skippedPersist("persist of a command's file", "bin\\a.exe\n", CAP_PERSIST, "unsafe persist");
		skippedPersist("persist of a folder holding a command", "bin\n", CAP_PERSIST, "unsafe persist");
		skippedPersist("nested persist paths", "data\ndata\\cache\n", CAP_PERSIST, "unsafe persist");
		skippedPersist("repeated persist path (case)", "Config\nconfig\n", CAP_PERSIST, "unsafe persist");
		skippedPersist("persist traversal", "..\\x\n", CAP_PERSIST, "unsafe persist");
		skippedPersist("persist without a newline", "config", CAP_PERSIST, "unsafe persist");
		skippedPersist("persist without CAP_PERSIST", "config\n", 0, "disagree");
		skippedPersist("CAP_PERSIST without persist", "", CAP_PERSIST, "disagree");
	}
	{
		// exclude (этап 5): не задевает файлы команд, иконки ярлыков и persist; '+' в путях (с этапа 5).
		auto excludePkg = [](const std::string& field, uint32_t caps, const std::string& persist = std::string(),
			const std::string& shortcuts = std::string()) {
			auto p = goodPkgs();
			p[3].exclude = field;
			p[3].persist = persist;
			p[3].shortcuts = shortcuts;
			p[3].caps = caps | (persist.empty() ? 0 : CAP_PERSIST) | (shortcuts.empty() ? 0 : CAP_SHORTCUT);
			p[3].extractDir = "tools-1.0+2";
			return rawIndex(p);
		};
		IndexView v;
		std::string err;
		IndexRecord r;
		check(v.open(excludePkg("updater.exe\nbin\\uninstall.exe\ndocs+extra\n", CAP_EXCLUDE, "config\n", "Tool\ta\tbin\\a.ico\n"), err, testTrust()) &&
			v.validateAll(err) && v.find("tools", ARCH_X64, r, err) == FindResult::Found && r.extractDir == "tools-1.0+2" &&
			recordExclude(r).size() == 3 && recordExclude(r)[2] == "docs+extra", "exclude accepted, '+' in extract_dir and exclude", err);
		auto skippedExclude = [&](const char* label, const std::string& field, uint32_t caps, const char* reason,
			const std::string& persist = std::string(), const std::string& shortcuts = std::string()) {
			expectSkipped(label, excludePkg(field, caps, persist, shortcuts), reason, "tools", ARCH_X64, false);
		};
		skippedExclude("exclude of a command's file", "BIN\\A.EXE\n", CAP_EXCLUDE, "unsafe exclude");
		skippedExclude("exclude of a folder holding a command", "bin\n", CAP_EXCLUDE, "unsafe exclude");
		skippedExclude("exclude of a shortcut icon", "icons\n", CAP_EXCLUDE, "unsafe exclude", "", "Tool\ta\ticons\\a.ico\n");
		skippedExclude("exclude of a persist path", "config\n", CAP_EXCLUDE, "unsafe exclude", "config\n");
		skippedExclude("exclude inside a persist path", "config\\defaults.ini\n", CAP_EXCLUDE, "unsafe exclude", "config\n");
		skippedExclude("exclude holding a persist path", "data\n", CAP_EXCLUDE, "unsafe exclude", "data\\cache\n");
		skippedExclude("nested exclude paths", "docs\ndocs\\a.txt\n", CAP_EXCLUDE, "unsafe exclude");
		skippedExclude("exclude traversal", "..\\x\n", CAP_EXCLUDE, "unsafe exclude");
		skippedExclude("exclude without CAP_EXCLUDE", "updater.exe\n", 0, "disagree");
		skippedExclude("CAP_EXCLUDE without exclude", "", CAP_EXCLUDE, "disagree");
	}
	{
		// Индекс клиента 0.5.0 (entry_size = 136): поля exclude нет — оно пустое.
		IndexView v;
		std::string err;
		IndexRecord r;
		check(v.open(rawIndex(goodPkgs(), offsetof(IndexEntry, exclude)), err, testTrust()) && v.validateAll(err) &&
			v.find("tools", ARCH_X64, r, err) == FindResult::Found && r.exclude.empty() && r.skipped.empty(), "entry_size 136 accepted", err);
	}
	{
		// bin_specs и env (шаг 5 этапа 5): имена команд, постоянные аргументы, переменные окружения.
		auto specPkg = [](const std::string& specs, const std::string& env, uint32_t caps, const std::string& bins = "bin\\a.exe;bin\\b.exe",
			const std::string& shortcuts = std::string(), uint8_t gui = 0) {
			auto p = goodPkgs();
			p[3].binSpecs = specs;
			p[3].env = env;
			p[3].bins = bins;
			p[3].shortcuts = shortcuts;
			p[3].guiBins = gui;
			p[3].caps = caps;
			return rawIndex(p);
		};
		const std::string specs = "alpha\tbin\\a.exe\t-x \"$dir\\conf\"\nbeta\tbin\\b.exe\t\nbeta-q\tbin\\b.exe\t--quiet\n";
		IndexView v;
		std::string err;
		IndexRecord r;
		check(v.open(specPkg(specs, "TOOLS_HOME\t$dir\nPATH\t$dir\\bin;%PATH%\n", CAP_BIN_SPEC | CAP_ENV | CAP_SHORTCUT | CAP_GUI,
			"bin\\a.exe;bin\\b.exe", "Beta quiet\tbeta-q\t\n", 0x4), err, testTrust()) && v.validateAll(err) &&
			v.find("tools", ARCH_X64, r, err) == FindResult::Found && r.binSpecs == specs, "bin_specs and env accepted", err);
		const auto commands = recordCommands(r);
		check(commands.size() == 3 && commands[0].name == "alpha" && commands[0].args == "-x \"$dir\\conf\"" &&
			commands[2].name == "beta-q" && commands[2].path == "bin\\b.exe", "recordCommands follows bin_specs");
		check(v.open(specPkg("", "A\tv\n", CAP_ENV), err, testTrust()) && v.validateAll(err), "env without bin_specs", err);
		check(recordCommands(IndexRecord()).empty(), "recordCommands of an empty record");

		auto skippedSpec = [&](const char* label, std::vector<uint8_t> file, const char* reason) {
			expectSkipped(label, file, reason, "tools", ARCH_X64, false);
		};
		skippedSpec("bin_specs without CAP_BIN_SPEC", specPkg(specs, "", 0), "disagree");
		skippedSpec("CAP_BIN_SPEC without bin_specs", specPkg("", "", CAP_BIN_SPEC), "disagree");
		skippedSpec("env without CAP_ENV", specPkg("", "A\tv\n", 0), "disagree");
		skippedSpec("CAP_ENV without env", specPkg("", "", CAP_ENV), "disagree");
		skippedSpec("a bins file without a command", specPkg("alpha\tbin\\a.exe\t\n", "", CAP_BIN_SPEC), "unsafe bin_specs");
		skippedSpec("a command outside bins", specPkg("alpha\tbin\\a.exe\t\nbeta\tbin\\c.exe\t\n", "", CAP_BIN_SPEC), "unsafe bin_specs");
		skippedSpec("$dir(dep) without depends", specPkg("alpha\tbin\\a.exe\t\nbeta\t$dir(jdk)\\java.exe\t\n", "", CAP_BIN_SPEC),
			"unsafe bin_specs");
		skippedSpec("a script in bins without CAP_SCRIPT", specPkg("s\trun.bat\t\n", "", CAP_BIN_SPEC, "run.bat"), "unsafe bins");
		skippedSpec("CAP_SCRIPT without scripts", specPkg("", "", CAP_SCRIPT), "scripts and their capability bit disagree");
		check(v.open(specPkg("s\trun.bat\t-x\nt\ttools\\t.exe\t\n", "", CAP_BIN_SPEC | CAP_SCRIPT, "run.bat;tools\\t.exe"), err, testTrust()) &&
			v.validateAll(err) && v.find("tools", ARCH_X64, r, err) == FindResult::Found && recordCommands(r).size() == 2,
			"script commands with CAP_SCRIPT", err);
		check(v.open(specPkg("", "", CAP_SCRIPT, "run.cmd;bin\\b.exe"), err, testTrust()) && v.validateAll(err) &&
			v.find("tools", ARCH_X64, r, err) == FindResult::Found && recordCommands(r)[0].name == "run", "a script in plain bins", err);
		skippedSpec("empty bins without bin_specs", specPkg("", "", 0, ""), "unsafe bins");
		skippedSpec("the command name flan", specPkg("flan\tbin\\a.exe\t\nbeta\tbin\\b.exe\t\n", "", CAP_BIN_SPEC), "unsafe bin_specs");
		skippedSpec("gui bit past the commands", specPkg(specs, "", CAP_BIN_SPEC | CAP_GUI, "bin\\a.exe;bin\\b.exe", "", 0x8),
			"does not exist");
		skippedSpec("shortcut of a bins name replaced by bin_specs",
			specPkg(specs, "", CAP_BIN_SPEC | CAP_SHORTCUT, "bin\\a.exe;bin\\b.exe", "A\ta\t\n"), "unsafe shortcuts");
		skippedSpec("env with an unknown '$'", specPkg("", "A\t$home\n", CAP_ENV), "unsafe env");
		skippedSpec("env name with '='", specPkg("", "A=B\tv\n", CAP_ENV), "unsafe env");
	}
	{
		// depends (шаг 6 этапа 5): только имена; команды и env могут ссылаться на каталог зависимости.
		auto depPkg = [](const std::string& depends, const std::string& specs, const std::string& env, uint32_t caps,
			const std::string& bins = "bin\\a.exe;bin\\b.exe") {
			auto p = goodPkgs();
			p[3].depends = depends;
			p[3].binSpecs = specs;
			p[3].env = env;
			p[3].bins = bins;
			p[3].caps = caps;
			return rawIndex(p);
		};
		IndexView v;
		std::string err;
		IndexRecord r;
		const std::string specs = "a\tbin\\a.exe\t\nb\tbin\\b.exe\t\njava\t$dir(temurin-jdk)\\bin\\java.exe\t-jar \"$dir\\a.jar\"\n";
		check(v.open(depPkg("temurin-jdk\nfd\n", specs, "JAVA_HOME\t$dir(temurin-jdk)\n", CAP_DEPENDS | CAP_BIN_SPEC | CAP_ENV), err, testTrust()) &&
			v.validateAll(err) && v.find("tools", ARCH_X64, r, err) == FindResult::Found, "depends with commands and env in a dependency", err);
		const auto depends = recordDepends(r);
		const auto commands = recordCommands(r);
		check(depends.size() == 2 && depends[0] == "temurin-jdk" && commands.size() == 3 && commands[2].path == "$dir(temurin-jdk)\\bin\\java.exe",
			"recordDepends and recordCommands");
		check(v.open(depPkg("temurin-jdk\n", "java\t$dir(temurin-jdk)\\bin\\java.exe\t\n", "", CAP_DEPENDS | CAP_BIN_SPEC, ""), err, testTrust()) &&
			v.validateAll(err), "empty bins: every command runs a dependency's file", err);
		check(v.open(depPkg("fd\n", "", "", CAP_DEPENDS), err, testTrust()) && v.validateAll(err), "depends alone", err);

		auto skippedDep = [&](const char* label, std::vector<uint8_t> file, const char* reason) {
			expectSkipped(label, file, reason, "tools", ARCH_X64, false);
		};
		skippedDep("CAP_DEPENDS without depends", depPkg("", "", "", CAP_DEPENDS), "disagree");
		skippedDep("depends on itself", depPkg("tools\n", "", "", CAP_DEPENDS), "unsafe depends");
		skippedDep("depends on flan", depPkg("flan\n", "", "", CAP_DEPENDS), "unsafe depends");
		skippedDep("repeated dependency", depPkg("fd\nfd\n", "", "", CAP_DEPENDS), "unsafe depends");
		skippedDep("uppercase dependency", depPkg("FD\n", "", "", CAP_DEPENDS), "unsafe depends");
		skippedDep("depends without a newline", depPkg("fd", "", "", CAP_DEPENDS), "unsafe depends");
		skippedDep("9 dependencies", depPkg("a\nb\nc\nd\ne\nf\ng\nh\ni\n", "", "", CAP_DEPENDS), "unsafe depends");
		skippedDep("$dir(dep) of a package not in depends", depPkg("fd\n", specs, "", CAP_DEPENDS | CAP_BIN_SPEC), "unsafe bin_specs");
		skippedDep("env $dir(dep) not in depends", depPkg("fd\n", "", "J\t$dir(temurin-jdk)\n", CAP_DEPENDS | CAP_ENV), "unsafe env");
		skippedDep("a dependency path without a file", depPkg("fd\n", "a\tbin\\a.exe\t\nb\tbin\\b.exe\t\nx\t$dir(fd)\t\n", "", CAP_DEPENDS | CAP_BIN_SPEC),
			"unsafe bin_specs");
		skippedDep("a dependency path with '..'", depPkg("fd\n", "a\tbin\\a.exe\t\nb\tbin\\b.exe\t\nx\t$dir(fd)\\..\\x.exe\t\n", "",
			CAP_DEPENDS | CAP_BIN_SPEC), "unsafe bin_specs");
	}
	{
		// Пропущенная x64-сборка не мешает найти x86-сборку того же пакета (выбор архитектуры — в install).
		auto file = rawIndex(goodPkgs());
		const size_t off = sizeof(Envelope) + sizeof(IndexHeader) + 2 * sizeof(IndexEntry);
		IndexEntry e;
		std::memcpy(&e, file.data() + off, sizeof(e));
		e.required_caps = CAP_GUI;
		std::memcpy(file.data() + off, &e, sizeof(e));
		reseal(file);
		IndexView v;
		std::string err;
		IndexRecord r;
		check(v.open(file, err, testTrust()) && v.validateAll(err) && v.find("ripgrep", ARCH_X64, r, err) == FindResult::Skipped &&
			v.find("ripgrep", ARCH_X86, r, err) == FindResult::Found && r.archiveSize == 1642641, "x86 build found next to a skipped x64 build", err);
	}
	{
		// 600 МБ — в пределах 0.5.0 (Ghidra 12.2 — 543 МБ).
		auto p = goodPkgs();
		p[2].archiveSize = 600u * 1024 * 1024;
		IndexView v;
		std::string err;
		IndexRecord r;
		uint32_t skipped = 9;
		check(v.open(rawIndex(p), err, testTrust()) && v.validateAll(err, &skipped) && skipped == 0 &&
			v.find("ripgrep", ARCH_X64, r, err) == FindResult::Found, "archive of 600 MB accepted", err);
	}
	{
		// Индекс этапов 1–4 (entry_size = 88): поля этапа 5 нулевые, всё находится.
		IndexView v;
		std::string err;
		IndexRecord r;
		uint32_t skipped = 9;
		check(v.open(rawIndex(goodPkgs(), MIN_ENTRY_SIZE), err, testTrust()) && v.validateAll(err, &skipped) && skipped == 0 &&
			v.find("ripgrep", ARCH_X64, r, err) == FindResult::Found && r.requiredCaps == 0 && r.depends.empty() &&
			r.archiveSize == 1789611, "stage 1-4 index (entry_size 88) accepted", err);
	}
	{
		// Структурная ошибка в пропущенной записи по-прежнему отвергает индекс.
		auto file = rawIndex(goodPkgs());
		const size_t off = sizeof(Envelope) + sizeof(IndexHeader) + 2 * sizeof(IndexEntry);
		IndexEntry e;
		std::memcpy(&e, file.data() + off, sizeof(e));
		e.kind = 99;
		e.url.off = 0x7FFFFFFF;
		std::memcpy(file.data() + off, &e, sizeof(e));
		reseal(file);
		expectRejected("structure is checked in a skipped record too", file);
	}
	{ auto p = goodPkgs(); std::swap(p[0], p[1]); expectRejected("not sorted", rawIndex(p)); }
	{ auto p = goodPkgs(); p[1] = p[2]; expectRejected("duplicate (name, arch)", rawIndex(p)); }
	{ auto p = goodPkgs(); std::swap(p[1], p[2]); expectRejected("same name, arch order wrong", rawIndex(p)); }

	beginSuite("index: entry strings");
	badName("uppercase name", "RipGrep");
	badName("traversal name", "..\\evil");
	badName("device name", "con");
	badPkg("version traversal", [](Pkg& p) { p.version = ".."; }, "unsafe version");
	badPkg("version with a space", [](Pkg& p) { p.version = "1.0 beta"; }, "unsafe version");
	{
		// '+' в версии разрешён с 0.5.0 (JDK: 25.0.1+8).
		auto p = goodPkgs();
		p[2].version = "25.0.1+8";
		IndexView v;
		std::string err;
		IndexRecord r;
		uint32_t skipped = 9;
		check(v.open(rawIndex(p), err, testTrust()) && v.validateAll(err, &skipped) && skipped == 0 &&
			v.find("ripgrep", ARCH_X64, r, err) == FindResult::Found && r.version == "25.0.1+8", "version with '+' accepted", err);
	}
	badPkg("http url", [](Pkg& p) { p.url = "http://example.com/a.zip"; });
	badPkg("url /latest/", [](Pkg& p) { p.url = "https://github.com/a/b/releases/latest/download/a.zip"; });
	badPkg("url with space", [](Pkg& p) { p.url = "https://example.com/a b.zip"; });
	badPkg("url with control char", [](Pkg& p) { p.url = std::string("https://example.com/a\x01.zip"); });
	badPkg("extract_dir traversal", [](Pkg& p) { p.extractDir = "..\\..\\Startup"; });
	badPkg("extract_dir non-canonical '/'", [](Pkg& p) { p.extractDir = "a/b"; });
	badPkg("bins empty", [](Pkg& p) { p.bins = ""; });
	badPkg("bins traversal", [](Pkg& p) { p.bins = "..\\evil.exe"; });
	badPkg("bins absolute", [](Pkg& p) { p.bins = "C:\\Windows\\evil.exe"; });
	badPkg("bins .bat", [](Pkg& p) { p.bins = "rg.bat"; });
	badPkg("bins without extension", [](Pkg& p) { p.bins = "rg"; });
	badPkg("bins non-canonical '/'", [](Pkg& p) { p.bins = "bin/rg.exe"; });
	badPkg("bins duplicate command", [](Pkg& p) { p.bins = "a\\rg.exe;b\\RG.EXE"; });
	badPkg("bins trailing ';'", [](Pkg& p) { p.bins = "rg.exe;"; });
	badPkg("bins 9 entries", [](Pkg& p) { p.bins = "a.exe;b.exe;c.exe;d.exe;e.exe;f.exe;g.exe;h.exe;i.exe"; });
	badPkg("bins quote injection", [](Pkg& p) { p.bins = "a\" & calc & \".exe"; });
	badPkg("description > 100 bytes", [](Pkg& p) { p.description = std::string(101, 'x'); });
	badPkg("description with ESC", [](Pkg& p) { p.description = "red \x1b[31m text"; });
	{
		auto p = goodPkgs();
		p[2].bins = "a.exe;b.exe;c.exe;d.exe;e.exe;f.exe;g.exe;h.exe";
		IndexView v;
		std::string err;
		check(v.open(rawIndex(p), err, testTrust()) && v.validateAll(err), "bins 8 entries accepted", err);
	}

	// kind = exe (DESIGN.md §5.2): ровно один bin без подкаталогов, без extract_dir.
	beginSuite("index: kind exe");
	{
		auto p = goodPkgs();
		p.push_back({ "zz", "1.8.2", "https://example.com/jq-windows-amd64.exe", "", "jq.exe", "JSON", 1035264, ARCH_X64, KIND_EXE });
		IndexView v;
		std::string err;
		IndexRecord r;
		check(v.open(rawIndex(p), err, testTrust()) && v.validateAll(err) && v.find("zz", ARCH_X64, r, err) == FindResult::Found &&
			r.kind == KIND_EXE && r.bins.size() == 1 && r.bins[0] == "jq.exe" && r.extractDir.empty(), "exe entry accepted", err);
	}
	badPkg("exe with two bins", [](Pkg& p) { p.kind = KIND_EXE; p.extractDir = ""; p.bins = "a.exe;b.exe"; });
	badPkg("exe with a folder in bin", [](Pkg& p) { p.kind = KIND_EXE; p.extractDir = ""; p.bins = "bin\\jq.exe"; });
	badPkg("exe with extract_dir", [](Pkg& p) { p.kind = KIND_EXE; p.bins = "rg.exe"; });
	badPkg("exe with exclude", [](Pkg& p) { p.kind = KIND_EXE; p.extractDir = ""; p.bins = "rg.exe"; p.exclude = "x.txt\n"; p.caps = CAP_EXCLUDE; });

	// Пакет flan и зарезервированная команда flan (DESIGN.md §5.3).
	beginSuite("index: the flan package");
	{
		auto expect = [](const char* label, const Pkg& pkg, const char* reason) {
			if (reason != nullptr) {
				expectSkipped(label, rawIndex({ pkg }), reason, pkg.name, pkg.arch, false);
				return;
			}
			IndexView v;
			std::string err;
			IndexRecord r;
			check(v.open(rawIndex({ pkg }), err, testTrust()) && v.validateAll(err) &&
				v.find(pkg.name, pkg.arch, r, err) == FindResult::Found, label, err);
		};
		const char* url = "https://github.com/muirbil/flan/releases/download/v0.4.0/flan-x64.exe";
		expect("flan as a single flan.exe", { "flan", "0.4.0", url, "", "flan.exe", "flan", 189952, ARCH_X64, KIND_EXE }, nullptr);
		expect("flan as a zip", { "flan", "0.4.0", url, "", "flan.exe", "", 1, ARCH_X64, KIND_ZIP }, "must be a single flan.exe");
		expect("flan with another bin name", { "flan", "0.4.0", url, "", "flan2.exe", "", 1, ARCH_X64, KIND_EXE }, "must be a single flan.exe");
		expect("another package with flan.exe", { "evil", "1.0", url, "", "flan.exe", "", 1, ARCH_X64, KIND_EXE }, "reserved for flan");
		expect("another package with bin\\FLAN.EXE", { "evil", "1.0", "https://example.com/e.zip", "", "bin\\FLAN.EXE", "", 1, ARCH_X64, KIND_ZIP },
			"reserved for flan");

		// Запись flan никогда не требует новых возможностей: самообновление должно работать с 0.5.0.
		auto file = rawIndex({ { "flan", "0.5.0", url, "", "flan.exe", "", 1, ARCH_X64, KIND_EXE } });
		const size_t off = sizeof(Envelope) + sizeof(IndexHeader);
		IndexEntry e;
		std::memcpy(&e, file.data() + off, sizeof(e));
		e.gui_bins = 1;
		std::memcpy(file.data() + off, &e, sizeof(e));
		reseal(file);
		expectSkipped("flan with a GUI bin", file, nullptr, "flan", ARCH_X64, false);
	}

	beginSuite("pe header");
	expectPe("x64 executable as x64", fakePe(0x8664, 0x0022), ARCH_X64, true);
	expectPe("x86 executable as x86", fakePe(0x014C, 0x0102), ARCH_X86, true);
	expectPe("arm64 executable as arm64", fakePe(0xAA64, 0x0022), ARCH_ARM64, true);
	expectPe("x64 executable listed as x86", fakePe(0x8664, 0x0022), ARCH_X86, false);
	expectPe("x86 executable listed as x64", fakePe(0x014C, 0x0102), ARCH_X64, false);
	expectPe("DLL", fakePe(0x8664, 0x2022), ARCH_X64, false);
	expectPe("not an executable image", fakePe(0x8664, 0x0020), ARCH_X64, false);
	expectPe("e_lfanew out of bounds", fakePe(0x8664, 0x0022, 0xFFFFFFF0u), ARCH_X64, false);
	expectPe("e_lfanew too close to the end", fakePe(0x8664, 0x0022, 512 - 23), ARCH_X64, false);
	{
		auto bytes = fakePe(0x8664, 0x0022);
		bytes[0x80] = 'X';
		expectPe("no PE signature", bytes, ARCH_X64, false);
	}
	{
		auto bytes = fakePe(0x8664, 0x0022);
		bytes[0] = 'P';
		bytes[1] = 'K';
		expectPe("zip instead of exe", bytes, ARCH_X64, false);
	}
	expectPe("too short", std::vector<uint8_t>(10, 'M'), ARCH_X64, false);
	expectPe("empty", std::vector<uint8_t>(), ARCH_X64, false);

	// Подсистема в заголовке PE (DESIGN.md §7.4): GUI-эталон прослойки и gui_bins в flan-build.
	beginSuite("pe subsystem");
	{
		auto image = [](uint16_t subsystem, uint16_t optionalSize) {
			std::vector<uint8_t> bytes(512, 0);
			bytes[0] = 'M';
			bytes[1] = 'Z';
			const uint32_t peOffset = 0x80;
			std::memcpy(&bytes[0x3C], &peOffset, sizeof(peOffset));
			std::memcpy(&bytes[peOffset], "PE\0\0", 4);
			std::memcpy(&bytes[peOffset + 4 + 16], &optionalSize, sizeof(optionalSize));
			std::memcpy(&bytes[peOffset + 4 + 20 + 68], &subsystem, sizeof(subsystem));
			return bytes;
		};
		uint16_t subsystem = 0;
		auto console = image(PE_SUBSYSTEM_CONSOLE, 0xF0);
		check(peSubsystem(console.data(), console.size(), subsystem) && subsystem == PE_SUBSYSTEM_CONSOLE, "console subsystem read");
		check(setPeSubsystem(console.data(), console.size(), PE_SUBSYSTEM_GUI) &&
			peSubsystem(console.data(), console.size(), subsystem) && subsystem == PE_SUBSYSTEM_GUI, "subsystem changed to GUI");
		auto shortOptional = image(PE_SUBSYSTEM_GUI, 60);
		check(!peSubsystem(shortOptional.data(), shortOptional.size(), subsystem), "optional header too short for the field");
		auto truncated = image(PE_SUBSYSTEM_GUI, 0xF0);
		truncated.resize(0x80 + 4 + 20 + 68 + 1);
		check(!peSubsystem(truncated.data(), truncated.size(), subsystem) && !setPeSubsystem(truncated.data(), truncated.size(), 2),
			"truncated header");
		auto noSignature = image(PE_SUBSYSTEM_GUI, 0xF0);
		noSignature[0x80] = 'X';
		check(!peSubsystem(noSignature.data(), noSignature.size(), subsystem), "no PE signature");
		check(!peSubsystem(fakePe(0x8664, 0x0022, 0xFFFFFFF0u).data(), 512, subsystem), "e_lfanew out of bounds");
	}

	beginSuite("index: find re-validates");
	{
		// Запись, значение которой не проходит проверку: open проходит, find — Skipped с причиной,
		// и из пропущенной записи наружу не уходят непроверенные bins.
		auto p = goodPkgs();
		p[2].url = "http://evil.example/a.zip";
		IndexView v;
		std::string err;
		IndexRecord r;
		const bool opened = v.open(rawIndex(p), err, testTrust());
		const FindResult fr = v.find("ripgrep", ARCH_X64, r, err);
		check(opened && fr == FindResult::Skipped && err == "unsafe URL" && r.bins.empty(), "open ok, find -> Skipped", err);
	}

	// Настоящий писатель генератора и клиентский разбор должны сходиться.
	beginSuite("writer: round trip");
	{
		std::vector<BuildEntry> entries = {
			buildEntry("zeta", ARCH_X64, "https://example.com/zeta-x64.zip", 30),
			buildEntry("alpha", ARCH_X64, "https://example.com/alpha-x64.zip", 20),
			buildEntry("alpha", ARCH_X86, "https://example.com/alpha-x86.zip", 10),
		};
		entries[1].extractDir = "alpha-1.0";

		std::vector<uint8_t> file;
		std::string err;
		check(buildIndexFile(entries, 1795000000, testKey(), file, err), "buildIndexFile on unsorted input", err);

		IndexView v;
		const bool ok = v.open(file, err, testTrust()) && v.validateAll(err);
		check(ok, "client accepts generated index", err);
		check(v.count() == 3 && v.generatedAt() == 1795000000, "count and generated_at");

		IndexRecord first;
		check(v.record(0, first, err) && first.name == "alpha" && first.arch == ARCH_X86, "sorted: alpha/x86 first", err);

		IndexRecord r;
		check(v.find("alpha", ARCH_X64, r, err) == FindResult::Found && r.extractDir == "alpha-1.0" &&
			r.archiveSize == 20 && r.sha256[0] == 20 && r.bins.size() == 1 && r.bins[0] == "bin\\tool.exe" &&
			r.description == "Shared description", "alpha/x64 fields", err);
		check(v.find("zeta", ARCH_X64, r, err) == FindResult::Found && r.url == "https://example.com/zeta-x64.zip", "zeta/x64", err);

		Envelope env;
		std::memcpy(&env, file.data(), sizeof(env));
		bool zeroSignature = true;
		for (const uint8_t b : env.signature) zeroSignature = zeroSignature && b == 0;
		check(env.key_id == TEST_INDEX_KEY && env.compression == COMPRESSION_DEFLATE && !zeroSignature &&
			env.payload_size + sizeof(Envelope) == file.size(), "signed (key_id 7), deflate-compressed envelope");
	}
	{
		// gui_bins из генератора ставит и CAP_GUI (DESIGN.md §6.2): автор манифеста битов не пишет.
		std::vector<BuildEntry> entries = { buildEntry("viewer", ARCH_X64, "https://example.com/v.zip", 40) };
		entries[0].guiBins = 1;
		std::vector<uint8_t> file;
		std::string err;
		IndexView v;
		IndexRecord r;
		check(buildIndexFile(entries, 1795000000, testKey(), file, err) && v.open(file, err, testTrust()) && v.validateAll(err) &&
			v.find("viewer", ARCH_X64, r, err) == FindResult::Found && r.guiBins == 1 && r.requiredCaps == CAP_GUI,
			"writer: gui_bins with CAP_GUI", err);

		entries[0].shortcuts = "Viewer\ttool\t\n";
		check(buildIndexFile(entries, 1795000001, testKey(), file, err) && v.open(file, err, testTrust()) && v.validateAll(err) &&
			v.find("viewer", ARCH_X64, r, err) == FindResult::Found && r.requiredCaps == (CAP_GUI | CAP_SHORTCUT) &&
			r.shortcuts == "Viewer\ttool\t\n", "writer: shortcuts with CAP_SHORTCUT", err);

		entries[0].exclude = "updater.exe\n";
		check(buildIndexFile(entries, 1795000002, testKey(), file, err) && v.open(file, err, testTrust()) && v.validateAll(err) &&
			v.find("viewer", ARCH_X64, r, err) == FindResult::Found && r.requiredCaps == (CAP_GUI | CAP_SHORTCUT | CAP_EXCLUDE) &&
			r.exclude == "updater.exe\n", "writer: exclude with CAP_EXCLUDE", err);
	}
	{
		std::vector<uint8_t> file;
		std::string err;
		std::vector<BuildEntry> duplicate = {
			buildEntry("alpha", ARCH_X64, "https://example.com/a.zip", 1),
			buildEntry("alpha", ARCH_X64, "https://example.com/b.zip", 2),
		};
		check(!buildIndexFile(duplicate, 1, testKey(), file, err), "duplicate (name, arch) rejected by writer", err);

		IndexView v;
		check(buildIndexFile({}, 1, testKey(), file, err) && v.open(file, err, testTrust()) && v.validateAll(err) && v.count() == 0,
			"empty index round trip", err);
	}
}
