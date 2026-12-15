// SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

// SPDX-FileCopyrightText: Copyright 2018 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <tuple>
#include <vector>

#include "core/crypto/aes_util.h"
#include "core/crypto/key_manager.h"
#include "yuzu_common/fs/file.h"
#include "yuzu_common/fs/fs.h"
#include "yuzu_common/fs/path_util.h"
#include "yuzu_common/hex_util.h"
#include "yuzu_common/logging/log.h"
#include "yuzu_common/string_util.h"
#include "yuzu_common/yuzu_assert.h"

namespace Core::Crypto {
namespace {

constexpr std::array<std::pair<std::string_view, KeyIndex<S128KeyType>>, 30> s128_file_id{{
    {"eticket_rsa_kek", {S128KeyType::ETicketRSAKek, 0, 0}},
    {"eticket_rsa_kek_source", {S128KeyType::Source, u64(SourceKeyType::ETicketKek), 0}},
    {"eticket_rsa_kekek_source", {S128KeyType::Source, u64(SourceKeyType::ETicketKekek), 0}},
    {"rsa_kek_mask_0", {S128KeyType::RSAKek, u64(RSAKekType::Mask0), 0}},
    {"rsa_kek_seed_3", {S128KeyType::RSAKek, u64(RSAKekType::Seed3), 0}},
    {"rsa_oaep_kek_generation_source",
     {S128KeyType::Source, u64(SourceKeyType::RSAOaepKekGeneration), 0}},
    {"sd_card_kek_source", {S128KeyType::Source, u64(SourceKeyType::SDKek), 0}},
    {"aes_kek_generation_source", {S128KeyType::Source, u64(SourceKeyType::AESKekGeneration), 0}},
    {"aes_key_generation_source", {S128KeyType::Source, u64(SourceKeyType::AESKeyGeneration), 0}},
    {"package2_key_source", {S128KeyType::Source, u64(SourceKeyType::Package2), 0}},
    {"master_key_source", {S128KeyType::Source, u64(SourceKeyType::Master), 0}},
    {"header_kek_source", {S128KeyType::Source, u64(SourceKeyType::HeaderKek), 0}},
    {"key_area_key_application_source",
     {S128KeyType::Source, u64(SourceKeyType::KeyAreaKey), u64(KeyAreaKeyType::Application)}},
    {"key_area_key_ocean_source",
     {S128KeyType::Source, u64(SourceKeyType::KeyAreaKey), u64(KeyAreaKeyType::Ocean)}},
    {"key_area_key_system_source",
     {S128KeyType::Source, u64(SourceKeyType::KeyAreaKey), u64(KeyAreaKeyType::System)}},
    {"titlekek_source", {S128KeyType::Source, u64(SourceKeyType::Titlekek), 0}},
    {"keyblob_mac_key_source", {S128KeyType::Source, u64(SourceKeyType::KeyblobMAC), 0}},
    {"tsec_key", {S128KeyType::TSEC, 0, 0}},
    {"secure_boot_key", {S128KeyType::SecureBoot, 0, 0}},
    {"sd_seed", {S128KeyType::SDSeed, 0, 0}},
    {"bis_key_0_crypt", {S128KeyType::BIS, 0, u64(BISKeyType::Crypto)}},
    {"bis_key_0_tweak", {S128KeyType::BIS, 0, u64(BISKeyType::Tweak)}},
    {"bis_key_1_crypt", {S128KeyType::BIS, 1, u64(BISKeyType::Crypto)}},
    {"bis_key_1_tweak", {S128KeyType::BIS, 1, u64(BISKeyType::Tweak)}},
    {"bis_key_2_crypt", {S128KeyType::BIS, 2, u64(BISKeyType::Crypto)}},
    {"bis_key_2_tweak", {S128KeyType::BIS, 2, u64(BISKeyType::Tweak)}},
    {"bis_key_3_crypt", {S128KeyType::BIS, 3, u64(BISKeyType::Crypto)}},
    {"bis_key_3_tweak", {S128KeyType::BIS, 3, u64(BISKeyType::Tweak)}},
    {"header_kek", {S128KeyType::HeaderKek, 0, 0}},
    {"sd_card_kek", {S128KeyType::SDKek, 0, 0}},
}};

auto Find128ByName(std::string_view name) {
    return std::find_if(s128_file_id.begin(), s128_file_id.end(),
                        [&name](const auto& pair) { return pair.first == name; });
}

constexpr std::array<std::pair<std::string_view, KeyIndex<S256KeyType>>, 6> s256_file_id{{
    {"header_key", {S256KeyType::Header, 0, 0}},
    {"sd_card_save_key_source", {S256KeyType::SDKeySource, u64(SDKeyType::Save), 0}},
    {"sd_card_nca_key_source", {S256KeyType::SDKeySource, u64(SDKeyType::NCA), 0}},
    {"header_key_source", {S256KeyType::HeaderSource, 0, 0}},
    {"sd_card_save_key", {S256KeyType::SDKey, u64(SDKeyType::Save), 0}},
    {"sd_card_nca_key", {S256KeyType::SDKey, u64(SDKeyType::NCA), 0}},
}};

auto Find256ByName(std::string_view name) {
    return std::find_if(s256_file_id.begin(), s256_file_id.end(),
                        [&name](const auto& pair) { return pair.first == name; });
}

using KeyArray = std::array<std::pair<std::pair<S128KeyType, u64>, std::string_view>, 7>;
constexpr KeyArray KEYS_VARIABLE_LENGTH{{
    {{S128KeyType::Master, 0}, "master_key_"},
    {{S128KeyType::Package1, 0}, "package1_key_"},
    {{S128KeyType::Package2, 0}, "package2_key_"},
    {{S128KeyType::Titlekek, 0}, "titlekek_"},
    {{S128KeyType::Source, u64(SourceKeyType::Keyblob)}, "keyblob_key_source_"},
    {{S128KeyType::Keyblob, 0}, "keyblob_key_"},
    {{S128KeyType::KeyblobMAC, 0}, "keyblob_mac_key_"},
}};

template <std::size_t Size>
bool IsAllZeroArray(const std::array<u8, Size>& array) {
    return std::all_of(array.begin(), array.end(), [](const auto& elem) { return elem == 0; });
}

bool ValidCryptoRevisionString(std::string_view base, size_t begin, size_t length) {
    if (base.size() < begin + length)
        return false;
    return std::all_of(base.begin() + begin, base.begin() + begin + length,
                       [](u8 c) { return std::isxdigit(c); });
}

} // Anonymous namespace

u64 GetSignatureTypeDataSize(SignatureType type) {
    switch (type) {
    case SignatureType::RSA_4096_SHA1:
    case SignatureType::RSA_4096_SHA256:
        return 0x200;
    case SignatureType::RSA_2048_SHA1:
    case SignatureType::RSA_2048_SHA256:
        return 0x100;
    case SignatureType::ECDSA_SHA1:
    case SignatureType::ECDSA_SHA256:
        return 0x3C;
    }
    UNREACHABLE();
}

u64 GetSignatureTypePaddingSize(SignatureType type) {
    switch (type) {
    case SignatureType::RSA_4096_SHA1:
    case SignatureType::RSA_4096_SHA256:
    case SignatureType::RSA_2048_SHA1:
    case SignatureType::RSA_2048_SHA256:
        return 0x3C;
    case SignatureType::ECDSA_SHA1:
    case SignatureType::ECDSA_SHA256:
        return 0x40;
    }
    UNREACHABLE();
}

bool Ticket::IsValid() const {
    return !std::holds_alternative<std::monostate>(data);
}

SignatureType Ticket::GetSignatureType() const {
    if (const auto* ticket = std::get_if<RSA4096Ticket>(&data))
        return ticket->sig_type;
    if (const auto* ticket = std::get_if<RSA2048Ticket>(&data))
        return ticket->sig_type;
    if (const auto* ticket = std::get_if<ECDSATicket>(&data))
        return ticket->sig_type;
    UNREACHABLE();
}

TicketData& Ticket::GetData() {
    if (auto* ticket = std::get_if<RSA4096Ticket>(&data))
        return ticket->data;
    if (auto* ticket = std::get_if<RSA2048Ticket>(&data))
        return ticket->data;
    if (auto* ticket = std::get_if<ECDSATicket>(&data))
        return ticket->data;
    UNREACHABLE();
}

const TicketData& Ticket::GetData() const {
    if (const auto* ticket = std::get_if<RSA4096Ticket>(&data))
        return ticket->data;
    if (const auto* ticket = std::get_if<RSA2048Ticket>(&data))
        return ticket->data;
    if (const auto* ticket = std::get_if<ECDSATicket>(&data))
        return ticket->data;
    UNREACHABLE();
}

u64 Ticket::GetSize() const {
    if (std::holds_alternative<RSA4096Ticket>(data))
        return sizeof(RSA4096Ticket);
    if (std::holds_alternative<RSA2048Ticket>(data))
        return sizeof(RSA2048Ticket);
    if (std::holds_alternative<ECDSATicket>(data))
        return sizeof(ECDSATicket);
    UNREACHABLE();
}

Ticket Ticket::SynthesizeCommon(Key128 title_key, const std::array<u8, 0x10>& rights_id) {
    RSA2048Ticket ticket{};
    ticket.sig_type = SignatureType::RSA_2048_SHA256;
    std::memcpy(ticket.data.issuer.data(), "Root-CA00000003-XS00000020", 26);
    ticket.data.title_key_common = title_key;
    ticket.data.type = TitleKeyType::Common;
    ticket.data.rights_id = rights_id;
    return Ticket{ticket};
}

Ticket Ticket::Read(const FileSys::VirtualFile& file) {
    if (file == nullptr) {
        return Ticket{std::monostate()};
    }
    std::array<u8, sizeof(RSA4096Ticket)> raw_data{};
    const auto read_size = file->Read(raw_data.data(), raw_data.size(), 0);
    if (read_size < sizeof(SignatureType)) {
        LOG_WARNING(Loader, "Attempted to read ticket file with invalid size {}.", read_size);
        return Ticket{std::monostate()};
    }
    return Read(std::span<const u8>{raw_data});
}

Ticket Ticket::Read(std::span<const u8> raw_data) {
    SignatureType sig_type{};
    if (raw_data.size() < sizeof(SignatureType)) {
        LOG_WARNING(Loader, "Attempted to parse ticket buffer with invalid size {}.",
                    raw_data.size());
        return Ticket{std::monostate()};
    }
    std::memcpy(&sig_type, raw_data.data(), sizeof(sig_type));

    switch (sig_type) {
    case SignatureType::RSA_4096_SHA1:
    case SignatureType::RSA_4096_SHA256: {
        RSA4096Ticket ticket{};
        std::memcpy(&ticket, raw_data.data(), (std::min)(raw_data.size(), sizeof(ticket)));
        return Ticket{ticket};
    }
    case SignatureType::RSA_2048_SHA1:
    case SignatureType::RSA_2048_SHA256: {
        RSA2048Ticket ticket{};
        std::memcpy(&ticket, raw_data.data(), (std::min)(raw_data.size(), sizeof(ticket)));
        return Ticket{ticket};
    }
    case SignatureType::ECDSA_SHA1:
    case SignatureType::ECDSA_SHA256: {
        ECDSATicket ticket{};
        std::memcpy(&ticket, raw_data.data(), (std::min)(raw_data.size(), sizeof(ticket)));
        return Ticket{ticket};
    }
    default:
        LOG_WARNING(Loader, "Attempted to parse ticket buffer with invalid type {}.",
                    static_cast<u32>(sig_type));
        return Ticket{std::monostate()};
    }
}

Key128 GenerateKeyEncryptionKey(Key128 source, Key128 master, Key128 kek_seed, Key128 key_seed) {
    Key128 out{};
    AESCipher<Key128> cipher1(master, Mode::ECB);
    cipher1.Transcode(kek_seed.data(), kek_seed.size(), out.data(), Op::Decrypt);
    AESCipher<Key128> cipher2(out, Mode::ECB);
    cipher2.Transcode(source.data(), source.size(), out.data(), Op::Decrypt);
    if (key_seed != Key128{}) {
        AESCipher<Key128> cipher3(out, Mode::ECB);
        cipher3.Transcode(key_seed.data(), key_seed.size(), out.data(), Op::Decrypt);
    }
    return out;
}

void KeyManager::DeriveGeneralPurposeKeys(std::size_t crypto_revision) {
    const auto kek_generation_source =
        GetKey(S128KeyType::Source, u64(SourceKeyType::AESKekGeneration));
    const auto key_generation_source =
        GetKey(S128KeyType::Source, u64(SourceKeyType::AESKeyGeneration));
    if (HasKey(S128KeyType::Master, crypto_revision)) {
        for (auto kak_type :
             {KeyAreaKeyType::Application, KeyAreaKeyType::Ocean, KeyAreaKeyType::System}) {
            if (HasKey(S128KeyType::Source, u64(SourceKeyType::KeyAreaKey), u64(kak_type))) {
                const auto source =
                    GetKey(S128KeyType::Source, u64(SourceKeyType::KeyAreaKey), u64(kak_type));
                const auto kek = GenerateKeyEncryptionKey(
                    source, GetKey(S128KeyType::Master, crypto_revision), kek_generation_source,
                    key_generation_source);
                SetKey(S128KeyType::KeyArea, kek, crypto_revision, u64(kak_type));
            }
        }
        AESCipher<Key128> master_cipher(GetKey(S128KeyType::Master, crypto_revision), Mode::ECB);
        for (auto key_type : {SourceKeyType::Titlekek, SourceKeyType::Package2}) {
            if (HasKey(S128KeyType::Source, u64(key_type))) {
                Key128 key{};
                master_cipher.Transcode(GetKey(S128KeyType::Source, u64(key_type)).data(),
                                        key.size(), key.data(), Op::Decrypt);
                SetKey(key_type == SourceKeyType::Titlekek ? S128KeyType::Titlekek
                                                           : S128KeyType::Package2,
                       key, crypto_revision);
            }
        }
    }
}

std::optional<Key128> DeriveSDSeed() {
    const auto system_save_43_path =
        Common::FS::GetYuzuPath(Common::FS::YuzuPath::NANDDir) / "system/save/8000000000000043";
    const Common::FS::IOFile save_43{system_save_43_path, Common::FS::FileAccessMode::Read,
                                     Common::FS::FileType::BinaryFile};
    if (save_43.IsOpen()) {
        const auto sd_private_path =
            Common::FS::GetYuzuPath(Common::FS::YuzuPath::SDMCDir) / "Nintendo/Contents/private";
        const Common::FS::IOFile sd_private{sd_private_path, Common::FS::FileAccessMode::Read,
                                            Common::FS::FileType::BinaryFile};
        if (sd_private.IsOpen()) {
            std::array<u8, 0x10> private_seed{};
            if (sd_private.Read(private_seed) == private_seed.size()) {
                std::array<u8, 0x10> buffer{};
                s64 offset = 0;
                for (; offset + 0x10 < s64(save_43.GetSize()); ++offset) {
                    if (!save_43.Seek(offset)) {
                        return std::nullopt;
                    }

                    if (save_43.Read(buffer) != buffer.size()) {
                        return std::nullopt;
                    }

                    if (buffer == private_seed) {
                        break;
                    }
                }
                if (save_43.Seek(offset + 0x10)) {
                    Key128 seed{};
                    if (save_43.Read(seed) == seed.size()) {
                        return seed;
                    }
                }
            }
        }
    }
    return std::nullopt;
}

LoaderResultStatus DeriveSDKeys(std::array<Key256, 2>& sd_keys, KeyManager& keys) {
    if (!keys.HasKey(S128KeyType::Source, u64(SourceKeyType::SDKek))) {
        return LoaderResultStatus::ErrorMissingSDKEKSource;
    }
    if (!keys.HasKey(S128KeyType::Source, u64(SourceKeyType::AESKekGeneration))) {
        return LoaderResultStatus::ErrorMissingAESKEKGenerationSource;
    }
    if (!keys.HasKey(S128KeyType::Source, u64(SourceKeyType::AESKeyGeneration))) {
        return LoaderResultStatus::ErrorMissingAESKeyGenerationSource;
    }

    const auto sd_kek_source = keys.GetKey(S128KeyType::Source, u64(SourceKeyType::SDKek));
    const auto aes_kek_gen = keys.GetKey(S128KeyType::Source, u64(SourceKeyType::AESKekGeneration));
    const auto aes_key_gen = keys.GetKey(S128KeyType::Source, u64(SourceKeyType::AESKeyGeneration));
    const auto master_00 = keys.GetKey(S128KeyType::Master);
    const auto sd_kek =
        GenerateKeyEncryptionKey(sd_kek_source, master_00, aes_kek_gen, aes_key_gen);
    keys.SetKey(S128KeyType::SDKek, sd_kek);

    if (!keys.HasKey(S128KeyType::SDSeed)) {
        return LoaderResultStatus::ErrorMissingSDSeed;
    }
    const auto sd_seed = keys.GetKey(S128KeyType::SDSeed);

    if (!keys.HasKey(S256KeyType::SDKeySource, u64(SDKeyType::Save))) {
        return LoaderResultStatus::ErrorMissingSDSaveKeySource;
    }
    if (!keys.HasKey(S256KeyType::SDKeySource, u64(SDKeyType::NCA))) {
        return LoaderResultStatus::ErrorMissingSDNCAKeySource;
    }

    std::array<Key256, 2> sd_key_sources{
        keys.GetKey(S256KeyType::SDKeySource, u64(SDKeyType::Save)),
        keys.GetKey(S256KeyType::SDKeySource, u64(SDKeyType::NCA)),
    };

    for (auto& source : sd_key_sources) {
        for (std::size_t i = 0; i < source.size(); ++i) {
            source[i] = static_cast<u8>(source[i] ^ sd_seed[i & 0xF]);
        }
    }

    AESCipher<Key128> cipher(sd_kek, Mode::ECB);
    std::transform(sd_key_sources.begin(), sd_key_sources.end(), sd_keys.begin(),
                   sd_key_sources.begin(), [&cipher](const Key256& source, Key256& out) {
                       cipher.Transcode(source.data(), source.size(), out.data(), Op::Decrypt);
                       return source;
                   });

    keys.SetKey(S256KeyType::SDKey, sd_keys[0], u64(SDKeyType::Save));
    keys.SetKey(S256KeyType::SDKey, sd_keys[1], u64(SDKeyType::NCA));
    return LoaderResultStatus::Success;
}

std::optional<Key128> KeyManager::ParseTicketTitleKey(const Ticket& ticket) {
    if (!ticket.IsValid()) {
        LOG_WARNING(Loader, "Attempted to parse title key of invalid ticket.");
        return std::nullopt;
    }

    if (ticket.GetData().rights_id == Key128{}) {
        LOG_WARNING(Loader, "Attempted to parse title key of ticket with no rights ID.");
        return std::nullopt;
    }

    const auto issuer = ticket.GetData().issuer;
    if (IsAllZeroArray(issuer)) {
        LOG_WARNING(Loader, "Attempted to parse title key of ticket with invalid issuer.");
        return std::nullopt;
    }

    if (issuer[0] != 'R' || issuer[1] != 'o' || issuer[2] != 'o' || issuer[3] != 't') {
        LOG_WARNING(Loader, "Parsing ticket with non-standard certificate authority.");
    }

    if (ticket.GetData().type == TitleKeyType::Common) {
        return ticket.GetData().title_key_common;
    }

    LOG_WARNING(Loader, "Personalized ticket decryption is not supported without ETicket RSA keypair.");
    return std::nullopt;
}

KeyManager::KeyManager() {
    ReloadKeys();
}

void KeyManager::ReloadKeys() {
    const auto keys_dir = Common::FS::GetYuzuPath(Common::FS::YuzuPath::KeysDir);
    if (!Common::FS::CreateDir(keys_dir))
        LOG_ERROR(Loader, "Failed to create the keys directory.");
    dev_mode = false;

    std::vector<std::filesystem::path> candidate_dirs;
#ifdef _WIN32
    candidate_dirs.push_back(Common::FS::GetAppDataRoamingDirectory() / "eden" / "keys");
#else
    candidate_dirs.push_back(Common::FS::GetDataDirectory("XDG_DATA_HOME") / "eden" / "keys");
#endif
    candidate_dirs.push_back(Common::FS::GetExeDirectory() / "keys");
    candidate_dirs.push_back(keys_dir);

    for (const auto& dir : candidate_dirs) {
        if (!Common::FS::IsDir(dir)) {
            continue;
        }
        LoadFromFile(dir / "prod.keys_autogenerated", false);
        LoadFromFile(dir / "prod.keys", false);
        LoadFromFile(dir / "title.keys_autogenerated", true);
        LoadFromFile(dir / "title.keys", true);
        LoadFromFile(dir / "console.keys_autogenerated", false);
        LoadFromFile(dir / "console.keys", false);
    }

    // Derive any missing general-purpose keys if master_key_* and sources are present
    for (std::size_t rev = 0; rev < 0x20; ++rev) {
        if (HasKey(S128KeyType::Master, rev)) {
            DeriveGeneralPurposeKeys(rev);
        }
    }

    if (!HasKey(S256KeyType::Header) && HasKey(S128KeyType::Master, 0) &&
        HasKey(S128KeyType::Source, u64(SourceKeyType::HeaderKek)) &&
        HasKey(S256KeyType::HeaderSource) &&
        HasKey(S128KeyType::Source, u64(SourceKeyType::AESKekGeneration)) &&
        HasKey(S128KeyType::Source, u64(SourceKeyType::AESKeyGeneration))) {
        const auto header_kek = GenerateKeyEncryptionKey(
            GetKey(S128KeyType::Source, u64(SourceKeyType::HeaderKek)),
            GetKey(S128KeyType::Master, 0),
            GetKey(S128KeyType::Source, u64(SourceKeyType::AESKekGeneration)),
            GetKey(S128KeyType::Source, u64(SourceKeyType::AESKeyGeneration)));
        SetKey(S128KeyType::HeaderKek, header_kek);
        const auto header_source = GetKey(S256KeyType::HeaderSource);
        Key256 header_key{};
        AESCipher<Key128> header_cipher(header_kek, Mode::ECB);
        header_cipher.Transcode(header_source.data(), header_source.size(), header_key.data(),
                                Op::Decrypt);
        SetKey(S256KeyType::Header, header_key);
    }
}

void KeyManager::LoadFromFile(const std::filesystem::path& file_path, bool is_title_keys) {
    if (!Common::FS::Exists(file_path)) {
        return;
    }

    std::ifstream file;
    Common::FS::OpenFileStream(file, file_path, std::ios_base::in);

    if (file.is_open()) {
        std::string line;
        while (std::getline(file, line)) {
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }

            std::vector<std::string> out;
            std::stringstream stream(line);
            std::string item;
            while (std::getline(stream, item, '=')) {
                out.push_back(std::move(item));
            }

            if (out.size() != 2) {
                continue;
            }

            out[0].erase(std::remove(out[0].begin(), out[0].end(), ' '), out[0].end());
            out[1].erase(std::remove(out[1].begin(), out[1].end(), ' '), out[1].end());

            if (out[0].compare(0, 1, "#") == 0) {
                continue;
            }

            if (is_title_keys) {
                auto rights_id_raw = Common::HexStringToArray<16>(out[0]);
                u128 rights_id{};
                std::memcpy(rights_id.data(), rights_id_raw.data(), rights_id_raw.size());
                Key128 key = Common::HexStringToArray<16>(out[1]);
                s128_keys[{S128KeyType::Titlekey, rights_id[1], rights_id[0]}] = key;
            } else {
                out[0] = Common::ToLower(out[0]);
                if (const auto iter128 = Find128ByName(out[0]); iter128 != s128_file_id.end()) {
                    const auto& index = iter128->second;
                    const Key128 key = Common::HexStringToArray<16>(out[1]);
                    s128_keys[{index.type, index.field1, index.field2}] = key;
                } else if (const auto iter256 = Find256ByName(out[0]);
                           iter256 != s256_file_id.end()) {
                    const auto& index = iter256->second;
                    const Key256 key = Common::HexStringToArray<32>(out[1]);
                    s256_keys[{index.type, index.field1, index.field2}] = key;
                } else if (out[0].compare(0, 8, "keyblob_") == 0 &&
                           out[0].compare(0, 9, "keyblob_k") != 0) {
                    if (!ValidCryptoRevisionString(out[0], 8, 2)) {
                        continue;
                    }
                    const auto index = std::strtoul(out[0].substr(8, 2).c_str(), nullptr, 16);
                    if (index < keyblobs.size()) {
                        keyblobs[index] = Common::HexStringToArray<0x90>(out[1]);
                    }
                } else if (out[0].compare(0, 18, "encrypted_keyblob_") == 0) {
                    if (!ValidCryptoRevisionString(out[0], 18, 2)) {
                        continue;
                    }
                    const auto index = std::strtoul(out[0].substr(18, 2).c_str(), nullptr, 16);
                    if (index < encrypted_keyblobs.size()) {
                        encrypted_keyblobs[index] = Common::HexStringToArray<0xB0>(out[1]);
                    }
                } else {
                    for (const auto& kv : KEYS_VARIABLE_LENGTH) {
                        if (!ValidCryptoRevisionString(out[0], kv.second.size(), 2)) {
                            continue;
                        }
                        if (out[0].compare(0, kv.second.size(), kv.second) == 0) {
                            const auto index =
                                std::strtoul(out[0].substr(kv.second.size(), 2).c_str(), nullptr, 16);
                            const auto sub = kv.first.second;
                            if (sub == 0) {
                                s128_keys[{kv.first.first, index, 0}] =
                                    Common::HexStringToArray<16>(out[1]);
                            } else {
                                s128_keys[{kv.first.first, kv.first.second, index}] =
                                    Common::HexStringToArray<16>(out[1]);
                            }
                            break;
                        }
                    }

                    constexpr std::array<const char*, 3> kak_names = {
                        "key_area_key_application_",
                        "key_area_key_ocean_",
                        "key_area_key_system_",
                    };
                    for (size_t j = 0; j < kak_names.size(); ++j) {
                        const auto& match = kak_names[j];
                        if (out[0].compare(0, std::strlen(match), match) == 0) {
                            const auto index =
                                std::strtoul(out[0].substr(std::strlen(match), 2).c_str(), nullptr,
                                             16);
                            s128_keys[{S128KeyType::KeyArea, index, j}] =
                                Common::HexStringToArray<16>(out[1]);
                        }
                    }
                }
            }
        }
    }
}

bool KeyManager::AreKeysLoaded() const {
    return !s128_keys.empty() && !s256_keys.empty();
}

bool KeyManager::HasKey(S128KeyType id, u64 field1, u64 field2) const {
    return s128_keys.find({id, field1, field2}) != s128_keys.end();
}

bool KeyManager::HasKey(S256KeyType id, u64 field1, u64 field2) const {
    return s256_keys.find({id, field1, field2}) != s256_keys.end();
}

Key128 KeyManager::GetKey(S128KeyType id, u64 field1, u64 field2) const {
    if (!HasKey(id, field1, field2)) {
        return {};
    }
    return s128_keys.at({id, field1, field2});
}

Key256 KeyManager::GetKey(S256KeyType id, u64 field1, u64 field2) const {
    if (!HasKey(id, field1, field2)) {
        return {};
    }
    return s256_keys.at({id, field1, field2});
}

Key256 KeyManager::GetBISKey(u8 partition_id) const {
    const auto crypt = GetKey(S128KeyType::BIS, partition_id, u64(BISKeyType::Crypto));
    const auto tweak = GetKey(S128KeyType::BIS, partition_id, u64(BISKeyType::Tweak));
    Key256 out{};
    std::memcpy(out.data(), crypt.data(), crypt.size());
    std::memcpy(out.data() + crypt.size(), tweak.data(), tweak.size());
    return out;
}

template <size_t Size>
void KeyManager::WriteKeyToFile(KeyCategory category, std::string_view keyname,
                                  const std::array<u8, Size>& key) {
    if (key == std::array<u8, Size>{}) {
        return;
    }
    const auto keys_dir = Common::FS::GetYuzuPath(Common::FS::YuzuPath::KeysDir);
    std::string filename = "title.keys_autogenerated";
    if (category == KeyCategory::Standard) {
        filename = dev_mode ? "dev.keys_autogenerated" : "prod.keys_autogenerated";
    } else if (category == KeyCategory::Console) {
        filename = "console.keys_autogenerated";
    }

    const auto path = keys_dir / filename;
    const bool add_info_text = !Common::FS::Exists(path);
    const Common::FS::IOFile file{path, Common::FS::FileAccessMode::Append,
                                  Common::FS::FileType::TextFile};

    if (!file.IsOpen()) {
        return;
    }

    if (add_info_text) {
        void(file.WriteString(
            "# This file is autogenerated\n"
            "# It serves to store keys that were automatically generated from the normal keys\n"));
    }

    void(file.WriteString(std::format("\n{} = {}", keyname, Common::HexToString(key))));
    LoadFromFile(path, category == KeyCategory::Title);
}

void KeyManager::SetKey(S128KeyType id, Key128 key, u64 field1, u64 field2) {
    if (s128_keys.find({id, field1, field2}) != s128_keys.end() || key == Key128{}) {
        return;
    }
    if (id == S128KeyType::Titlekey) {
        Key128 rights_id;
        std::memcpy(rights_id.data(), &field2, sizeof(u64));
        std::memcpy(rights_id.data() + sizeof(u64), &field1, sizeof(u64));
        WriteKeyToFile(KeyCategory::Title, Common::HexToString(rights_id), key);
    }

    auto category = KeyCategory::Standard;
    if (id == S128KeyType::Keyblob || id == S128KeyType::KeyblobMAC || id == S128KeyType::TSEC ||
        id == S128KeyType::SecureBoot || id == S128KeyType::SDSeed || id == S128KeyType::BIS) {
        category = KeyCategory::Console;
    }

    const auto iter2 = std::find_if(
        s128_file_id.begin(), s128_file_id.end(), [&id, &field1, &field2](const auto& elem) {
            return std::tie(elem.second.type, elem.second.field1, elem.second.field2) ==
                   std::tie(id, field1, field2);
        });
    if (iter2 != s128_file_id.end()) {
        WriteKeyToFile(category, iter2->first, key);
    }

    if (id == S128KeyType::KeyArea) {
        static constexpr std::array<const char*, 3> kak_names = {
            "key_area_key_application_{:02X}",
            "key_area_key_ocean_{:02X}",
            "key_area_key_system_{:02X}",
        };
        WriteKeyToFile(category, std::vformat(kak_names.at(field2), std::make_format_args(field1)),
                       key);
    } else if (id == S128KeyType::Master) {
        WriteKeyToFile(category, std::format("master_key_{:02X}", field1), key);
    } else if (id == S128KeyType::Package1) {
        WriteKeyToFile(category, std::format("package1_key_{:02X}", field1), key);
    } else if (id == S128KeyType::Package2) {
        WriteKeyToFile(category, std::format("package2_key_{:02X}", field1), key);
    } else if (id == S128KeyType::Titlekek) {
        WriteKeyToFile(category, std::format("titlekek_{:02X}", field1), key);
    } else if (id == S128KeyType::Keyblob) {
        WriteKeyToFile(category, std::format("keyblob_key_{:02X}", field1), key);
    } else if (id == S128KeyType::KeyblobMAC) {
        WriteKeyToFile(category, std::format("keyblob_mac_key_{:02X}", field1), key);
    } else if (id == S128KeyType::Source && field1 == u64(SourceKeyType::Keyblob)) {
        WriteKeyToFile(category, std::format("keyblob_key_source_{:02X}", field2), key);
    }

    s128_keys[{id, field1, field2}] = key;
}

void KeyManager::SetKey(S256KeyType id, Key256 key, u64 field1, u64 field2) {
    if (s256_keys.find({id, field1, field2}) != s256_keys.end() || key == Key256{}) {
        return;
    }
    const auto iter = std::find_if(
        s256_file_id.begin(), s256_file_id.end(), [&id, &field1, &field2](const auto& elem) {
            return std::tie(elem.second.type, elem.second.field1, elem.second.field2) ==
                   std::tie(id, field1, field2);
        });
    if (iter != s256_file_id.end()) {
        WriteKeyToFile(KeyCategory::Standard, iter->first, key);
    }
    s256_keys[{id, field1, field2}] = key;
}

bool KeyManager::KeyFileExists(bool title) {
    const char* filename = title ? "title.keys" : "prod.keys";
    if (Common::FS::Exists(Common::FS::GetYuzuPath(Common::FS::YuzuPath::KeysDir) / filename))
        return true;
    if (Common::FS::Exists(Common::FS::GetExeDirectory() / "keys" / filename))
        return true;
#ifdef _WIN32
    if (Common::FS::Exists(Common::FS::GetAppDataRoamingDirectory() / "eden" / "keys" / filename))
        return true;
#else
    if (Common::FS::Exists(Common::FS::GetDataDirectory("XDG_DATA_HOME") / "eden" / "keys" / filename))
        return true;
#endif
    return false;
}

void KeyManager::DeriveSDSeedLazy() {
    if (HasKey(S128KeyType::SDSeed)) {
        return;
    }

    const auto res = DeriveSDSeed();
    if (res) {
        SetKey(S128KeyType::SDSeed, *res);
    }
}

void KeyManager::SynthesizeTickets() {
    for (const auto& key : s128_keys) {
        if (key.first.type == S128KeyType::Titlekey) {
            u128 rights_id{key.first.field1, key.first.field2};
            Key128 rights_id_2;
            std::memcpy(rights_id_2.data(), rights_id.data(), rights_id_2.size());
            const auto ticket = Ticket::SynthesizeCommon(key.second, rights_id_2);
            common_tickets.insert_or_assign(rights_id, ticket);
        }
    }
}

const std::map<u128, Ticket>& KeyManager::GetCommonTickets() const {
    return common_tickets;
}

const std::map<u128, Ticket>& KeyManager::GetPersonalizedTickets() const {
    return personal_tickets;
}

bool KeyManager::AddTicket(const Ticket& ticket) {
    if (!ticket.IsValid()) {
        LOG_WARNING(Loader, "Attempted to add invalid ticket.");
        return false;
    }

    const auto& rid = ticket.GetData().rights_id;
    u128 rights_id;
    std::memcpy(rights_id.data(), rid.data(), rid.size());
    if (ticket.GetData().type == Core::Crypto::TitleKeyType::Common) {
        common_tickets[rights_id] = ticket;
    } else {
        personal_tickets[rights_id] = ticket;
    }

    if (HasKey(S128KeyType::Titlekey, rights_id[1], rights_id[0])) {
        LOG_DEBUG(Loader,
                  "Skipping parsing title key from ticket for known rights ID {:016X}{:016X}.",
                  rights_id[1], rights_id[0]);
        return true;
    }

    const auto key = ParseTicketTitleKey(ticket);
    if (!key) {
        return false;
    }
    SetKey(S128KeyType::Titlekey, key.value(), rights_id[1], rights_id[0]);
    return true;
}

} // namespace Core::Crypto
