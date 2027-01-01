// SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

// SPDX-FileCopyrightText: Copyright 2018 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <regex>
#include <string>

#include "common/sha256.h"
#include "common/std_string.h"
#include "core/crypto/aes_util.h"
#include "core/crypto/key_manager.h"
#include "core/crypto/xts_encryption_layer.h"
#include "common/hex_util.h"
#include <cstdint>
#include "module_common/formatter.h"
#include "core/file_sys/content_archive.h"
#include "core/file_sys/vfs/vfs_offset.h"
#include "core/file_sys/xts_archive.h"
#include "core/loader/loader.h"
#include "yuzu_common/fs/path_util.h"
#include "module_common/log.h"
#include "yuzu_common/string_util.h"

namespace FileSys {

constexpr uint64_t NAX_HEADER_PADDING_SIZE = 0x4000;

template <typename SourceData, typename SourceKey, typename Destination>
static bool CalculateHMAC256(Destination* out, const SourceKey* key, std::size_t key_length,
                             const SourceData* data, std::size_t data_length) {
    constexpr std::size_t BlockSize = 64;
    std::array<uint8_t, BlockSize> key_block{};
    const auto* key_bytes = reinterpret_cast<const uint8_t*>(key);
    if (key_length > BlockSize) {
        SHA256 ctx;
        ctx.init();
        ctx.update(key_bytes, key_length);
        ctx.final(key_block.data());
    } else {
        std::memcpy(key_block.data(), key_bytes, key_length);
    }

    std::array<uint8_t, BlockSize> i_pad{};
    std::array<uint8_t, BlockSize> o_pad{};
    for (std::size_t i = 0; i < BlockSize; ++i) {
        i_pad[i] = key_block[i] ^ 0x36;
        o_pad[i] = key_block[i] ^ 0x5c;
    }

    std::array<uint8_t, SHA256::DIGEST_SIZE> inner_hash{};
    SHA256 inner;
    inner.init();
    inner.update(i_pad.data(), i_pad.size());
    inner.update(reinterpret_cast<const uint8_t*>(data), data_length);
    inner.final(inner_hash.data());

    SHA256 outer;
    outer.init();
    outer.update(o_pad.data(), o_pad.size());
    outer.update(inner_hash.data(), inner_hash.size());
    outer.final(reinterpret_cast<uint8_t*>(out));
    return true;
}

NAX::NAX(VirtualFile file_)
    : header(std::make_unique<NAXHeader>()), file(std::move(file_)),
      keys{Core::Crypto::KeyManager::Instance()} {
    std::string path = Common::FS::SanitizePath(file->GetFullPath());
    static const std::regex nax_path_regex("/registered/(000000[0-9A-F]{2})/([0-9A-F]{32})\\.nca",
                                           std::regex_constants::ECMAScript |
                                               std::regex_constants::icase);
    std::smatch match;
    if (!std::regex_search(path, match, nax_path_regex)) {
        status = LoaderResultStatus::ErrorBadNAXFilePath;
        return;
    }

    const std::string two_dir = stdstr(match[1].str()).ToUpper();
    const std::string nca_id = stdstr(match[2].str()).ToLower();
    status = Parse(fmt::format("/registered/{}/{}.nca", two_dir, nca_id));
}

NAX::NAX(VirtualFile file_, std::array<uint8_t, 0x10> nca_id)
    : header(std::make_unique<NAXHeader>()), file(std::move(file_)),
      keys{Core::Crypto::KeyManager::Instance()} {
    Core::Crypto::SHA256Hash hash{};
    SHA256 sha;
    sha.init();
    sha.update(nca_id.data(), nca_id.size());
    sha.final(hash.data());

    status = Parse(std::format("/registered/000000{:02X}/{}.nca", hash[0],
                               Common::HexToString(nca_id, false)));
}

NAX::~NAX() = default;

LoaderResultStatus NAX::Parse(std::string_view path) {
    if (file == nullptr) {
        return LoaderResultStatus::ErrorNullFile;
    }
    if (file->ReadObject(header.get()) != sizeof(NAXHeader)) {
        return LoaderResultStatus::ErrorBadNAXHeader;
    }
    if (header->magic != Common::MakeMagic('N', 'A', 'X', '0')) {
        return LoaderResultStatus::ErrorBadNAXHeader;
    }
    if (file->GetSize() < NAX_HEADER_PADDING_SIZE + header->file_size) {
        return LoaderResultStatus::ErrorIncorrectNAXFileSize;
    }

    keys.DeriveSDSeedLazy();
    std::array<Core::Crypto::Key256, 2> sd_keys{};
    const auto sd_keys_res = Core::Crypto::DeriveSDKeys(sd_keys, keys);
    if (sd_keys_res != LoaderResultStatus::Success) {
        return sd_keys_res;
    }

    const auto enc_keys = header->key_area;

    std::size_t i = 0;
    for (; i < sd_keys.size(); ++i) {
        std::array<Core::Crypto::Key128, 2> nax_keys{};
        if (!CalculateHMAC256(nax_keys.data(), sd_keys[i].data(), 0x10, path.data(), path.size())) {
            return LoaderResultStatus::ErrorNAXKeyHMACFailed;
        }

        for (std::size_t j = 0; j < nax_keys.size(); ++j) {
            Core::Crypto::AESCipher<Core::Crypto::Key128> cipher(nax_keys[j],
                                                                 Core::Crypto::Mode::ECB);
            cipher.Transcode(enc_keys[j].data(), 0x10, header->key_area[j].data(),
                             Core::Crypto::Op::Decrypt);
        }

        Core::Crypto::SHA256Hash validation{};
        if (!CalculateHMAC256(validation.data(), &header->magic, 0x60, sd_keys[i].data() + 0x10,
                              0x10)) {
            return LoaderResultStatus::ErrorNAXValidationHMACFailed;
        }
        if (header->hmac == validation)
            break;
    }

    if (i == 2) {
        return LoaderResultStatus::ErrorNAXKeyDerivationFailed;
    }

    type = static_cast<NAXContentType>(i);

    Core::Crypto::Key256 final_key{};
    std::memcpy(final_key.data(), &header->key_area, final_key.size());
    const auto enc_file =
        std::make_shared<OffsetVfsFile>(file, header->file_size, NAX_HEADER_PADDING_SIZE);
    dec_file = std::make_shared<Core::Crypto::XTSEncryptionLayer>(enc_file, final_key);

    return LoaderResultStatus::Success;
}

LoaderResultStatus NAX::GetStatus() const {
    return status;
}

VirtualFile NAX::GetDecrypted() const {
    return dec_file;
}

std::unique_ptr<NCA> NAX::AsNCA() const {
    if (type == NAXContentType::NCA)
        return std::make_unique<NCA>(GetDecrypted());
    return nullptr;
}

NAXContentType NAX::GetContentType() const {
    return type;
}

std::vector<VirtualFile> NAX::GetFiles() const {
    return {dec_file};
}

std::vector<VirtualDir> NAX::GetSubdirectories() const {
    return {};
}

std::string NAX::GetName() const {
    return file->GetName();
}

VirtualDir NAX::GetParentDirectory() const {
    return file->GetContainingDirectory();
}

} // namespace FileSys
