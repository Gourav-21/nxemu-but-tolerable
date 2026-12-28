// SPDX-FileCopyrightText: Copyright 2018 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <cstring>
#include <optional>
#include <utility>

#include "core/crypto/aes_util.h"
#include "core/crypto/key_manager.h"
#include "core/file_sys/content_archive.h"
#include "core/file_sys/partition_filesystem.h"
#include "core/file_sys/vfs/vfs_offset.h"
#include "core/loader/loader.h"
#include "common/polyfill_ranges.h"
#include "module_common/log.h"

#include "core/file_sys/fssystem/fssystem_compression_configuration.h"
#include "core/file_sys/fssystem/fssystem_crypto_configuration.h"
#include "core/file_sys/fssystem/fssystem_nca_file_system_driver.h"

namespace FileSys
{

static uint8_t MasterKeyIdForKeyGeneration(uint8_t key_generation)
{
    return std::max<uint8_t>(key_generation, 1) - 1;
}

NCA::NCA(VirtualFile file_, const NCA * base_nca) :
    file(std::move(file_)), keys{Core::Crypto::KeyManager::Instance()}
{
    if (file == nullptr)
    {
        status = LoaderResultStatus::ErrorNullFile;
        return;
    }

    reader = std::make_shared<NcaReader>();
    Result rc = reader->Initialize(file, GetCryptoConfiguration(), GetNcaCompressionConfiguration());
    if (R_FAILED(rc))
    {
        LOG_ERROR(Loader, "File reader errored out during header read of {}: {:#x}",
                  file->GetName(), rc.GetInnerValue());
        status = LoaderResultStatus::ErrorBadNCAHeader;
        return;
    }

    if (reader->GetMagic() != NcaHeader::MagicDecrypted)
    {
        // Ensure we have the proper key area keys to continue.
        const uint8_t master_key_id = MasterKeyIdForKeyGeneration(reader->GetKeyGeneration());
        if (!keys.HasKey(Core::Crypto::S128KeyType::KeyArea, master_key_id, reader->GetKeyIndex()))
        {
            LOG_ERROR(Loader, "Cannot decrypt {}: keys for gen 0x{:02X}+ required.",
                      file->GetName(), reader->GetKeyGeneration());
            status = LoaderResultStatus::ErrorMissingKeyAreaKey;
            return;
        }

        RightsId rights_id{};
        reader->GetRightsId(rights_id.data(), rights_id.size());
        if (rights_id != RightsId{})
        {
            // External decryption key required; provide it here.
            Core::Crypto::u128 rights_id_u128;
            std::memcpy(rights_id_u128.data(), rights_id.data(), sizeof(rights_id));

            auto titlekey = keys.GetKey(Core::Crypto::S128KeyType::Titlekey, rights_id_u128[1],
                                        rights_id_u128[0]);
            if (titlekey == Core::Crypto::Key128{})
            {
                LOG_ERROR(Loader, "Cannot decrypt {}: missing titlekey for rights_id",
                          file->GetName());
                status = LoaderResultStatus::ErrorMissingTitlekey;
                return;
            }

            if (!keys.HasKey(Core::Crypto::S128KeyType::Titlekek, master_key_id))
            {
                LOG_ERROR(Loader, "Cannot decrypt {}: missing titlekek_{:02x}",
                          file->GetName(), master_key_id);
                status = LoaderResultStatus::ErrorMissingTitlekek;
                return;
            }

            auto titlekek = keys.GetKey(Core::Crypto::S128KeyType::Titlekek, master_key_id);
            Core::Crypto::AESCipher<Core::Crypto::Key128> cipher(titlekek,
                                                                 Core::Crypto::Mode::ECB);
            cipher.Transcode(titlekey.data(), titlekey.size(), titlekey.data(),
                             Core::Crypto::Op::Decrypt);

            reader->SetExternalDecryptionKey(titlekey.data(), titlekey.size());
        }
    }

    const int32_t fs_count = reader->GetFsCount();
    NcaFileSystemDriver fs(base_nca ? base_nca->reader : nullptr, reader);
    std::vector<VirtualFile> filesystems(fs_count);
    for (int32_t i = 0; i < fs_count; i++)
    {
        NcaFsHeaderReader header_reader;
        const Result rc = fs.OpenStorage(&filesystems[i], &header_reader, i);
        if (R_FAILED(rc) && base_nca == nullptr && header_reader.IsInitialized() &&
            header_reader.GetFsType() == NcaFsHeader::FsType::RomFs &&
            header_reader.GetPatchInfo().HasIndirectTable())
        {
            // The tables of a compressed update can be in the data it takes from the base
            is_update = true;
            continue;
        }
        if (R_FAILED(rc))
        {
            status = LoaderResultStatus::ErrorBadNCAHeader;
            // Incomplete sparse/compressed bases may have missing bucket-tree
            // nodes until the BKTR update is applied. Header/schema errors and
            // unrelated filesystem failures must not enable this fallback.
            const bool missing_bucket_data =
                rc == ResultInvalidBucketTreeNodeEntryCount ||
                rc == ResultInvalidBucketTreeNodeOffset ||
                rc == ResultInvalidBucketTreeEntryOffset ||
                rc == ResultInvalidBucketTreeEntrySetOffset ||
                rc == ResultInvalidBucketTreeNodeIndex ||
                rc == ResultInvalidBucketTreeVirtualOffset;
            romfs_section_read_failure = missing_bucket_data && header_reader.IsInitialized() &&
                header_reader.GetFsType() == NcaFsHeader::FsType::RomFs &&
                (header_reader.ExistsSparseLayer() || header_reader.ExistsCompressionLayer());
            if (romfs_section_read_failure)
            {
                // Expected for a sparse base: the update's BKTR supplies the data.
                LOG_DEBUG(Loader, "Sparse base RomFS section {} needs its update: {:#x}", i, rc.GetInnerValue());
            }
            else
            {
                LOG_ERROR(Loader, "File reader errored out during read of section {}: {:#x}", i, rc.GetInnerValue());
            }
            return;
        }

        if (header_reader.GetFsType() == NcaFsHeader::FsType::RomFs)
        {
            files.push_back(filesystems[i]);
            romfs = files.back();
        }

        if (header_reader.GetFsType() == NcaFsHeader::FsType::PartitionFs)
        {
            std::shared_ptr<PartitionFilesystem> npfs = std::make_shared<PartitionFilesystem>(filesystems[i]);
            // GetExeFS() only exposes a complete directory. Remember malformed
            // executable partitions too, so a RomFS-only fallback cannot hide them.
            if (GetType() == NCAContentType::Program &&
                (npfs->GetStatus() != LoaderResultStatus::Success ||
                 !IsDirectoryLogoPartition(npfs) || npfs->GetFile("main") != nullptr ||
                 npfs->GetFile("main.npdm") != nullptr))
            {
                has_exefs_section = true;
            }
            if (npfs->GetStatus() == LoaderResultStatus::Success)
            {
                dirs.push_back(npfs);
                if (IsDirectoryExeFS(npfs))
                {
                    exefs = dirs.back();
                }
                else if (IsDirectoryLogoPartition(npfs))
                {
                    logo = dirs.back();
                }
                else
                {
                    continue;
                }
            }
        }

        const NcaPatchInfo & patch_info = header_reader.GetPatchInfo();
        if (patch_info.HasIndirectTable() &&
            (patch_info.HasAesCtrExTable() || header_reader.ExistsPatchMetaHashLayer()))
        {
            // Decrypted BKTR updates can omit the AES-CTR-EX table when the indirect
            // metadata is protected by a patch metadata-hash layer.
            is_update = true;
        }
    }

    if (is_update && base_nca == nullptr)
    {
        status = LoaderResultStatus::ErrorMissingBKTRBaseRomFS;
    }
    else
    {
        status = LoaderResultStatus::Success;
    }
}

NCA::~NCA() = default;

LoaderResultStatus NCA::GetStatus() const
{
    return status;
}

bool NCA::HasExeFSSection() const
{
    return has_exefs_section;
}

bool NCA::HasRomFSSectionReadFailure() const
{
    return romfs_section_read_failure;
}

std::vector<VirtualFile> NCA::GetFiles() const
{
    if (status != LoaderResultStatus::Success)
    {
        return {};
    }
    return files;
}

std::vector<VirtualDir> NCA::GetSubdirectories() const
{
    if (status != LoaderResultStatus::Success)
    {
        return {};
    }
    return dirs;
}

std::string NCA::GetName() const
{
    return file->GetName();
}

VirtualDir NCA::GetParentDirectory() const
{
    return file->GetContainingDirectory();
}

NCAContentType NCA::GetType() const
{
    return static_cast<NCAContentType>(reader->GetContentType());
}

uint64_t NCA::GetTitleId() const
{
    if (is_update)
    {
        return reader->GetProgramId() | 0x800;
    }
    return reader->GetProgramId();
}

RightsId NCA::GetRightsId() const
{
    RightsId result;
    reader->GetRightsId(result.data(), result.size());
    return result;
}

uint32_t NCA::GetSDKVersion() const
{
    return reader->GetSdkAddonVersion();
}

uint8_t NCA::GetKeyGeneration() const
{
    return reader->GetKeyGeneration();
}

bool NCA::IsUpdate() const
{
    return is_update;
}

VirtualFile NCA::RomFS() const
{
    return romfs;
}

VirtualDir NCA::GetExeFS() const
{
    return exefs;
}

VirtualFile NCA::BaseFile() const
{
    return file;
}

IVirtualFile * NCA::GetBaseFile()
{
    return std::make_unique<VirtualFileImpl>(file).release();
}

VirtualDir NCA::GetLogoPartition() const
{
    return logo;
}

IVirtualFile * NCA::GetRomFS()
{
    return std::make_unique<VirtualFileImpl>(romfs).release();
}

void NCA::Release()
{
    delete this;
}

} // namespace FileSys
