// SPDX-FileCopyrightText: Copyright 2026 NXEmu Project
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include <array>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <list>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

#include <cstdint>
#include "core/file_sys/vfs/vfs.h"

namespace FileSys {

struct NczSectionHeader {
    uint64_t offset;
    uint64_t size;
    uint64_t crypto_type;
    uint64_t padding;
    std::array<uint8_t, 16> crypto_key;
    std::array<uint8_t, 16> crypto_counter;
};
static_assert(sizeof(NczSectionHeader) == 0x40, "NczSectionHeader must be 64 bytes");

class NczVfsFile final : public VfsFile {
public:
    static constexpr std::size_t HeaderSize = 0x4000;

    static VirtualFile WrapIfNcz(VirtualFile file);

    ~NczVfsFile() override;

    std::string GetName() const override;
    std::size_t GetSize() const override;
    bool Resize(std::size_t new_size) override;
    VirtualDir GetContainingDirectory() const override;
    bool IsWritable() const override;
    bool IsReadable() const override;
    std::size_t Read(uint8_t* data, std::size_t length, std::size_t offset = 0) const override;
    std::size_t Write(const uint8_t* data, std::size_t length, std::size_t offset = 0) override;
    bool Rename(std::string_view name) override;

private:
    NczVfsFile(VirtualFile base_file, std::array<uint8_t, HeaderSize> header,
               std::vector<NczSectionHeader> sections, std::size_t total_size,
               std::size_t data_start_offset, bool has_block_header, std::size_t block_size,
               uint64_t decompressed_size, std::vector<uint32_t> block_sizes,
               std::vector<std::size_t> block_offsets);

    bool ReadPlaintext(uint8_t* data, std::size_t length, std::size_t offset) const;
    std::size_t ReadBlockSlice(std::size_t block_index, std::size_t in_block_offset, uint8_t* dst,
                               std::size_t max_len) const;
    bool EnsureSolidDecompressed() const;

    VirtualFile m_base_file;
    std::array<uint8_t, HeaderSize> m_header{};
    std::vector<NczSectionHeader> m_sections;
    std::size_t m_total_size = 0;
    std::size_t m_data_start_offset = 0;

    bool m_has_block_header = false;
    std::size_t m_block_size = 0;
    uint64_t m_decompressed_size = 0;
    std::vector<uint32_t> m_block_sizes;
    std::vector<std::size_t> m_block_offsets;

    mutable std::mutex m_mutex;
    mutable std::list<std::pair<std::size_t, std::vector<uint8_t>>> m_block_cache;
    mutable std::unordered_map<std::size_t,
                               std::list<std::pair<std::size_t, std::vector<uint8_t>>>::iterator>
        m_block_cache_map;

    mutable bool m_solid_ready = false;
    mutable bool m_solid_failed = false;
    mutable std::filesystem::path m_solid_temp_path;
    mutable std::ifstream m_solid_stream;
};

} // namespace FileSys
