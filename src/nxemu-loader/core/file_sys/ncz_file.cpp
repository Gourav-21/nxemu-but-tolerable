// SPDX-FileCopyrightText: Copyright 2026 NXEmu Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include "core/file_sys/ncz_file.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <fstream>
#include <zstd.h>

#include "core/crypto/aes_util.h"
#include "module_common/log.h"

namespace FileSys {

namespace {

constexpr uint64_t kNczSectionMagic = 0x4E544345535A434EULL; // "NCZSECTN"
constexpr uint64_t kNczBlockMagic = 0x4B434F4C425A434EULL;   // "NCZBLOCK"
constexpr std::size_t kMaxCachedBlocks = 8;

#pragma pack(push, 1)
struct NczBlockHeaderRaw {
    uint64_t magic;
    uint8_t version;
    uint8_t type;
    uint8_t unused;
    uint8_t block_size_exponent;
    uint32_t number_of_blocks;
    uint64_t decompressed_size;
};
#pragma pack(pop)
static_assert(sizeof(NczBlockHeaderRaw) == 24, "NczBlockHeaderRaw must be 24 bytes");

void AddCtrCounter(std::array<uint8_t, 16>& ctr, uint64_t block_offset) {
    uint64_t carry = block_offset;
    for (int i = 15; i >= 0 && carry > 0; --i) {
        const uint64_t sum = static_cast<uint64_t>(ctr[i]) + (carry & 0xFFULL);
        ctr[i] = static_cast<uint8_t>(sum & 0xFFULL);
        carry = (carry >> 8) + (sum >> 8);
    }
}

void EncryptSectionSlice(const NczSectionHeader& section, uint8_t* data, std::size_t length,
                         std::size_t nca_offset) {
    if (length == 0) {
        return;
    }

    Core::Crypto::AESCipher<std::array<uint8_t, 16>> cipher(section.crypto_key,
                                                       Core::Crypto::Mode::CTR);

    const std::size_t head = nca_offset & 0xFULL;
    const std::size_t aligned_offset = nca_offset & ~std::size_t{0xF};
    std::array<uint8_t, 16> ctr = section.crypto_counter;
    AddCtrCounter(ctr, static_cast<uint64_t>(aligned_offset >> 4));
    cipher.SetIV(ctr);

    if (head != 0) {
        const std::size_t first_len = std::min(length, std::size_t{16} - head);
        std::array<uint8_t, 16> block{};
        std::memcpy(block.data() + head, data, first_len);
        cipher.Transcode(block.data(), block.size(), block.data(), Core::Crypto::Op::Encrypt);
        std::memcpy(data, block.data() + head, first_len);

        data += first_len;
        length -= first_len;
    }

    if (length > 0) {
        cipher.Transcode(data, length, data, Core::Crypto::Op::Encrypt);
    }
}

std::filesystem::path MakeTempSolidPath() {
    static std::atomic<uint64_t> counter{0};
    const uint64_t id = counter.fetch_add(1, std::memory_order_relaxed);
    std::error_code ec;
    auto base_dir = std::filesystem::temp_directory_path(ec);
    if (ec || base_dir.empty()) {
        base_dir = std::filesystem::current_path(ec);
    }
    return base_dir / ("nxemu_ncz_" + std::to_string(id) + ".bin");
}

} // namespace

VirtualFile NczVfsFile::WrapIfNcz(VirtualFile file) {
    if (file == nullptr || file->GetSize() < HeaderSize + 16) {
        return file;
    }

    std::array<uint8_t, HeaderSize> header{};
    if (file->Read(header.data(), header.size(), 0) != header.size()) {
        return file;
    }

    uint64_t magic = 0;
    uint64_t section_count = 0;
    if (file->Read(reinterpret_cast<uint8_t*>(&magic), sizeof(magic), HeaderSize) != sizeof(magic) ||
        magic != kNczSectionMagic) {
        return file;
    }
    if (file->Read(reinterpret_cast<uint8_t*>(&section_count), sizeof(section_count), HeaderSize + 8) !=
            sizeof(section_count) ||
        section_count == 0 || section_count > 1024) {
        return file;
    }

    const std::size_t sections_offset = HeaderSize + 16;
    const std::size_t sections_bytes = static_cast<std::size_t>(section_count) * sizeof(NczSectionHeader);
    if (file->GetSize() < sections_offset + sections_bytes) {
        return file;
    }

    std::vector<NczSectionHeader> sections(static_cast<std::size_t>(section_count));
    if (file->Read(reinterpret_cast<uint8_t*>(sections.data()), sections_bytes, sections_offset) !=
        sections_bytes) {
        return file;
    }

    std::size_t total_size = HeaderSize;
    for (const auto& sec : sections) {
        total_size = std::max<std::size_t>(total_size, static_cast<std::size_t>(sec.offset + sec.size));
    }

    std::size_t data_start_offset = sections_offset + sections_bytes;
    bool has_block_header = false;
    std::size_t block_size = 0;
    uint64_t decompressed_size = 0;
    std::vector<uint32_t> block_sizes;
    std::vector<std::size_t> block_offsets;

    if (file->GetSize() >= data_start_offset + sizeof(NczBlockHeaderRaw)) {
        NczBlockHeaderRaw block_hdr{};
        if (file->Read(reinterpret_cast<uint8_t*>(&block_hdr), sizeof(block_hdr), data_start_offset) ==
                sizeof(block_hdr) &&
            block_hdr.magic == kNczBlockMagic) {
            if (block_hdr.version != 2 || (block_hdr.type != 0 && block_hdr.type != 1) ||
                block_hdr.block_size_exponent < 14 || block_hdr.block_size_exponent > 32 ||
                block_hdr.number_of_blocks == 0) {
                LOG_WARNING(Service_FS, "Invalid NCZBLOCK header in {}", file->GetName());
                return file;
            }
            has_block_header = true;
            block_size = std::size_t{1} << block_hdr.block_size_exponent;
            decompressed_size = block_hdr.decompressed_size;
            total_size = std::max<std::size_t>(
                total_size, HeaderSize + static_cast<std::size_t>(decompressed_size));

            const std::size_t sizes_offset = data_start_offset + sizeof(NczBlockHeaderRaw);
            const std::size_t sizes_bytes =
                static_cast<std::size_t>(block_hdr.number_of_blocks) * sizeof(uint32_t);
            if (file->GetSize() < sizes_offset + sizes_bytes) {
                return file;
            }

            block_sizes.resize(block_hdr.number_of_blocks);
            if (file->Read(reinterpret_cast<uint8_t*>(block_sizes.data()), sizes_bytes, sizes_offset) !=
                sizes_bytes) {
                return file;
            }

            data_start_offset = sizes_offset + sizes_bytes;
            block_offsets.resize(block_hdr.number_of_blocks);
            std::size_t cur = data_start_offset;
            for (std::size_t i = 0; i < block_sizes.size(); ++i) {
                block_offsets[i] = cur;
                cur += block_sizes[i];
            }
        }
    }

    return std::shared_ptr<NczVfsFile>(new NczVfsFile(
        std::move(file), header, std::move(sections), total_size, data_start_offset,
        has_block_header, block_size, decompressed_size, std::move(block_sizes),
        std::move(block_offsets)));
}

NczVfsFile::NczVfsFile(VirtualFile base_file, std::array<uint8_t, HeaderSize> header,
                       std::vector<NczSectionHeader> sections, std::size_t total_size,
                       std::size_t data_start_offset, bool has_block_header, std::size_t block_size,
                       uint64_t decompressed_size, std::vector<uint32_t> block_sizes,
                       std::vector<std::size_t> block_offsets)
    : m_base_file(std::move(base_file)), m_header(header), m_sections(std::move(sections)),
      m_total_size(total_size), m_data_start_offset(data_start_offset),
      m_has_block_header(has_block_header), m_block_size(block_size),
      m_decompressed_size(decompressed_size), m_block_sizes(std::move(block_sizes)),
      m_block_offsets(std::move(block_offsets)) {}

NczVfsFile::~NczVfsFile() {
    if (m_solid_stream.is_open()) {
        m_solid_stream.close();
    }
    if (!m_solid_temp_path.empty()) {
        std::error_code ec;
        std::filesystem::remove(m_solid_temp_path, ec);
    }
}

std::string NczVfsFile::GetName() const {
    return m_base_file->GetName();
}

std::size_t NczVfsFile::GetSize() const {
    return m_total_size;
}

bool NczVfsFile::Resize(std::size_t) {
    return false;
}

VirtualDir NczVfsFile::GetContainingDirectory() const {
    return m_base_file->GetContainingDirectory();
}

bool NczVfsFile::IsWritable() const {
    return false;
}

bool NczVfsFile::IsReadable() const {
    return m_base_file->IsReadable();
}

std::size_t NczVfsFile::Write(const uint8_t*, std::size_t, std::size_t) {
    return 0;
}

bool NczVfsFile::Rename(std::string_view) {
    return false;
}

std::size_t NczVfsFile::ReadBlockSlice(std::size_t block_index, std::size_t in_block_offset,
                                       uint8_t* dst, std::size_t max_len) const {
    if (block_index >= m_block_sizes.size() || max_len == 0) {
        return 0;
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto it = m_block_cache_map.find(block_index);
        if (it != m_block_cache_map.end()) {
            m_block_cache.splice(m_block_cache.begin(), m_block_cache, it->second);
            const auto& cached = it->second->second;
            if (in_block_offset >= cached.size()) {
                return 0;
            }
            const std::size_t copy_len = std::min(max_len, cached.size() - in_block_offset);
            std::memcpy(dst, cached.data() + in_block_offset, copy_len);
            return copy_len;
        }
    }

    const uint64_t remaining =
        m_decompressed_size - static_cast<uint64_t>(block_index) * static_cast<uint64_t>(m_block_size);
    const std::size_t expected_size =
        static_cast<std::size_t>(std::min<uint64_t>(m_block_size, remaining));
    const uint32_t compressed_size = m_block_sizes[block_index];

    std::vector<uint8_t> compressed(compressed_size);
    if (m_base_file->Read(compressed.data(), compressed.size(), m_block_offsets[block_index]) !=
        compressed.size()) {
        return 0;
    }

    std::vector<uint8_t> decompressed(expected_size);
    const std::size_t res = ZSTD_decompress(decompressed.data(), decompressed.size(),
                                            compressed.data(), compressed.size());
    if (ZSTD_isError(res)) {
        if (compressed_size == expected_size) {
            // Uncompressed fallback block stored raw by nsz when incompressible.
            decompressed = std::move(compressed);
        } else {
            LOG_ERROR(Service_FS, "NCZ block {} decompression failed in {}: {}", block_index,
                      m_base_file->GetName(), ZSTD_getErrorName(res));
            return 0;
        }
    } else if (res != expected_size) {
        decompressed.resize(res);
    }

    if (in_block_offset >= decompressed.size()) {
        return 0;
    }
    const std::size_t copy_len = std::min(max_len, decompressed.size() - in_block_offset);
    std::memcpy(dst, decompressed.data() + in_block_offset, copy_len);

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto it = m_block_cache_map.find(block_index);
        if (it == m_block_cache_map.end()) {
            if (m_block_cache.size() >= kMaxCachedBlocks) {
                const auto last_key = m_block_cache.back().first;
                m_block_cache_map.erase(last_key);
                m_block_cache.pop_back();
            }
            m_block_cache.emplace_front(block_index, std::move(decompressed));
            m_block_cache_map[block_index] = m_block_cache.begin();
        }
    }

    return copy_len;
}

bool NczVfsFile::EnsureSolidDecompressed() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_solid_ready) {
        return true;
    }
    if (m_solid_failed) {
        return false;
    }

    m_solid_temp_path = MakeTempSolidPath();
    std::ofstream out(m_solid_temp_path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        m_solid_failed = true;
        return false;
    }

    ZSTD_DStream* dstream = ZSTD_createDStream();
    if (dstream == nullptr) {
        m_solid_failed = true;
        return false;
    }
    ZSTD_initDStream(dstream);

    constexpr std::size_t kInChunk = 1024 * 1024;
    constexpr std::size_t kOutChunk = 1024 * 1024;
    std::vector<uint8_t> in_buf(kInChunk);
    std::vector<uint8_t> out_buf(kOutChunk);

    std::size_t file_pos = m_data_start_offset;
    const std::size_t file_size = m_base_file->GetSize();
    bool ok = true;

    while (file_pos < file_size) {
        const std::size_t to_read = std::min(kInChunk, file_size - file_pos);
        const std::size_t got = m_base_file->Read(in_buf.data(), to_read, file_pos);
        if (got == 0) {
            break;
        }
        file_pos += got;

        ZSTD_inBuffer input{in_buf.data(), got, 0};
        while (input.pos < input.size) {
            ZSTD_outBuffer output{out_buf.data(), out_buf.size(), 0};
            const std::size_t ret = ZSTD_decompressStream(dstream, &output, &input);
            if (ZSTD_isError(ret)) {
                LOG_ERROR(Service_FS, "NCZ solid decompression failed in {}: {}",
                          m_base_file->GetName(), ZSTD_getErrorName(ret));
                ok = false;
                break;
            }
            if (output.pos > 0) {
                out.write(reinterpret_cast<const char*>(out_buf.data()),
                          static_cast<std::streamsize>(output.pos));
            }
            if (ret == 0) {
                break;
            }
        }
        if (!ok) {
            break;
        }
    }

    ZSTD_freeDStream(dstream);
    out.close();

    if (!ok) {
        std::error_code ec;
        std::filesystem::remove(m_solid_temp_path, ec);
        m_solid_temp_path.clear();
        m_solid_failed = true;
        return false;
    }

    m_solid_ready = true;
    return true;
}

bool NczVfsFile::ReadPlaintext(uint8_t* data, std::size_t length, std::size_t offset) const {
    if (offset < HeaderSize) {
        return false;
    }
    const std::size_t body_offset = offset - HeaderSize;

    if (m_has_block_header) {
        std::size_t remaining = length;
        std::size_t cur_body_offset = body_offset;
        uint8_t* dst = data;

        while (remaining > 0) {
            const std::size_t block_index = cur_body_offset / m_block_size;
            const std::size_t in_block_offset = cur_body_offset % m_block_size;
            const std::size_t copy_len =
                ReadBlockSlice(block_index, in_block_offset, dst, remaining);
            if (copy_len == 0) {
                return false;
            }
            dst += copy_len;
            cur_body_offset += copy_len;
            remaining -= copy_len;
        }
        return true;
    }

    if (!EnsureSolidDecompressed()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_solid_stream.is_open()) {
        m_solid_stream.open(m_solid_temp_path, std::ios::binary);
        if (!m_solid_stream.is_open()) {
            return false;
        }
    } else {
        m_solid_stream.clear();
    }
    m_solid_stream.seekg(static_cast<std::streamoff>(body_offset));
    m_solid_stream.read(reinterpret_cast<char*>(data), static_cast<std::streamsize>(length));
    return m_solid_stream.gcount() == static_cast<std::streamsize>(length);
}

std::size_t NczVfsFile::Read(uint8_t* data, std::size_t length, std::size_t offset) const {
    if (data == nullptr || length == 0 || offset >= m_total_size) {
        return 0;
    }

    const std::size_t total_to_read = std::min(length, m_total_size - offset);
    std::size_t remaining = total_to_read;
    std::size_t cur_offset = offset;
    uint8_t* dst = data;

    if (cur_offset < HeaderSize) {
        const std::size_t header_copy = std::min(remaining, HeaderSize - cur_offset);
        std::memcpy(dst, m_header.data() + cur_offset, header_copy);
        dst += header_copy;
        cur_offset += header_copy;
        remaining -= header_copy;
    }

    if (remaining > 0) {
        if (!ReadPlaintext(dst, remaining, cur_offset)) {
            return total_to_read - remaining;
        }

        const std::size_t body_start = cur_offset;
        const std::size_t body_end = cur_offset + remaining;

        for (const auto& sec : m_sections) {
            if (sec.crypto_type != 3 && sec.crypto_type != 4) {
                continue;
            }
            const std::size_t sec_start = static_cast<std::size_t>(sec.offset);
            const std::size_t sec_end = static_cast<std::size_t>(sec.offset + sec.size);
            const std::size_t ov_start = std::max(body_start, sec_start);
            const std::size_t ov_end = std::min(body_end, sec_end);
            if (ov_start < ov_end) {
                EncryptSectionSlice(sec, dst + (ov_start - body_start), ov_end - ov_start,
                                    ov_start);
            }
        }
    }

    return total_to_read;
}

} // namespace FileSys
