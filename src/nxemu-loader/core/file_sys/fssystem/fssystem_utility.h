// SPDX-FileCopyrightText: Copyright 2023 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include "yuzu_common/common_types.h"

namespace FileSys {

void AddCounter(void* counter, size_t counter_size, u64 value);

} // namespace FileSys
