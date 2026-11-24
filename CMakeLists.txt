# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

zephyr_include_directories(include)
add_subdirectory_ifdef(CONFIG_LORA_STAR subsys/lora_star)
add_subdirectory_ifdef(CONFIG_DT_HAS_ZEPHYR_LORA_FAKE_ENABLED drivers/lora)
