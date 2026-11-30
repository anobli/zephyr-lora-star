# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

if(CONFIG_LORA_UDP)
  zephyr_library()
  zephyr_library_sources(lora_udp.c)
  target_sources(native_simulator INTERFACE lora_udp_bottom.c)
endif()
