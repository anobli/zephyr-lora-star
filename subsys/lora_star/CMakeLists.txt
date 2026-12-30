# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

zephyr_library()

zephyr_library_sources(
  airtime.c
  duty_cycle.c
  radio.c
  mac.c
  frame.c
  crypto.c
  lora_star.c
  storage.c
  join.c
  nvm.c
)

zephyr_library_sources_ifdef(CONFIG_LORA_STAR_COORDINATOR coord.c)
zephyr_library_sources_ifdef(CONFIG_LORA_STAR_PAIRING pairing.c)
zephyr_library_sources_ifdef(CONFIG_LORA_STAR_PAIRING_BUTTON pairing_button.c)
zephyr_library_sources_ifdef(CONFIG_LORA_STAR_SHELL shell.c)

if(CONFIG_TEST_RANDOM_GENERATOR)
  message(WARNING "LoRa Star is built with a test random number generator "
    "(CONFIG_TEST_RANDOM_GENERATOR): keys are predictable. Enable the "
    "board's entropy source (zephyr,entropy) for anything but tests.")
endif()
