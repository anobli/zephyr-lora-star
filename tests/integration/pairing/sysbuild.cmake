# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

# Second image: the node sample, with the same native_sim radio and shell.
set(node_EXTRA_CONF_FILE ${APP_DIR}/sim.conf CACHE INTERNAL "")
set(node_EXTRA_DTC_OVERLAY_FILE ${APP_DIR}/app.overlay CACHE INTERNAL "")

ExternalZephyrProject_Add(
  APPLICATION node
  SOURCE_DIR ${APP_DIR}/../../../samples/node
)
