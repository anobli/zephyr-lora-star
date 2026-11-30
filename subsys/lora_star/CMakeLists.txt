zephyr_library()

zephyr_library_sources(
	radio.c
	mac.c
	frame.c
	crypto.c
	lora_star.c
	storage.c
	rejoin.c
)

zephyr_library_sources_ifdef(CONFIG_LORA_STAR_COORDINATOR coord.c)
zephyr_library_sources_ifdef(CONFIG_LORA_STAR_PAIRING pairing.c pairing_trigger.c)
zephyr_library_sources_ifdef(CONFIG_LORA_STAR_PAIRING_BUTTON pairing_button.c)
zephyr_library_sources_ifdef(CONFIG_LORA_STAR_SHELL shell.c)
