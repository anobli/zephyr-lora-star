/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#define DT_DRV_COMPAT zephyr_ls_pairing_button

#include <zephyr/kernel.h>
#include <zephyr/init.h>
#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/logging/log.h>

#include <lora_star/pairing.h>
#include <lora_star/pairing_button.h>

LOG_MODULE_REGISTER(ls_pairing_button, CONFIG_LORA_STAR_LOG_LEVEL);

BUILD_ASSERT(DT_NUM_INST_STATUS_OKAY(DT_DRV_COMPAT) <= 1,
	     "Only one lora_star,pairing-button node is supported");

struct ls_pairing_button_config {
	const struct gpio_dt_spec btn;
};

struct ls_pairing_button_data {
	struct gpio_callback btn_cb;
	struct k_work pairing_work;
};

/* At most one button (BUILD_ASSERT above), so one callback. */
static K_MUTEX_DEFINE(btn_cb_lock);
static ls_pairing_cb btn_cb;
static void *btn_cb_ud;

void ls_pairing_button_set_cb(ls_pairing_cb cb, void *user_data)
{
	k_mutex_lock(&btn_cb_lock, K_FOREVER);
	btn_cb = cb;
	btn_cb_ud = user_data;
	k_mutex_unlock(&btn_cb_lock);
}

static void ls_pairing_work_handler(struct k_work *work)
{
	ls_pairing_cb cb;
	void *cb_ud;
	int ret;

	ARG_UNUSED(work);

	k_mutex_lock(&btn_cb_lock, K_FOREVER);
	cb = btn_cb;
	cb_ud = btn_cb_ud;
	k_mutex_unlock(&btn_cb_lock);

	LOG_INF("Pairing button pressed");
	ret = ls_pairing_trigger(cb, cb_ud);
	if (ret == -EALREADY) {
		LOG_INF("Pairing already in progress");
	}
}

/*
 * GPIO wiring
 */

static void ls_pairing_button_isr(const struct device *dev, struct gpio_callback *cb, uint32_t pins)
{
	struct ls_pairing_button_data *data;

	data = CONTAINER_OF(cb, struct ls_pairing_button_data, btn_cb);

	k_work_submit(&data->pairing_work);
}

static int ls_pairing_button_init(const struct device *dev)
{
	const struct ls_pairing_button_config *cfg = dev->config;
	struct ls_pairing_button_data *data = dev->data;
	int ret;

	if (!gpio_is_ready_dt(&cfg->btn)) {
		LOG_ERR("Pairing button GPIO not ready");
		return -ENODEV;
	}

	k_work_init(&data->pairing_work, ls_pairing_work_handler);

	ret = gpio_pin_configure_dt(&cfg->btn, GPIO_INPUT);
	if (ret < 0) {
		LOG_ERR("Failed to configure pairing button: %d", ret);
		return ret;
	}

	ret = gpio_pin_interrupt_configure_dt(&cfg->btn, GPIO_INT_EDGE_TO_ACTIVE);
	if (ret < 0) {
		LOG_ERR("Failed to configure pairing button interrupt: %d", ret);
		return ret;
	}

	gpio_init_callback(&data->btn_cb, ls_pairing_button_isr, BIT(cfg->btn.pin));
	gpio_add_callback(cfg->btn.port, &data->btn_cb);

	LOG_INF("Pairing button ready");
	return 0;
}

#define LS_PAIRING_BUTTON_DEVICE_INIT(inst)                                                        \
	static struct ls_pairing_button_data ls_pairing_button_data##inst;                         \
	static const struct ls_pairing_button_config ls_pairing_button_config##inst = {            \
		.btn = GPIO_DT_SPEC_INST_GET(inst, gpios),                                         \
	};                                                                                         \
	DEVICE_DT_INST_DEFINE(inst, ls_pairing_button_init, NULL, &ls_pairing_button_data##inst,   \
			      &ls_pairing_button_config##inst, POST_KERNEL,                        \
			      CONFIG_LORA_INIT_PRIORITY, NULL);

DT_INST_FOREACH_STATUS_OKAY(LS_PAIRING_BUTTON_DEVICE_INIT)
