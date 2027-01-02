/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Kernel entry points for macOS software AWDL (awdl0) on TB710FU. */
#ifndef TB710FU_WIFI_AWDL_H
#define TB710FU_WIFI_AWDL_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void sheng_wifi_awdl_start(const uint8_t primary_mac[6]);
void sheng_wifi_awdl_sleep_quiesce(void);
void sheng_wifi_awdl_radio_power(int on);

#ifdef __cplusplus
}
#endif

#endif /* TB710FU_WIFI_AWDL_H */
