/*
 * FINAL - RoT-0 attestation system (capstone integration)
 * Theme: Hardware Security - RoT-0 (Root-of-Trust attestation device)
 * Rafeed Khan
 *
 * Root-of-trust attestation system that latches into a revoked state on tamper, 
 * built to demonstrate real-time integrity monitoring with safe degradation 
 * for a hardware-security role.
 * 
 * The base for this is App 5's dual-core IPC pipeline scaffold. A tamper poller 
 * feeds samples through a queue to a digest stage, an event group handles the 
 * produced/processed rendezvous, and a direct task notification wakes the audit responder. 
 * The dual-path wake-latency harness is carried over from the App 3 scaffold, and the web
 * monitor is ported the from App 1 scaffold.
 * Core 1 runs the pipeline, Core 0 runs the monitor.
 *
 * enhancements over stock App 5:
 * - re-added App 1's heartbeat LED (blink_task, GPIO2) as the visible integrity beacon
 * - latched tamper flag: a button press revokes attestation and stays revoked until power cycle
 * - LED, digest/audit logging, and web page all react to revocation (degraded mode)
 * - web page combines App 1's beacon styling with App 5's pipeline table, plus a STATUS: SAFE/UNSAFE banner and tamper count
 *
 * USE_WEBSERVER flips the Core-0 monitor between the serial one (0) and the web
 * monitor ported from App 1 (1).
 */

#ifndef USE_WEBSERVER
#define USE_WEBSERVER 0
#endif

#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_attr.h"

#if USE_WEBSERVER
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "esp_http_server.h"
#endif

#define BUTTON_GPIO GPIO_NUM_18

// LED heartbeat pulled in from App 1, this is the visible attestation beacon
#define LED_GPIO          GPIO_NUM_2
#define BLINK_PERIOD_MS   1000          /* 1 Hz toggle */
static volatile bool led_on = false;
static volatile uint32_t toggle_count = 0;

// latched root of trust state. starts valid, a tamper event on GPIO18 revokes it 
// and it stays revoked until power cycle since a real RoT shouldn't quietly re-trust itself after a breach
static volatile bool integrity_valid = true;
static volatile uint32_t tamper_events = 0;

#define CONFIG_LOG_DEFAULT_LEVEL_INFO 1
#define CONFIG_LOG_MAXIMUM_LEVEL  5

static const char *TAG = "rot0";

// WCET instrumentation. time the work in each task with esp_timer, keep the max seen.
// (plain inline timing instead of a macro so struct-initializer commas don't break the preprocessor)
static uint64_t wcet_prod_us, wcet_cons_us, wcet_blink_us;
static inline void wcet_update(uint64_t *max_var, int64_t t0) {
    int64_t dt = esp_timer_get_time() - t0;
    if ((uint64_t)dt > *max_var) *max_var = (uint64_t)dt;
}

// a pipeline item is one tamper reading the poller hands to the digest stage
typedef struct {
    uint32_t timestamp_ms;   // when the poller sampled
    uint32_t seq;            // sequence number, so a dropped sample is visible
    int      value;          // the raw tamper reading 
} tamper_sample_t;

// IPC Objects
static QueueHandle_t      data_q;        // depth 8, item = tamper_sample_t
static EventGroupHandle_t evt_group;
static TaskHandle_t       responder_handle;

// wake-latency measurement, from App 3. Binary sem + notification paths
static SemaphoreHandle_t  btn_sem;
static TaskHandle_t       lat_notif_handle;
static volatile int64_t   isr_entry_time_us;
static volatile uint32_t  presses_observed;
static volatile uint64_t  latency_max_sem_us;
static volatile uint64_t  latency_max_notif_us;

/* Event-group bit definitions */
#define EV_BIT_DATA_PRODUCED  (1 << 0)
#define EV_BIT_DATA_PROCESSED (1 << 1)

// per-task heartbeats
static volatile uint32_t hb_prod, hb_cons, hb_coord, hb_resp;

// last sample the digest stage processed, so the monitor can show the queue's last item
static volatile uint32_t last_seq, last_val;

// producer task (core 1)
static void producer_task(void *arg)
{
    uint32_t seq = 0;
    for (;;) {
        int64_t _t0 = esp_timer_get_time();
        // Polling the tamper line, real ESP32 hardware reads a sensor so the best thing you can do is churn a value so the samples aren't constant
        tamper_sample_t s = {
            .timestamp_ms = (uint32_t)(esp_timer_get_time() / 1000),
            .seq = seq++,
            .value = (int)(esp_timer_get_time() & 0xFFF),
        };

        // Implementing the backpressure via drop newest. Try to enqueue without blocking and if the queue is full then log the dropped sequence number instead of stalling the poller because a tamper poller should never block, a missed poll is worse then a dropped sample as long as the drop is recorded
        if (xQueueSend(data_q, &s, 0) != pdTRUE) {
            ESP_LOGW(TAG, "[poller] queue full, dropped sample seq=%lu",
                     (unsigned long)s.seq);
        }

        xEventGroupSetBits(evt_group, EV_BIT_DATA_PRODUCED);
        wcet_update(&wcet_prod_us, _t0);

        hb_prod++;
        vTaskDelay(pdMS_TO_TICKS(50));   // 20 Hz poll
    }
}

// consumer task (core 1)
static void consumer_task(void *arg)
{
    tamper_sample_t item;
    for (;;) {
        // block up to 100 ms for a sample. If nothing shows up, loop and try again rather than setting the processed bit on nothing.
        if (xQueueReceive(data_q, &item, pdMS_TO_TICKS(100)) != pdTRUE) {
            continue;
        }

        last_seq = item.seq;
        last_val = (uint32_t)item.value;

        int64_t _t0 = esp_timer_get_time();
        // digest stage, just log the sample that came through so we can see the pipeline moving
        if (integrity_valid) {
            ESP_LOGI(TAG, "[digest] processed seq=%lu value=%d ts=%lu",
                     (unsigned long)item.seq, item.value,
                     (unsigned long)item.timestamp_ms);
        } else {
            ESP_LOGW(TAG, "[digest] REVOKED - dropping seq=%lu (untrusted measurement)",
                     (unsigned long)item.seq);
        }

        xEventGroupSetBits(evt_group, EV_BIT_DATA_PROCESSED);
        wcet_update(&wcet_cons_us, _t0);
        hb_cons++;
    }
}

// coordinator task (core 1)
 // waits for BOTH event bits to be set, then signals the responder via direct task notification
static void coordinator_task(void *arg)
{
    const EventBits_t wait_mask = EV_BIT_DATA_PRODUCED | EV_BIT_DATA_PROCESSED;
    for (;;) {
        EventBits_t got = xEventGroupWaitBits(evt_group, wait_mask,
                                              pdTRUE,   // clear on exit
                                              pdTRUE,   // wait for ALL
                                              portMAX_DELAY);
        if ((got & wait_mask) == wait_mask) {
            xTaskNotifyGive(responder_handle);
            hb_coord++;
        }
    }
}

// responder task (core 1)
 // wakes via direct task notification from coordinator OR from button ISR.
static void responder_task(void *arg)
{
    for (;;) {
        uint32_t n = ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        if (n == 0) continue;
        if (integrity_valid) {
            ESP_LOGI(TAG, "[audit] cycle committed to attestation log (notify count=%lu)",
                     (unsigned long)n);
        } else {
            ESP_LOGW(TAG, "[audit] REVOKED - refusing to commit, attestation chain broken");
        }
        hb_resp++;
    }
}

// Button ISR
static volatile int64_t last_edge_us;
static void IRAM_ATTR button_isr(void *arg)
{
    int64_t now = esp_timer_get_time();
    if (now - last_edge_us < 50000) return;
    last_edge_us = now;

    isr_entry_time_us = now;
    presses_observed++;

    // tamper line fired, revoke attestation and latch it
    integrity_valid = false;
    tamper_events++;

    BaseType_t woken = pdFALSE;
    vTaskNotifyGiveFromISR(responder_handle, &woken);
    xSemaphoreGiveFromISR(btn_sem, &woken);
    vTaskNotifyGiveFromISR(lat_notif_handle, &woken);
    portYIELD_FROM_ISR(woken);
}

// Binary-semaphore wake path (measures its own latency)
static void lat_sem_task(void *arg)
{
    for (;;) {
        if (xSemaphoreTake(btn_sem, portMAX_DELAY) == pdTRUE) {
            int64_t lat = esp_timer_get_time() - isr_entry_time_us;
            if ((uint64_t)lat > latency_max_sem_us) latency_max_sem_us = (uint64_t)lat;
            ESP_LOGI(TAG, "[lat][sem] press #%lu  latency=%lld us (max=%llu)",
                     (unsigned long)presses_observed, (long long)lat,
                     (unsigned long long)latency_max_sem_us);
        }
    }
}

// direct-notification wake path (measures its own latency).
static void lat_notif_task(void *arg)
{
    for (;;) {
        uint32_t c = ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        if (c == 0) continue;
        int64_t lat = esp_timer_get_time() - isr_entry_time_us;
        if ((uint64_t)lat > latency_max_notif_us) latency_max_notif_us = (uint64_t)lat;
        ESP_LOGI(TAG, "[lat][notif] press #%lu  latency=%lld us (max=%llu)",
                 (unsigned long)presses_observed, (long long)lat,
                 (unsigned long long)latency_max_notif_us);
    }
}

#if USE_WEBSERVER
#define WIFI_SSID "Wokwi-GUEST"
#define WIFI_PASS ""            // Wokwi virtual AP is open
#define HTTP_PORT 80

// /state - live JSON the page polls. ported from App 1, fields swapped from the
// led bool to the pipeline's queue depth, event bits, and heartbeats.
static esp_err_t handle_state(httpd_req_t *req)
{
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
        "{\"integrity\":%s,\"tamper\":%lu,"
        "\"q_depth\":%u,\"last_seq\":%lu,\"last_val\":%lu,\"evt\":%u,"
        "\"prod\":%lu,\"cons\":%lu,\"coord\":%lu,\"resp\":%lu}",
        integrity_valid ? "true" : "false",
        (unsigned long)tamper_events,
        (unsigned)uxQueueMessagesWaiting(data_q),
        (unsigned long)last_seq, (unsigned long)last_val,
        (unsigned)xEventGroupGetBits(evt_group),
        (unsigned long)hb_prod, (unsigned long)hb_cons,
        (unsigned long)hb_coord, (unsigned long)hb_resp);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_send(req, buf, n);
    return ESP_OK;
}

// root page, App 1's status beacon styling on top of App 5's pipeline table
// added the STATUS banner and tamper count added for the capstone. JS polls /state at 1 Hz
static esp_err_t handle_root(httpd_req_t *req)
{
    static const char html[] =
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>RoT-0 attestation monitor</title><style>"
        "body{font-family:-apple-system,sans-serif;background:#FAFAF5;color:#1A1A1A;padding:2rem;max-width:640px;}"
        "h1{color:#6B4F09;border-bottom:3px solid #FFC904;display:inline-block;padding-bottom:4px;}"
        ".beacon{font-size:2.4em;font-weight:700;margin:1.2rem 0;transition:color 150ms ease;}"
        ".beacon.ok{color:#1B6A2E;}"
        ".beacon.stale{color:#B81829;}"
        ".dot{display:inline-block;width:0.55em;height:0.55em;border-radius:50%;margin-right:0.45em;vertical-align:middle;transition:background 150ms ease;}"
        ".dot.ok{background:#1B6A2E;}"
        ".dot.stale{background:#B81829;}"
        ".status{font-weight:700;letter-spacing:0.05em;padding:8px 14px;margin:0.4rem 0 0.6rem;border-radius:4px;font-size:0.95em;text-align:center;}"
        ".status.safe{background:#E3F1E6;color:#1B6A2E;border:1px solid #1B6A2E;}"
        ".status.unsafe{background:#F7DDE0;color:#B81829;border:1px solid #B81829;}"
        "h2{color:#6B4F09;font-size:0.85em;text-transform:uppercase;letter-spacing:0.05em;margin:1.8rem 0 0.4rem;}"
        "table{border-collapse:collapse;font-variant-numeric:tabular-nums;width:100%;}"
        "th{background:#1A1A1A;color:#FFC904;padding:8px 14px;text-align:left;font-size:12px;text-transform:uppercase;}"
        "td{border-bottom:1px solid #DDD;padding:7px 14px;}"
        "td.k{color:#6B4F09;width:45%;}"
        "td.v{font-weight:700;color:#1A1A1A;}"
        ".meta{color:#6B4F09;font-size:0.85em;margin-top:1.4rem;}"
        "</style></head><body>"
        "<h1>RoT-0 - Root-of-Trust attestation</h1>"
        "<p>Enclave integrity beacon:</p>"
        "<div id=\"beacon\" class=\"beacon stale\">"
        "<span id=\"dot\" class=\"dot stale\"></span><span id=\"label\">--</span></div>"
        "<h2>Attestation pipeline</h2>"
        "<div id=\"status\" class=\"status safe\">STATUS: SAFE</div>"
        "<table><tbody>"
        "<tr><td class=\"k\">queue depth</td><td class=\"v\" id=\"q\">--</td></tr>"
        "<tr><td class=\"k\">last item</td><td class=\"v\" id=\"li\">--</td></tr>"
        "<tr><td class=\"k\">event bits</td><td class=\"v\" id=\"e\">--</td></tr>"
        "<tr><td class=\"k\">poller heartbeats</td><td class=\"v\" id=\"p\">--</td></tr>"
        "<tr><td class=\"k\">digest heartbeats</td><td class=\"v\" id=\"c\">--</td></tr>"
        "<tr><td class=\"k\">coordinator heartbeats</td><td class=\"v\" id=\"co\">--</td></tr>"
        "<tr><td class=\"k\">audit heartbeats</td><td class=\"v\" id=\"r\">--</td></tr>"
        "<tr><td class=\"k\">tamper events</td><td class=\"v\" id=\"tp\">--</td></tr>"
        "</tbody></table>"
        "<script>"
        "async function poll(){try{"
        "const s=await (await fetch('/state',{cache:'no-store'})).json();"
        "document.getElementById('q').textContent=s.q_depth;"
        "document.getElementById('li').textContent='seq '+s.last_seq+', val '+s.last_val;"
        "document.getElementById('e').textContent='0x'+s.evt.toString(16);"
        "document.getElementById('p').textContent=s.prod;"
        "document.getElementById('c').textContent=s.cons;"
        "document.getElementById('co').textContent=s.coord;"
        "document.getElementById('r').textContent=s.resp;"
        "document.getElementById('tp').textContent=s.tamper;"
        "const cls=s.integrity?'ok':'stale';"
        "document.getElementById('beacon').className='beacon '+cls;"
        "document.getElementById('dot').className='dot '+cls;"
        "document.getElementById('label').textContent=s.integrity?'INTEGRITY OK':'ATTESTATION REVOKED';"
        "document.getElementById('status').className='status '+(s.integrity?'safe':'unsafe');"
        "document.getElementById('status').textContent=s.integrity?'STATUS: SAFE':'STATUS: UNSAFE';"
        "}catch(e){}}"
        "setInterval(poll,1000);poll();"
        "</script></body></html>";
    httpd_resp_set_type(req, "text/html");
    httpd_resp_send(req, html, HTTPD_RESP_USE_STRLEN);
    return ESP_OK;
}

static httpd_handle_t start_webserver(void)
{
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.server_port = HTTP_PORT;
    cfg.core_id = 0;              // networking on Core 0
    cfg.task_priority = 5;
    cfg.stack_size = 8192;

    httpd_handle_t server = NULL;
    if (httpd_start(&server, &cfg) == ESP_OK) {
        httpd_uri_t root  = { .uri="/",      .method=HTTP_GET, .handler=handle_root,  .user_ctx=NULL };
        httpd_uri_t state = { .uri="/state", .method=HTTP_GET, .handler=handle_state, .user_ctx=NULL };
        httpd_register_uri_handler(server, &root);
        httpd_register_uri_handler(server, &state);
        ESP_LOGI(TAG, "HTTP server started on port %d", HTTP_PORT);
    } else {
        ESP_LOGE(TAG, "HTTP server failed to start");
    }
    return server;
}

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGW(TAG, "Wi-Fi disconnected; reconnecting...");
        esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *event = (ip_event_got_ip_t *)data;
        ESP_LOGI(TAG, "Got IP: " IPSTR, IP2STR(&event->ip_info.ip));
        start_webserver();
    }
}

// web monitor task (core 0)  [USE_WEBSERVER = 1]
static void webmonitor_task(void *arg)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init_cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                               &wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                               &wifi_event_handler, NULL));

    wifi_config_t wifi_cfg = {
        .sta = { .ssid = WIFI_SSID, .password = WIFI_PASS,
                 .threshold.authmode = WIFI_AUTH_OPEN },
    };
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_cfg));
    ESP_ERROR_CHECK(esp_wifi_start());

    for (;;) vTaskDelay(pdMS_TO_TICKS(1000));
}
#else
// serial monitor task (core 0)  [USE_WEBSERVER = 0]
static void serial_monitor_task(void *arg)
{
    for (;;) {
        UBaseType_t depth = uxQueueMessagesWaiting(data_q);
        EventBits_t bits  = xEventGroupGetBits(evt_group);
        ESP_LOGI(TAG,
                 "[monitor] q_depth=%u last(seq=%lu val=%lu)  evt=0x%02x  hb: prod=%lu cons=%lu coord=%lu resp=%lu",
                 (unsigned)depth, (unsigned long)last_seq, (unsigned long)last_val, (unsigned)bits,
                 (unsigned long)hb_prod, (unsigned long)hb_cons,
                 (unsigned long)hb_coord, (unsigned long)hb_resp);
        ESP_LOGI(TAG, "[wcet] prod=%lluus (T=50ms)  cons=%lluus (T=50ms)  blink=%lluus (T=1000ms)",
                 (unsigned long long)wcet_prod_us, (unsigned long long)wcet_cons_us,
                 (unsigned long long)wcet_blink_us);
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
#endif // USE_WEBSERVER

// blink task from App 1, the LED is the RoT-0 attestation heartbeat, on = integrity valid this cycle
static void blink_task(void *arg)
{
    gpio_reset_pin(LED_GPIO);
    gpio_set_direction(LED_GPIO, GPIO_MODE_OUTPUT);

    TickType_t last_wake = xTaskGetTickCount();
    const TickType_t period = pdMS_TO_TICKS(BLINK_PERIOD_MS);

    for (;;) {
        int64_t _t0 = esp_timer_get_time();
        if (integrity_valid) {
            // healthy, normal 1 Hz attestation pulse
            led_on = !led_on;
            toggle_count++;
            gpio_set_level(LED_GPIO, led_on);
            ESP_LOGI(TAG, "[RoT-0] attestation = %s (cycle #%lu)",
                     led_on ? "VALID" : "STALE", (unsigned long)toggle_count);
        } else {
            // revoked, hold the beacon solid on as a latched alarm instead of blinking
            led_on = true;
            gpio_set_level(LED_GPIO, 1);
            ESP_LOGW(TAG, "[RoT-0] ATTESTATION REVOKED - tamper latched (events=%lu)",
                     (unsigned long)tamper_events);
        }
        wcet_update(&wcet_blink_us, _t0);
        vTaskDelayUntil(&last_wake, period);
    }
}

// app_main
void app_main(void)
{
    esp_log_level_set(TAG, ESP_LOG_INFO);
    ESP_LOGI(TAG, "==== FINAL [RoT-0] starting - attestation IPC pipeline ====");

#if USE_WEBSERVER
    ESP_LOGI(TAG, "Monitor: WEB (USE_WEBSERVER=1), open the printed IP");
#else
    ESP_LOGI(TAG, "Monitor: SERIAL (USE_WEBSERVER=0), Core-0 summary once/sec, no Wi-Fi");
#endif

    // depth 8 of tamper_sample_t
    data_q = xQueueCreate(/*depth=*/ 8, /*item size=*/ sizeof(tamper_sample_t));

    evt_group = xEventGroupCreate();
    btn_sem   = xSemaphoreCreateBinary();

    // tasks on Core 1 (real-time plane). 4096-byte stacks: any task that calls
     // ESP_LOGI needs headroom for the vprintf formatting (2048 overflows)
    xTaskCreatePinnedToCore(producer_task,    "prod",   4096, NULL,  8, NULL, APP_CPU_NUM);
    xTaskCreatePinnedToCore(consumer_task,    "cons",   4096, NULL,  8, NULL, APP_CPU_NUM);
    xTaskCreatePinnedToCore(coordinator_task, "coord",  4096, NULL,  9, NULL, APP_CPU_NUM);
    xTaskCreatePinnedToCore(responder_task,   "resp",   4096, NULL, 12, &responder_handle, APP_CPU_NUM);

    // App 1's attestation heartbeat LED, runs alongside the pipeline
    xTaskCreatePinnedToCore(blink_task,       "blink",  4096, NULL,  5, NULL, APP_CPU_NUM);

    // two wake latency probes from app
    xTaskCreatePinnedToCore(lat_sem_task,   "lat_sem",   4096, NULL, 12, NULL, APP_CPU_NUM);
    xTaskCreatePinnedToCore(lat_notif_task, "lat_notif", 4096, NULL, 12, &lat_notif_handle, APP_CPU_NUM);

    // observability plane on Core 0 (networking plane)
#if USE_WEBSERVER
    xTaskCreatePinnedToCore(webmonitor_task,    "webmon",  4096, NULL, 4, NULL, PRO_CPU_NUM);
#else
    xTaskCreatePinnedToCore(serial_monitor_task, "monitor", 4096, NULL, 4, NULL, PRO_CPU_NUM);
#endif

    // Button ISR
    gpio_config_t cfg = {
        .pin_bit_mask = 1ULL << BUTTON_GPIO, .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE, .intr_type = GPIO_INTR_NEGEDGE,
    };
    gpio_config(&cfg);
    gpio_install_isr_service(0);
    gpio_isr_handler_add(BUTTON_GPIO, button_isr, NULL);
}